package server

// 逆向样本的沙箱受控执行（动态分析）编排：校验配置与样本类型、准备产物目录、
// 异步交给 sandbox.RunSample 真实运行，结果落库。样本只读、容器断网、资源受限。
// HTTP 采用 202 + 前端/agent 轮询样本 status 的模式（与 Ghidra 反编译一致）。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/just805/pangu/db"
	"github.com/just805/pangu/sandbox"
)

const sandboxRunBudget = 2 * time.Minute

// sandboxRunSlots 限制全局并发沙箱执行数：每次执行都会拉起一个受资源上限的容器，
// 同时开太多会把宿主拖垮。信号量满时直接拒绝（409），由用户稍后重试。
var sandboxRunSlots = make(chan struct{}, 2)

// reverseSandboxRun 触发一次受控执行：立即返回 202，客户端随后轮询样本状态。
func (s *Server) reverseSandboxRun(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	sample, ok := s.reverseSampleForTask(w, t, r.PathValue("sid"))
	if !ok {
		return
	}
	if sample.SandboxStatus == "running" {
		writeJSON(w, 409, map[string]any{"error": "该样本正在沙箱执行中，请稍后刷新", "sample": sample})
		return
	}
	spec, outDir, err := s.m.prepareReverseSandbox(reverseTaskID(t), sample)
	if err != nil {
		writeJSON(w, 409, map[string]any{"error": err.Error(), "sample": sample})
		return
	}
	// 先占并发槽，再做 CAS 抢占样本执行权；任一失败都释放槽位。
	select {
	case sandboxRunSlots <- struct{}{}:
	default:
		writeJSON(w, 409, map[string]any{"error": "沙箱执行繁忙（并发已满），请稍后重试", "sample": sample})
		return
	}
	releaseSlot := func() { <-sandboxRunSlots }
	claimed, err := s.m.pg.ClaimReverseSampleSandbox(sample.ID, outDir)
	if err != nil {
		releaseSlot()
		writeErr(w, http.StatusInternalServerError, "抢占沙箱执行权失败")
		return
	}
	if !claimed {
		releaseSlot()
		writeJSON(w, 409, map[string]any{"error": "该样本正在沙箱执行中，请稍后刷新", "sample": sample})
		return
	}

	release := releaseSlot
	if s.engine != nil {
		if !s.engine.beginTaskOperation(t.ID) {
			_ = s.m.pg.UpdateReverseSampleSandbox(sample.ID, "failed", outDir, "任务正在删除，沙箱未执行", json.RawMessage(`{}`))
			releaseSlot()
			writeErr(w, http.StatusConflict, "任务正在删除，无法执行沙箱")
			return
		}
		release = func() { s.engine.decInflight(t.ID); releaseSlot() }
	}
	go func() {
		defer release()
		s.m.executeReverseSandbox(sample, spec, outDir)
	}()
	sample.SandboxStatus = "running"
	sample.SandboxDir = outDir
	writeJSON(w, http.StatusAccepted, map[string]any{"sample": sample, "status": "running"})
}

// prepareReverseSandbox 校验执行条件并返回执行规格与产物目录；失败时给出可执行提示。
func (m *Manager) prepareReverseSandbox(taskID int64, sample *db.ReverseSample) (sandbox.SampleRunSpec, string, error) {
	if strings.ToLower(strings.TrimSpace(sample.Kind)) != "elf" {
		return sandbox.SampleRunSpec{}, "", fmt.Errorf("当前沙箱仅支持执行 ELF 样本；本样本类型 %q 需要对应平台的隔离镜像，暂不支持", sample.Kind)
	}
	image := sandbox.SampleImageFromEnv()
	if image == "" {
		return sandbox.SampleRunSpec{}, "", errors.New("未配置样本分析镜像：设置环境变量 PANGU_SANDBOX_SAMPLE_IMAGE（需含 sh/cp，最好含 strace 的 Linux 镜像）后才能执行样本")
	}
	samplePath := strings.TrimSpace(sample.StoragePath)
	if samplePath == "" {
		return sandbox.SampleRunSpec{}, "", errors.New("样本文件存储路径缺失，请重新上传")
	}
	if !filepath.IsAbs(samplePath) {
		samplePath = filepath.Join(m.dir, filepath.Clean(samplePath))
	}
	if st, err := os.Stat(samplePath); err != nil {
		return sandbox.SampleRunSpec{}, "", errors.New("样本文件不存在，请重新上传")
	} else if st.IsDir() {
		return sandbox.SampleRunSpec{}, "", errors.New("样本存储路径异常（是目录）")
	}
	outDir := filepath.Join(m.dir, "tasks", strconv.FormatInt(taskID, 10), "reverse", "sandbox", sample.SHA256)
	return sandbox.SampleRunSpec{Image: image, SamplePath: samplePath, OutputDir: outDir, Kind: sample.Kind}, outDir, nil
}

// executeReverseSandbox 同步执行一次沙箱分析并把最终状态与结构化结果落库。
// 只有成功抢占执行权的一方会走到这里，因此可以安全清理旧产物目录。
func (m *Manager) executeReverseSandbox(sample *db.ReverseSample, spec sandbox.SampleRunSpec, outDir string) {
	_ = os.RemoveAll(outDir)
	defer func() {
		if rec := recover(); rec != nil {
			_ = m.pg.UpdateReverseSampleSandbox(sample.ID, "failed", outDir, fmt.Sprintf("沙箱执行异常：%v", rec), json.RawMessage(`{}`))
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), sandboxRunBudget)
	defer cancel()
	res, err := sandbox.New().RunSample(ctx, spec)
	if err != nil {
		_ = m.pg.UpdateReverseSampleSandbox(sample.ID, "failed", outDir, truncateError(err.Error(), 2000), json.RawMessage(`{}`))
		return
	}
	raw, _ := json.Marshal(res)
	status, errMsg := "done", ""
	if res.TimedOut {
		status, errMsg = "failed", res.Notice
	}
	_ = m.pg.UpdateReverseSampleSandbox(sample.ID, status, outDir, errMsg, raw)
}

// reverseSandboxArtifact 下载沙箱产物（标准输出/轨迹/样本运行期落盘的文件）。
// 只接受沙箱产物目录内的相对路径，防止越权读取宿主文件。
func (s *Server) reverseSandboxArtifact(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	sample, ok := s.reverseSampleForTask(w, t, r.PathValue("sid"))
	if !ok {
		return
	}
	if strings.TrimSpace(sample.SandboxDir) == "" {
		writeErr(w, http.StatusConflict, "该样本还没有沙箱产物，请先执行沙箱")
		return
	}
	base := sample.SandboxDir
	if !filepath.IsAbs(base) {
		base = filepath.Join(s.m.dir, filepath.Clean(base))
	}
	abs, ok := sandboxArtifactPath(base, strings.TrimSpace(r.URL.Query().Get("path")))
	if !ok {
		writeErr(w, http.StatusBadRequest, "非法的产物路径")
		return
	}
	st, err := os.Stat(abs)
	if err != nil || st.IsDir() {
		writeErr(w, http.StatusNotFound, "产物文件不存在（可能已被清理）")
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(abs)+`"`)
	http.ServeFile(w, r, abs)
}

// sandboxArtifactPath 把用户提供的相对路径收敛到沙箱产物目录内：拒绝绝对路径、
// 反斜杠、空字节与 .. 逃逸。
func sandboxArtifactPath(base, rel string) (string, bool) {
	if base == "" || rel == "" || filepath.IsAbs(rel) || strings.Contains(rel, `\`) || strings.ContainsRune(rel, 0) {
		return "", false
	}
	clean := filepath.Clean(filepath.FromSlash(rel))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", false
	}
	abs := filepath.Join(base, clean)
	if r, err := filepath.Rel(base, abs); err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", false
	}
	return abs, true
}
