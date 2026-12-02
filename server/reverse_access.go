package server

// 逆向样本读取适配器（v0.1.36）：把 server 侧的 PG 表与任务目录下的反编译产物
// 包装成 agent.ReverseAccess，供 planner/worker 的 reverse_* 工具只读访问。
// 只读：不触发反编译、不修改样本、不执行任何样本。

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/just805/pangu/agent"
	"github.com/just805/pangu/db"
)

// 逆向工具读取失败的统一口径：这些错误会原样回给模型，措辞要能指导下一步动作。
var (
	errReverseSampleNotFound = errors.New("样本不存在或不属于本任务")
	errReverseNotDecompiled  = errors.New("该样本尚未完成反编译：先用 reverse_list_samples 确认 decompile_status，或在「逆向」页触发反编译")
	errReverseBadPath        = errors.New("非法产物路径")
	errReverseFileMissing    = errors.New("产物文件不存在（可能已被清理）")
)

type reverseAccess struct {
	m *Manager
}

// wireReverseAccess 在 Manager 装配完成后注入一次；Manager 持有 PG 与数据目录。
func (m *Manager) wireReverseAccess() {
	agent.SetReverseAccess(&reverseAccess{m: m})
}

func (r *reverseAccess) ListReverseSamples(taskID int64) ([]*db.ReverseSample, error) {
	return r.m.pg.ListReverseSamples(taskID)
}

func (r *reverseAccess) GetReverseSample(taskID, sampleID int64) (*db.ReverseSample, error) {
	sample, err := r.m.pg.GetReverseSample(sampleID)
	if err != nil || sample == nil {
		return nil, err
	}
	if sample.TaskID != taskID {
		return nil, nil // 跨任务样本对当前任务不可见
	}
	return sample, nil
}

func (r *reverseAccess) ListReverseSecrets(sampleID int64) ([]db.ReverseSecret, error) {
	return r.m.pg.ListReverseSecrets(sampleID)
}

// decompileRoot 解析样本产物目录，并防御性校验它必须落在本任务 reverse 目录内。
func (r *reverseAccess) decompileRoot(taskID int64, sample *db.ReverseSample) string {
	root := sample.DecompileDir
	if root == "" {
		return ""
	}
	if !filepath.IsAbs(root) {
		root = filepath.Join(r.m.dir, filepath.Clean(root))
	}
	base := filepath.Join(r.m.dir, "tasks", strconv.FormatInt(taskID, 10), "reverse")
	if rel, err := filepath.Rel(base, root); err != nil || strings.HasPrefix(rel, "..") {
		return ""
	}
	return root
}

func (r *reverseAccess) ReadDecompiledFile(taskID, sampleID int64, relPath string, maxBytes int) (string, bool, error) {
	sample, err := r.GetReverseSample(taskID, sampleID)
	if err != nil {
		return "", false, err
	}
	if sample == nil {
		return "", false, errReverseSampleNotFound
	}
	if sample.DecompileStatus != "done" {
		return "", false, errReverseNotDecompiled
	}
	root := r.decompileRoot(taskID, sample)
	abs, ok := safeDecompilePath(root, relPath)
	if !ok {
		return "", false, errReverseBadPath
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return "", false, errReverseFileMissing
	}
	if len(data) > maxBytes {
		return string(data[:maxBytes]), true, nil
	}
	return string(data), false, nil
}

// SandboxRun 同步执行一次沙箱分析并返回最新样本记录（agent 工具据此拿最终结果）。
// 与 HTTP 入口共用并发槽与 CAS 抢占：三方同时触发时只有一个真正执行。
func (r *reverseAccess) SandboxRun(taskID, sampleID int64) (*db.ReverseSample, error) {
	sample, err := r.GetReverseSample(taskID, sampleID)
	if err != nil {
		return nil, err
	}
	if sample == nil {
		return nil, errReverseSampleNotFound
	}
	if sample.SandboxStatus == "running" {
		return sample, nil
	}
	spec, outDir, err := r.m.prepareReverseSandbox(taskID, sample)
	if err != nil {
		return sample, err
	}
	select {
	case sandboxRunSlots <- struct{}{}:
	default:
		return sample, errors.New("沙箱执行繁忙（并发已满），请稍后再试")
	}
	claimed, err := r.m.pg.ClaimReverseSampleSandbox(sample.ID, outDir)
	if err != nil {
		<-sandboxRunSlots
		return sample, err
	}
	if !claimed {
		<-sandboxRunSlots
		return r.m.pg.GetReverseSample(sample.ID)
	}
	defer func() { <-sandboxRunSlots }()
	r.m.executeReverseSandbox(sample, spec, outDir)
	return r.m.pg.GetReverseSample(sample.ID)
}

// DecompileSample 为 agent 触发一次反编译：校验引擎与安装状态后异步执行，
// 立即返回 running 状态的样本记录；完成后由 reverse_list_samples 看到最终状态。
// 与 HTTP 入口共用引擎选择与 CAS 抢占，避免同一产物目录被并发写入。
func (r *reverseAccess) DecompileSample(taskID, sampleID int64, engineName string) (*db.ReverseSample, error) {
	sample, err := r.GetReverseSample(taskID, sampleID)
	if err != nil {
		return nil, err
	}
	if sample == nil {
		return nil, errReverseSampleNotFound
	}
	engine, err := decompileEngineFor(sample, engineName)
	if err != nil {
		return sample, err
	}
	if hint := decompileInstallHint(engine); hint != "" && !decompileToolAvailable(engine) {
		return sample, fmt.Errorf("%s 未安装，无法反编译。%s", decompileEngineCN(engine), hint)
	}
	if sample.DecompileStatus == "running" {
		return sample, nil
	}
	outRoot := filepath.Join(r.m.dir, "tasks", strconv.FormatInt(taskID, 10), "reverse",
		"decompiled", sample.SHA256, engine)
	claimed, err := r.m.pg.ClaimReverseSampleDecompile(sample.ID, engine, outRoot)
	if err != nil {
		return sample, err
	}
	if !claimed {
		return r.m.pg.GetReverseSample(sample.ID)
	}
	// 抢占成功后才清理旧产物：失败方绝不触碰正在写入的目录。
	_ = os.RemoveAll(outRoot)
	if err := os.MkdirAll(outRoot, 0o700); err != nil {
		_ = r.m.pg.UpdateReverseSampleDecompile(sample.ID, engine, "failed", outRoot, "创建反编译目录失败："+err.Error())
		return r.m.pg.GetReverseSample(sample.ID)
	}
	go r.m.runDecompileAsync(sample.ID, sample.StoragePath, engine, outRoot, func() {})
	return r.m.pg.GetReverseSample(sample.ID)
}

func (r *reverseAccess) SearchDecompiled(taskID, sampleID int64, query string, limit int) ([]agent.ReverseSearchHit, error) {
	sample, err := r.GetReverseSample(taskID, sampleID)
	if err != nil {
		return nil, err
	}
	if sample == nil {
		return nil, errReverseSampleNotFound
	}
	if sample.DecompileStatus != "done" {
		return nil, errReverseNotDecompiled
	}
	root := r.decompileRoot(taskID, sample)
	if root == "" {
		return nil, errReverseNotDecompiled
	}
	needle := strings.ToLower(query)
	var hits []agent.ReverseSearchHit
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() || len(hits) >= limit {
			return nil
		}
		if !isTextSource(path) || info.Size() > maxDecompiledSource {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		for i, line := range strings.Split(string(data), "\n") {
			if strings.Contains(strings.ToLower(line), needle) {
				hits = append(hits, agent.ReverseSearchHit{
					Path: filepath.ToSlash(rel), Line: i + 1, Text: truncateRunes(strings.TrimSpace(line), 240),
				})
				if len(hits) >= limit {
					return filepath.SkipAll
				}
			}
		}
		return nil
	})
	return hits, nil
}
