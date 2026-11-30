package sandbox

// 逆向样本的受控执行（动态分析）。与 PoC 预验证的 Run 分开：后者是在「同款服务
// 环境」里验 PoC 逻辑，前者是真实运行用户上传的不可信样本，约束更严：
//   - 只读挂载样本、可写挂载独立产物目录，rootfs 只读 + /tmp tmpfs；
//   - 固定 --network none（样本不能出网，避免被当跳板或回连外部）；
//   - cap-drop ALL 后仅加回 SYS_PTRACE（strace 采集系统调用所需）；
//   - no-new-privileges、内存/cpu/pids 上限、超时强制终止并清理容器。
//
// 诚实原则：镜像未配、镜像无 strace、或样本不是 ELF 时都明确报出限制，绝不把
// 「没采到」说成「没行为」。

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	sampleRunTimeout  = 60 * time.Second
	sampleTraceCap    = 256 << 10
	sampleOutputCap   = 16 << 10
	sampleTmpfsSize   = "256m"
	sampleDockerImage = "PANGU_SANDBOX_SAMPLE_IMAGE"
)

// SampleRunSpec 描述一次受控执行的输入。
type SampleRunSpec struct {
	Image      string // 由运维配置的样本分析镜像（需含 sh/cp，最好含 strace）
	SamplePath string // 宿主上的样本文件绝对路径（只读挂载）
	OutputDir  string // 宿主上的产物目录（可写挂载）
	Kind       string // 样本类型，目前仅 elf 可执行
}

// SampleRunResult 是一次受控执行的观测结果。
type SampleRunResult struct {
	Image          string   `json:"image"`
	ExitCode       int      `json:"exit_code"`
	TimedOut       bool     `json:"timed_out,omitempty"`
	TraceAvailable bool     `json:"trace_available"`
	Stdout         string   `json:"stdout,omitempty"`
	Stderr         string   `json:"stderr,omitempty"`
	TraceLog       string   `json:"trace_log,omitempty"`
	Files          []string `json:"files,omitempty"`
	// DroppedFiles 是样本运行期在 /tmp 落盘的文件（相对 /out/files 的路径），
	// 用于回答「样本释放了什么」。为空表示未观测到，不等于样本没有写文件。
	DroppedFiles []string `json:"dropped_files,omitempty"`
	Notice       string   `json:"notice,omitempty"`
}

// SampleImageFromEnv 返回运维配置的样本分析镜像；未配置返回空（调用方应明确报错）。
func SampleImageFromEnv() string {
	return strings.TrimSpace(os.Getenv(sampleDockerImage))
}

// RunSample 在隔离容器内真实运行一次样本并采集行为产物。
func (r *Runtime) RunSample(ctx context.Context, spec SampleRunSpec) (*SampleRunResult, error) {
	if !r.Available() {
		return nil, ErrUnavailable
	}
	image := strings.TrimSpace(spec.Image)
	if image == "" {
		return nil, fmt.Errorf("未配置样本分析镜像：设置环境变量 %s（需含 sh/cp，最好含 strace 的 Linux 镜像）后才能执行样本", sampleDockerImage)
	}
	if strings.HasPrefix(image, "-") || strings.ContainsAny(image, " \t\r\n") {
		return nil, fmt.Errorf("样本分析镜像名非法：%q", image)
	}
	if strings.ToLower(strings.TrimSpace(spec.Kind)) != "elf" {
		return nil, fmt.Errorf("当前沙箱仅支持执行 ELF 样本；%s 样本需要对应平台的隔离镜像，暂不支持", spec.Kind)
	}
	if strings.TrimSpace(spec.SamplePath) == "" || strings.TrimSpace(spec.OutputDir) == "" {
		return nil, errors.New("样本路径与产物目录不能为空")
	}
	if st, err := os.Stat(spec.SamplePath); err != nil {
		return nil, fmt.Errorf("样本文件不可读：%w", err)
	} else if st.IsDir() {
		return nil, errors.New("样本路径是目录")
	}
	if err := os.MkdirAll(spec.OutputDir, 0o700); err != nil {
		return nil, fmt.Errorf("创建沙箱产物目录失败：%w", err)
	}

	name := "pangu-sample-" + randHex(8)
	args := []string{
		"run", "--rm", "--name", name,
		"--network", "none",
		"--memory", maxMemory, "--cpus", maxCPUs, "--pids-limit", maxPids,
		"--cap-drop", "ALL", "--cap-add", "SYS_PTRACE",
		"--security-opt", "no-new-privileges",
		"--read-only",
		"--tmpfs", "/tmp:rw,exec,size=" + sampleTmpfsSize,
		"-v", filepath.ToSlash(spec.SamplePath) + ":/sample/input:ro",
		"-v", filepath.ToSlash(spec.OutputDir) + ":/out:rw",
		"--entrypoint", "/bin/sh",
		image, "-c", sampleRunScript,
	}

	runCtx, cancel := context.WithTimeout(ctx, sampleRunTimeout)
	defer cancel()
	c := exec.CommandContext(runCtx, r.docker, args...)
	var dockerBuf bytes.Buffer
	c.Stdout = &dockerBuf
	c.Stderr = &dockerBuf
	err := c.Run()

	res := &SampleRunResult{Image: image}
	if runCtx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		res.ExitCode = -1
		res.Notice = fmt.Sprintf("沙箱执行超过 %s 被终止", sampleRunTimeout)
		// exec.CommandContext 只杀 docker CLI，容器可能残留：显式清理。
		cleanup := context.Background()
		_ = exec.CommandContext(cleanup, r.docker, "kill", name).Run()
		_ = exec.CommandContext(cleanup, r.docker, "rm", "-f", name).Run()
	} else {
		var ee *exec.ExitError
		switch {
		case err == nil:
			// 容器内脚本已把样本退出码写入 /out/exit_code，下面读取。
		case errors.As(err, &ee):
			// docker run 非零多因容器内脚本非零，不视为工具错误。
		default:
			return res, fmt.Errorf("执行 docker 失败：%w", err)
		}
	}

	res.Files = listSampleFiles(spec.OutputDir)
	res.DroppedFiles = listDroppedFiles(filepath.Join(spec.OutputDir, "files"))
	res.Stdout = readCapped(filepath.Join(spec.OutputDir, "stdout.log"), sampleOutputCap)
	res.Stderr = readCapped(filepath.Join(spec.OutputDir, "stderr.log"), sampleOutputCap)
	if trace := readCapped(filepath.Join(spec.OutputDir, "trace.log"), sampleTraceCap); trace != "" {
		res.TraceAvailable = true
		res.TraceLog = trace
	}
	if code := strings.TrimSpace(readCapped(filepath.Join(spec.OutputDir, "exit_code"), 32)); code != "" {
		if n, perr := strconv.Atoi(code); perr == nil {
			res.ExitCode = n
		}
	}
	if !res.TraceAvailable && !res.TimedOut {
		res.Notice = "该镜像未提供 strace 或 ptrace 不可用：只采集到退出码与标准输出/错误，未获得系统调用轨迹。"
	}
	if dockerBuf.Len() > 0 {
		res.Stderr = strings.TrimSpace(res.Stderr + "\n" + clip(dockerBuf.String(), sampleOutputCap))
	}
	return res, nil
}

// sampleRunScript 在容器内把只读样本复制到 tmpfs（获得可执行位），有 strace 时采集
// 系统调用轨迹，结束后把 /tmp 下样本运行期落盘的文件快照到 /out/files，最后把样本
// 退出码写入 /out/exit_code。脚本自身总是 exit 0，让观测产物完整落盘。
const sampleRunScript = `set -u
mkdir -p /out /tmp/run
if ! cp /sample/input /tmp/run/sample 2>/out/copy.err; then
  echo "无法在沙箱内复制样本（镜像可能缺少 cp）" >/out/stderr.log
  echo 127 >/out/exit_code
  exit 0
fi
chmod 755 /tmp/run/sample 2>/dev/null || true
cd /tmp/run || true
if command -v strace >/dev/null 2>&1; then
  strace -f -tt -s 200 -o /out/trace.log /tmp/run/sample >/out/stdout.log 2>/out/stderr.log
else
  /tmp/run/sample >/out/stdout.log 2>/out/stderr.log
fi
echo $? >/out/exit_code
# 快照 /tmp 顶层到 /out/files：保留样本运行期释放的文件与目录。
# 先删掉样本副本本身，避免把几十~几百 MB 的样本再拷回来。
rm -f /tmp/run/sample 2>/dev/null || true
mkdir -p /out/files
find /tmp -mindepth 1 -maxdepth 1 -exec cp -a {} /out/files/ \; 2>/dev/null || true
exit 0`

func readCapped(path string, max int) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if len(data) > max {
		return string(data[:max])
	}
	return string(data)
}

func listSampleFiles(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

// listDroppedFiles 递归列出样本运行期落盘的文件（相对路径），最多 200 条；目录本身
// 不列出（下载链接只对文件有意义）。
func listDroppedFiles(dir string) []string {
	var names []string
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil {
			return nil
		}
		if info.Mode().IsRegular() {
			if rel, rerr := filepath.Rel(dir, path); rerr == nil {
				names = append(names, filepath.ToSlash(rel))
			}
		}
		if len(names) >= 200 {
			return filepath.SkipAll
		}
		return nil
	})
	sort.Strings(names)
	if len(names) > 200 {
		names = names[:200]
	}
	return names
}

func randHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(buf)
}
