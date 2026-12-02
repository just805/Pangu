package agent

// 逆向样本工具组（v0.1.36）：把上传样本的静态 triage、凭据候选与反编译产物
// 接进 planner/worker 闭环。此前逆向结果只在「逆向」页给人看，agent 完全读不到，
// 导致「样本里已有管理员口令/硬编码密钥」这类线索无法进入规划与证据链。
//
// 数据在 server 侧（PG 表 reverse_samples/reverse_secrets + 任务目录下的反编译产物），
// agent 包不直接持有 *db.DB 与文件根，因此沿用 SetVulnIntelStore 的包级注入方式：
// server 启动时 SetReverseAccess 注入实现，工具只做读取与裁剪，不执行样本。

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/just805/pangu/db"
)

// ReverseSearchHit 是反编译产物里的一次命中（按文件+行号定位）。
type ReverseSearchHit struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

// ReverseAccess 由 server 注入的逆向样本读取入口；nil = 当前环境未启用（工具报不可用）。
type ReverseAccess interface {
	ListReverseSamples(taskID int64) ([]*db.ReverseSample, error)
	GetReverseSample(taskID, sampleID int64) (*db.ReverseSample, error)
	ListReverseSecrets(sampleID int64) ([]db.ReverseSecret, error)
	ReadDecompiledFile(taskID, sampleID int64, relPath string, maxBytes int) (string, bool, error)
	SearchDecompiled(taskID, sampleID int64, query string, limit int) ([]ReverseSearchHit, error)
	// SandboxRun 在隔离沙箱内真实运行 ELF 样本并返回最新样本记录（同步执行）。
	SandboxRun(taskID, sampleID int64) (*db.ReverseSample, error)
	// DecompileSample 异步触发一次反编译，立即返回 running 状态的样本记录。
	DecompileSample(taskID, sampleID int64, engine string) (*db.ReverseSample, error)
}

var (
	reverseAccessMu sync.RWMutex
	reverseAccess   ReverseAccess
)

// SetReverseAccess 由 server 装配时调用；传 nil 关闭逆向工具（测试/无 PG 环境）。
// Manager 会随测试反复创建，读写必须经锁，避免与正在运行的 planner 态势读取竞态。
func SetReverseAccess(a ReverseAccess) {
	reverseAccessMu.Lock()
	reverseAccess = a
	reverseAccessMu.Unlock()
}

// getReverseAccess 返回当前注入的逆向读取入口；未注入时为 nil。
func getReverseAccess() ReverseAccess {
	reverseAccessMu.RLock()
	defer reverseAccessMu.RUnlock()
	return reverseAccess
}

// reverseTools 返回逆向工具组；三张清单共用同一实现。
func (t *ToolSet) reverseTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.reverseListSamples(), t.reverseAnalyze(), t.reverseSecrets(),
		t.reverseReadFile(), t.reverseSearch(), t.reverseSandboxRun(), t.reverseDecompile(),
	}
}

// readReverseTool 构造只读工具，并统一处理「不在任务内 / 逆向库未启用」。
func (t *ToolSet) readReverseTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return readTool(name, desc, schema, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.taskID <= 0 || getReverseAccess() == nil {
			return actool.Errorf(name + " 需要任务上下文与逆向样本库（当前 agent 不在任务内运行或服务端未启用逆向能力），该工具不可用。"), nil
		}
		return run(ctx, in)
	})
}

func (t *ToolSet) reverseListSamples() actool.CoreTool {
	return t.readReverseTool("reverse_list_samples",
		"列出本任务已上传的逆向样本（客户端/二进制），含类型、大小、静态分析是否完成、凭据候选数、反编译状态与引擎。规划判断「要不要派样本分析/利用」时先看这里。",
		obj(map[string]any{}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			samples, err := getReverseAccess().ListReverseSamples(t.taskID)
			if err != nil {
				return actool.Errorf("读取样本列表失败：" + err.Error()), nil
			}
			out := make([]map[string]any, 0, len(samples))
			for _, s := range samples {
				item := map[string]any{
					"id": s.ID, "filename": s.Filename, "kind": s.Kind, "size_bytes": s.SizeBytes,
					"status": s.Status, "analyzed": s.AnalyzedAt != nil, "secret_count": s.SecretCount,
				}
				if s.AnalyzedAt != nil {
					var meta map[string]any
					if json.Unmarshal(s.Metadata, &meta) == nil {
						if v, ok := meta["format"]; ok {
							item["format"] = v
						}
						if v, ok := meta["signed"]; ok {
							item["signed"] = v
						}
						if v, ok := meta["dotnet"]; ok {
							item["dotnet"] = v
						}
						if v, ok := meta["packer"]; ok && v != "" {
							item["packer"] = v
						}
						if v, ok := meta["urls"].([]any); ok && len(v) > 0 {
							item["urls"] = len(v)
						}
					}
				}
				if s.DecompileStatus != "" {
					item["decompile_status"] = s.DecompileStatus
					item["decompile_engine"] = s.DecompileEngine
					if s.DecompileError != "" {
						item["decompile_error"] = truncateRunes(s.DecompileError, 200)
					}
				}
				if s.SandboxStatus != "" {
					item["sandbox_status"] = s.SandboxStatus
					if s.SandboxError != "" {
						item["sandbox_error"] = truncateRunes(s.SandboxError, 200)
					}
				}
				out = append(out, item)
			}
			return jsonResult(map[string]any{
				"samples": out,
				"hint":    "用 reverse_analyze 看某样本的完整 triage；reverse_secrets 看凭据候选；反编译完成后用 reverse_read_file/reverse_search 读产物。静态分析不执行样本；需要动态行为证据时用 reverse_sandbox_run 显式触发（仅 ELF，断网沙箱）。",
			})
		})
}

func (t *ToolSet) reverseAnalyze() actool.CoreTool {
	return t.readReverseTool("reverse_analyze",
		"读取某个逆向样本的静态 triage 详情：格式/架构/节区/导入导出/签名/.NET/加壳/URL/域名/高频字符串/缓解措施。不执行样本。",
		obj(map[string]any{"sample_id": idp("样本 id（见 reverse_list_samples）")}, "sample_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				SampleID int64 `json:"sample_id"`
			}
			_ = json.Unmarshal(in, &a)
			if a.SampleID <= 0 {
				return actool.Errorf("sample_id 必填"), nil
			}
			s, err := getReverseAccess().GetReverseSample(t.taskID, a.SampleID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if s == nil {
				return actool.Errorf("样本不存在或不属于本任务"), nil
			}
			meta := trimReverseMeta(s.Metadata)
			return jsonResult(map[string]any{
				"sample_id": s.ID, "filename": s.Filename, "kind": s.Kind, "sha256": s.SHA256,
				"size_bytes": s.SizeBytes, "status": s.Status, "secret_count": s.SecretCount,
				"metadata": meta, "error": s.Error,
				"decompile_status": s.DecompileStatus, "decompile_engine": s.DecompileEngine,
				"sandbox_status": s.SandboxStatus, "sandbox_error": s.SandboxError,
				"sandbox_result": summarizeSandboxResult(s.SandboxResult),
				"hint":           "metadata.strings_top/urls/domains 是静态线索；凭据候选用 reverse_secrets 取。sandbox_result 为动态分析观测（退出码/文件/系统调用摘要）。",
			})
		})
}

func (t *ToolSet) reverseSecrets() actool.CoreTool {
	return t.readReverseTool("reverse_secrets",
		"列出某逆向样本中的凭据候选（密钥/令牌/口令/连接串），可区分二进制字符串(source=binary)与反编译源码(source=decompile)。这些是候选线索，需实际验证后才可作为漏洞证据。",
		obj(map[string]any{
			"sample_id": idp("样本 id"),
			"source":    map[string]any{"type": "string", "description": "binary|decompile|all（默认 all）"},
			"rule":      map[string]any{"type": "string", "description": "只看某条规则（如 aws-key）；空=全部"},
			"limit":     intp("最多返回条数（默认 100，上限 500）"),
		}, "sample_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				SampleID int64  `json:"sample_id"`
				Source   string `json:"source"`
				Rule     string `json:"rule"`
				Limit    int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if a.SampleID <= 0 {
				return actool.Errorf("sample_id 必填"), nil
			}
			s, err := getReverseAccess().GetReverseSample(t.taskID, a.SampleID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if s == nil {
				return actool.Errorf("样本不存在或不属于本任务"), nil
			}
			all, err := getReverseAccess().ListReverseSecrets(a.SampleID)
			if err != nil {
				return actool.Errorf("读取凭据候选失败：" + err.Error()), nil
			}
			source := strings.ToLower(strings.TrimSpace(a.Source))
			rule := strings.ToLower(strings.TrimSpace(a.Rule))
			limit := a.Limit
			if limit <= 0 {
				limit = 100
			}
			if limit > 500 {
				limit = 500
			}
			out := make([]map[string]any, 0, limit)
			total := 0
			for _, sec := range all {
				if source != "" && source != "all" && strings.ToLower(sec.Source) != source {
					continue
				}
				if rule != "" && strings.ToLower(sec.Rule) != rule {
					continue
				}
				total++
				if len(out) >= limit {
					continue
				}
				out = append(out, map[string]any{
					"rule": sec.Rule, "match": sec.Match, "context": truncateRunes(sec.Context, 240),
					"section": sec.Section, "source": sec.Source, "confidence": sec.Confidence,
				})
			}
			return jsonResult(map[string]any{
				"sample_id": a.SampleID, "total": total, "returned": len(out), "secrets": out,
				"hint": "候选凭据需用 http_request/session_login 到实际资产验证；未验证前不能当漏洞证据。",
			})
		})
}

func (t *ToolSet) reverseReadFile() actool.CoreTool {
	return t.readReverseTool("reverse_read_file",
		"读取某样本反编译产物中的一个文本文件（伪代码/源码/配置）。需先完成反编译（reverse_list_samples 的 decompile_status=done）。",
		obj(map[string]any{
			"sample_id": idp("样本 id"),
			"path":      map[string]any{"type": "string", "description": "产物相对路径（从 reverse_search 或反编译文件清单获得）"},
			"max_bytes": intp("最多读取字节数（默认 200000，上限 1048576）"),
		}, "sample_id", "path"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				SampleID int64  `json:"sample_id"`
				Path     string `json:"path"`
				MaxBytes int    `json:"max_bytes"`
			}
			_ = json.Unmarshal(in, &a)
			if a.SampleID <= 0 || strings.TrimSpace(a.Path) == "" {
				return actool.Errorf("sample_id 与 path 必填"), nil
			}
			maxBytes := a.MaxBytes
			if maxBytes <= 0 {
				maxBytes = 200_000
			}
			if maxBytes > 1<<20 {
				maxBytes = 1 << 20
			}
			content, truncated, err := getReverseAccess().ReadDecompiledFile(t.taskID, a.SampleID, a.Path, maxBytes)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"sample_id": a.SampleID, "path": a.Path, "content": content,
				"truncated": truncated, "bytes": len(content),
			})
		})
}

func (t *ToolSet) reverseSearch() actool.CoreTool {
	return t.readReverseTool("reverse_search",
		"在某个样本的反编译产物里按关键字检索（大小写不敏感的子串），返回文件+行号+该行内容。适合找接口地址、口令、加密函数、校验逻辑。",
		obj(map[string]any{
			"sample_id": idp("样本 id"),
			"query":     map[string]any{"type": "string", "description": "要检索的关键字（如 admin、password、/api/）"},
			"limit":     intp("最多命中条数（默认 60，上限 200）"),
		}, "sample_id", "query"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				SampleID int64  `json:"sample_id"`
				Query    string `json:"query"`
				Limit    int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if a.SampleID <= 0 || strings.TrimSpace(a.Query) == "" {
				return actool.Errorf("sample_id 与 query 必填"), nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 60
			}
			if limit > 200 {
				limit = 200
			}
			hits, err := getReverseAccess().SearchDecompiled(t.taskID, a.SampleID, a.Query, limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"sample_id": a.SampleID, "query": a.Query, "count": len(hits), "hits": hits,
			})
		})
}

// reverseSandboxRun 在隔离沙箱内真实运行 ELF 样本，采集退出码/输出/系统调用轨迹。
// 同步执行（最长约 1 分钟），结果进入样本记录，供「动态行为证据」使用。
func (t *ToolSet) reverseSandboxRun() actool.CoreTool {
	return t.writeReverseTool("reverse_sandbox_run",
		"在 Docker 隔离沙箱内真实运行一个 ELF 样本（断网、只读样本、资源受限、超时终止），采集退出码、标准输出/错误与（镜像含 strace 时的）系统调用轨迹，结果写入样本记录作为动态行为证据。\n"+
			"仅 ELF 可执行；PE/APK 等需要对应平台镜像，暂不支持。样本分析镜像由服务端运维配置（PANGU_SANDBOX_SAMPLE_IMAGE），未配置会明确报错。\n"+
			"动态结果是观测：未采集到某类行为不代表样本没有该行为（可能因镜像缺 strace），需结合静态分析判断。",
		obj(map[string]any{"sample_id": idp("样本 id（见 reverse_list_samples，kind 必须为 elf）")}, "sample_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				SampleID int64 `json:"sample_id"`
			}
			_ = json.Unmarshal(in, &a)
			if a.SampleID <= 0 {
				return actool.Errorf("sample_id 必填"), nil
			}
			sample, err := getReverseAccess().SandboxRun(t.taskID, a.SampleID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if sample == nil {
				return actool.Errorf("样本不存在或不属于本任务"), nil
			}
			out := map[string]any{
				"sample_id": sample.ID, "sandbox_status": sample.SandboxStatus,
				"sandbox_error": sample.SandboxError, "result": summarizeSandboxResult(sample.SandboxResult),
				"hint": "sandbox_status=done 表示执行完成；result 含 exit_code/trace_available/stdout/stderr 与系统调用摘要（trace_lines/trace_top_syscalls/trace_notable），原始轨迹不回传以免挤占上下文。未采集到某类行为≠该行为不存在。",
			}
			if sample.SandboxStatus == "running" {
				out["hint"] = "沙箱执行中，稍后用 reverse_analyze 或 reverse_list_samples 查看最终结果。"
			}
			return jsonResult(out)
		})
}

// reverseDecompile 触发反编译（异步）：让 agent 自己能拿到源码级证据，
// 而不是只能由人工在「逆向」页点按钮。
func (t *ToolSet) reverseDecompile() actool.CoreTool {
	return t.writeReverseTool("reverse_decompile",
		"触发某个逆向样本的反编译（后台异步）：APK/JAR 用 JADX、.NET 用 ILSpy、Electron asar 直接解包、原生 PE/ELF 用 Ghidra。\n"+
			"适用场景：reverse_search/reverse_read_file 报「尚未反编译」，或静态 triage 的字符串不足以判断接口/加密/校验逻辑。\n"+
			"反编译只读样本、不执行样本；jadx/ilspy/asar 通常数秒到 3 分钟，Ghidra 可能更久。触发后用 reverse_list_samples 或 reverse_analyze 查看 decompile_status，done 后再读产物。",
		obj(map[string]any{
			"sample_id": idp("样本 id（见 reverse_list_samples）"),
			"engine":    map[string]any{"type": "string", "description": "auto|ilspy|asar|jadx|ghidra（默认 auto，按样本类型选择）"},
		}, "sample_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				SampleID int64  `json:"sample_id"`
				Engine   string `json:"engine"`
			}
			_ = json.Unmarshal(in, &a)
			if a.SampleID <= 0 {
				return actool.Errorf("sample_id 必填"), nil
			}
			sample, err := getReverseAccess().DecompileSample(t.taskID, a.SampleID, a.Engine)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if sample == nil {
				return actool.Errorf("样本不存在或不属于本任务"), nil
			}
			out := map[string]any{
				"sample_id": sample.ID, "engine": sample.DecompileEngine,
				"decompile_status": sample.DecompileStatus,
			}
			if sample.DecompileError != "" {
				out["error"] = truncateRunes(sample.DecompileError, 400)
			}
			switch sample.DecompileStatus {
			case "running":
				out["hint"] = "反编译在后台执行中。稍后用 reverse_list_samples 或 reverse_analyze 查看 decompile_status；done 后用 reverse_search / reverse_read_file 读源码。"
			case "done":
				out["hint"] = "反编译已完成，可直接用 reverse_search / reverse_read_file 读取产物。"
			}
			return jsonResult(out)
		})
}

// 沙箱结果摘要的长度上限：直接回传 256KB 的 strace 原文会挤占模型上下文，
// 这里只留可判读的信号。
const (
	sandboxSummaryOutCap    = 2 << 10
	sandboxTopSyscallCap    = 15
	sandboxNotableCap       = 40
	sandboxNotableLineRunes = 300
)

// sandboxNotableCalls 是有行为含义的系统调用（进程创建/网络/文件生命周期/提权等）。
// 命中时保留整行，让模型看到「对谁做了什么」而不只是计数。
var sandboxNotableCalls = map[string]bool{
	"execve": true, "execveat": true, "clone": true, "clone3": true, "fork": true, "vfork": true,
	"connect": true, "socket": true, "socketpair": true, "bind": true, "listen": true, "sendto": true, "sendmsg": true,
	"unlink": true, "unlinkat": true, "rename": true, "renameat": true, "renameat2": true,
	"chmod": true, "fchmod": true, "fchmodat": true, "chown": true, "fchown": true, "fchownat": true,
	"mmap": true, "mprotect": true, "ptrace": true, "setuid": true, "setgid": true, "chdir": true,
	"mkdir": true, "mkdirat": true, "rmdir": true, "symlink": true, "symlinkat": true, "link": true, "linkat": true,
}

// summarizeSandboxResult 把沙箱原始结果压成模型可判读的摘要：保留退出码/文件清单、
// 截断 stdout/stderr，并把 strace 轨迹统计成「总行数 + 高频系统调用 + 关键行为行」。
// 未执行（结果为空）时返回 nil，避免把 0 退出码误读成「执行过且成功」。
func summarizeSandboxResult(raw json.RawMessage) map[string]any {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return nil
	}
	var r struct {
		Image          string   `json:"image"`
		ExitCode       int      `json:"exit_code"`
		TimedOut       bool     `json:"timed_out"`
		TraceAvailable bool     `json:"trace_available"`
		Stdout         string   `json:"stdout"`
		Stderr         string   `json:"stderr"`
		TraceLog       string   `json:"trace_log"`
		Files          []string `json:"files"`
		DroppedFiles   []string `json:"dropped_files"`
		Notice         string   `json:"notice"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil
	}
	out := map[string]any{
		"image": r.Image, "exit_code": r.ExitCode, "trace_available": r.TraceAvailable,
	}
	if r.TimedOut {
		out["timed_out"] = true
	}
	if r.Notice != "" {
		out["notice"] = r.Notice
	}
	if len(r.Files) > 0 {
		out["files"] = r.Files
	}
	if len(r.DroppedFiles) > 0 {
		out["dropped_files"] = r.DroppedFiles
	}
	if s := truncateRunes(r.Stdout, sandboxSummaryOutCap); s != "" {
		out["stdout"] = s
	}
	if s := truncateRunes(r.Stderr, sandboxSummaryOutCap); s != "" {
		out["stderr"] = s
	}

	counts := map[string]int{}
	traceLines := 0
	notable := make([]string, 0, sandboxNotableCap)
	for _, line := range strings.Split(r.TraceLog, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		traceLines++
		name := traceSyscallName(line)
		if name == "" {
			continue
		}
		counts[name]++
		if len(notable) < sandboxNotableCap && sandboxLineNotable(name, line) {
			notable = append(notable, truncateRunes(strings.TrimSpace(line), sandboxNotableLineRunes))
		}
	}
	type syscallCount struct {
		name string
		n    int
	}
	ranked := make([]syscallCount, 0, len(counts))
	for name, n := range counts {
		ranked = append(ranked, syscallCount{name: name, n: n})
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].n != ranked[j].n {
			return ranked[i].n > ranked[j].n
		}
		return ranked[i].name < ranked[j].name
	})
	if len(ranked) > sandboxTopSyscallCap {
		ranked = ranked[:sandboxTopSyscallCap]
	}
	top := make([]map[string]any, 0, len(ranked))
	for _, c := range ranked {
		top = append(top, map[string]any{"syscall": c.name, "count": c.n})
	}
	out["trace_lines"] = traceLines
	out["trace_top_syscalls"] = top
	out["trace_notable"] = notable
	return out
}

// traceSyscallName 从一行 strace 输出里取系统调用名。兼容两种前缀：
// `pid  HH:MM:SS.micro name(...)`（-f）与 `HH:MM:SS.micro name(...)`。
func traceSyscallName(line string) string {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return ""
	}
	i := 0
	if isAllDigits(fields[0]) {
		i = 1
	}
	if i < len(fields) && isTraceTimestamp(fields[i]) {
		i++
	}
	if i >= len(fields) {
		return ""
	}
	name := fields[i]
	if idx := strings.IndexByte(name, '('); idx > 0 {
		name = name[:idx]
	}
	if !isSyscallName(name) {
		return ""
	}
	return name
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// isTraceTimestamp 识别 HH:MM:SS.micro 形式的 -tt 时间戳。
func isTraceTimestamp(s string) bool {
	return strings.Count(s, ":") == 2 && strings.Contains(s, ".")
}

// isSyscallName 过滤 `+++ exited`、`<unfinished ...>` 等非调用行。
func isSyscallName(s string) bool {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for _, c := range s {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return false
	}
	return true
}

// sandboxLineNotable 判定一行是否值得保留：关键调用直接保留，open 系列只在带写标志
// 时保留（只读打开通常量很大，价值低）。
func sandboxLineNotable(name, line string) bool {
	if strings.HasPrefix(name, "open") {
		for _, flag := range []string{"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"} {
			if strings.Contains(line, flag) {
				return true
			}
		}
		return false
	}
	return sandboxNotableCalls[name]
}

// reverseImportSecrets 把样本里的高置信凭据候选挂到指定资产的 auth 数组，供
// session_login/auth_request 直接按 auth_index 使用（模型不必再搬运明文）。
// 只写入「凭据形态明确」的规则；私钥等无法在对话里安全复用的条目一律跳过。
// writeReverseTool 与 readReverseTool 同款守卫，但用于写操作（如凭据导入）。
func (t *ToolSet) writeReverseTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeTool(name, desc, schema, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.taskID <= 0 || getReverseAccess() == nil {
			return actool.Errorf(name + " 需要任务上下文与逆向样本库（当前 agent 不在任务内运行或服务端未启用逆向能力），该工具不可用。"), nil
		}
		return run(ctx, in)
	})
}

func (t *ToolSet) reverseImportSecrets() actool.CoreTool {
	return t.writeReverseTool("reverse_import_secrets",
		"把某个逆向样本里的凭据候选（token/AK/口令/basic 凭据/数据库连接串）导入到指定资产的凭据列表，后续 session_login/auth_request 可直接用 auth_index 引用，避免明文在对话里来回搬运。\n"+
			"只接受形态明确的规则（私钥、内部 URL 等会跳过）；默认只导置信度≥0.8 的条目，可调低。\n"+
			"注意：这些仍是【未验证】的候选，必须登录/调用成功后才能作为漏洞证据；不带 asset_id 时只预览、不落库。",
		obj(map[string]any{
			"sample_id":      idp("样本 id（见 reverse_list_samples）"),
			"asset_id":       idp("凭据要挂到哪个资产（本任务范围内）；不传则只预览"),
			"min_confidence": map[string]any{"type": "number", "description": "最低置信度（默认 0.8；generic_secret 是 0.5，需显式调低才会导入）"},
			"limit":          intp("最多导入条数（默认 20，上限 100）"),
		}, "sample_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				SampleID      int64   `json:"sample_id"`
				AssetID       int64   `json:"asset_id"`
				MinConfidence float64 `json:"min_confidence"`
				Limit         int     `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if a.SampleID <= 0 {
				return actool.Errorf("sample_id 必填"), nil
			}
			minConf := a.MinConfidence
			if minConf <= 0 {
				minConf = 0.8
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 20
			}
			if limit > 100 {
				limit = 100
			}
			sample, err := getReverseAccess().GetReverseSample(t.taskID, a.SampleID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if sample == nil {
				return actool.Errorf("样本不存在或不属于本任务"), nil
			}
			secrets, err := getReverseAccess().ListReverseSecrets(a.SampleID)
			if err != nil {
				return actool.Errorf("读取凭据候选失败：" + err.Error()), nil
			}
			var items []map[string]any
			preview := make([]map[string]any, 0, limit)
			skipped := map[string]int{}
			for _, sec := range secrets {
				if len(items) >= limit {
					break
				}
				if sec.Confidence < minConf {
					skipped["低于置信度阈值"]++
					continue
				}
				item, ok := secretToAuthItem(sec, sample.Filename)
				if !ok {
					skipped["规则不可导入"]++
					continue
				}
				items = append(items, item)
				row := map[string]any{"rule": sec.Rule, "type": item["type"], "source": sec.Source}
				if tok, _ := item["token"].(string); tok != "" {
					row["token"] = maskSecret(tok)
				}
				if u, _ := item["username"].(string); u != "" {
					row["username"] = u
				}
				if p, _ := item["password"].(string); p != "" {
					row["password"] = maskSecret(p)
				}
				preview = append(preview, row)
			}
			out := map[string]any{
				"sample_id": a.SampleID, "candidates": len(items), "items": preview,
				"skipped": skipped,
				"hint":    "这些是未验证候选：挂到资产后先用 session_login 验证，成功再 report_finding。",
			}
			if a.AssetID <= 0 {
				out["preview_only"] = true
				out["hint"] = "未传 asset_id，仅预览。确认目标资产后传 asset_id 才会写入其凭据列表。"
				return jsonResult(out)
			}
			if t.as == nil {
				return actool.Errorf("资产库不可用（当前环境未启用资产存储）"), nil
			}
			assets, err := t.as.GetByIDsInScope(t.taskID, []int64{a.AssetID})
			if err != nil {
				return actool.Errorf("读取资产失败：" + err.Error()), nil
			}
			if len(assets) == 0 {
				return actool.Errorf("asset_id 不在本任务范围内，拒绝写入凭据"), nil
			}
			// 与服务端 Upsert 一致的 JSON 去重：已存在同形条目时不重复写。
			existing := map[string]bool{}
			for _, cur := range assets[0].Auth {
				existing[authItemKey(cur)] = true
			}
			fresh := make([]map[string]any, 0, len(items))
			dup := 0
			for _, it := range items {
				if existing[authItemKey(it)] {
					dup++
					continue
				}
				fresh = append(fresh, it)
			}
			added := 0
			if len(fresh) > 0 {
				added, err = t.as.MergeAssetAuth(a.AssetID, fresh)
				if err != nil {
					return actool.Errorf("写入资产凭据失败：" + err.Error()), nil
				}
			}
			out["asset_id"] = a.AssetID
			out["imported"] = added
			out["skipped_existing"] = dup
			return jsonResult(out)
		})
}

// importableSecretRules 是可安全转成资产凭据的规则；私钥/内部 URL/连接串之外的
// 弱形态（generic_secret）靠置信度门槛控制。
var importableSecretRules = map[string]bool{
	"aws_access_key": true, "aws_secret_key": true, "github_token": true,
	"google_api_key": true, "slack_token": true, "stripe_key": true,
	"aliyun_access_key": true, "tencent_secret_id": true, "jwt": true,
	"bearer_token": true, "basic_auth": true, "generic_secret": true,
	"database_url": true,
}

// secretToAuthItem 把一条凭据候选转成资产 auth 条目（db.AuthItem 的 JSON 形态）。
func secretToAuthItem(sec db.ReverseSecret, sampleName string) (map[string]any, bool) {
	if !importableSecretRules[sec.Rule] {
		return nil, false
	}
	desc := truncateRunes("逆向样本 "+sampleName+" · "+sec.Rule+"（"+sec.Source+"，未验证）", 200)
	item := map[string]any{"description": desc}
	switch sec.Rule {
	case "basic_auth":
		// Authorization: Basic base64(user:pass) —— 解出用户名/口令，登录工具才好用。
		raw, err := base64.StdEncoding.DecodeString(sec.Match)
		if err != nil {
			return nil, false
		}
		user, pass, ok := strings.Cut(string(raw), ":")
		if !ok || user == "" {
			return nil, false
		}
		item["type"] = "basic"
		item["username"] = user
		item["password"] = pass
	case "database_url":
		item["type"] = "database"
		item["token"] = sec.Match
	default:
		item["type"] = sec.Rule
		item["token"] = sec.Match
	}
	return item, true
}

// authItemKey 用「类型+用户名+口令/令牌」做去重键（忽略描述）。
func authItemKey(m map[string]any) string {
	get := func(k string) string {
		if v, ok := m[k].(string); ok {
			return v
		}
		return ""
	}
	return get("type") + "\x00" + get("username") + "\x00" + get("password") + "\x00" + get("token")
}

// maskSecret 只回显首尾少量字符，避免把完整凭据写进对话记录。
func maskSecret(s string) string {
	r := []rune(s)
	if len(r) <= 8 {
		return "***"
	}
	return string(r[:3]) + "…" + string(r[len(r)-4:])
}

// reverseSamplesOverview 为本任务生成极简样本台账，直接进 planner 态势：
// 只带「有样本 / 有没有凭据候选 / 反编译是否可用」这三个决策信号，细节走 reverse_*。
func (t *ToolSet) reverseSamplesOverview() []map[string]any {
	if t.taskID <= 0 || getReverseAccess() == nil {
		return nil
	}
	samples, err := getReverseAccess().ListReverseSamples(t.taskID)
	if err != nil || len(samples) == 0 {
		return nil
	}
	const cap = 8
	out := make([]map[string]any, 0, cap)
	for _, s := range samples {
		if len(out) >= cap {
			break
		}
		item := map[string]any{"id": s.ID, "filename": s.Filename, "kind": s.Kind}
		if s.SecretCount > 0 {
			item["secret_count"] = s.SecretCount
		}
		if s.DecompileStatus != "" {
			item["decompile"] = s.DecompileStatus
			if s.DecompileEngine != "" {
				item["engine"] = s.DecompileEngine
			}
		}
		out = append(out, item)
	}
	return out
}

// trimReverseMeta 把 metadata JSON 裁剪到可进上下文的大小：节区/导入/字符串/URL
// 都是长数组，原样下发会吃掉大量 token，这里保留「足够做判断」的前 N 项。
func trimReverseMeta(raw json.RawMessage) map[string]any {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return map[string]any{}
	}
	trimList := func(key string, n int) {
		if arr, ok := m[key].([]any); ok && len(arr) > n {
			m[key] = arr[:n]
			m[key+"_truncated"] = len(arr) - n
		}
	}
	trimList("sections", 40)
	trimList("imports", 30)
	trimList("exports", 50)
	trimList("strings_top", 60)
	trimList("urls", 30)
	trimList("domains", 30)
	trimList("mitigations", 20)
	trimList("permissions", 40)
	trimList("exported_components", 30)
	return m
}

func truncateRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	return string(runes[:max]) + "…"
}
