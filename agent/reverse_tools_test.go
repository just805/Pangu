package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/just805/pangu/db"
)

// fakeReverseAccess 是 reverseAccess 的内存桩：验证工具输出裁剪与来源/规则过滤。
type fakeReverseAccess struct {
	samples []*db.ReverseSample
	secrets []db.ReverseSecret
	file    string
	hits    []ReverseSearchHit
}

func (f *fakeReverseAccess) ListReverseSamples(int64) ([]*db.ReverseSample, error) {
	return f.samples, nil
}
func (f *fakeReverseAccess) GetReverseSample(taskID, id int64) (*db.ReverseSample, error) {
	for _, s := range f.samples {
		if s.ID == id && s.TaskID == taskID {
			return s, nil
		}
	}
	return nil, nil
}
func (f *fakeReverseAccess) ListReverseSecrets(int64) ([]db.ReverseSecret, error) {
	return f.secrets, nil
}
func (f *fakeReverseAccess) ReadDecompiledFile(int64, int64, string, int) (string, bool, error) {
	return f.file, false, nil
}
func (f *fakeReverseAccess) SearchDecompiled(int64, int64, string, int) ([]ReverseSearchHit, error) {
	return f.hits, nil
}
func (f *fakeReverseAccess) SandboxRun(taskID, id int64) (*db.ReverseSample, error) {
	for _, s := range f.samples {
		if s.ID == id && s.TaskID == taskID {
			s.SandboxStatus = "done"
			s.SandboxResult = json.RawMessage(`{"exit_code":0,"trace_available":false}`)
			return s, nil
		}
	}
	return nil, nil
}
func (f *fakeReverseAccess) DecompileSample(taskID, id int64, engine string) (*db.ReverseSample, error) {
	for _, s := range f.samples {
		if s.ID == id && s.TaskID == taskID {
			if engine == "" || engine == "auto" {
				engine = "jadx"
			}
			s.DecompileStatus = "running"
			s.DecompileEngine = engine
			return s, nil
		}
	}
	return nil, nil
}

func newReverseToolSet() *ToolSet {
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(7)
	return ts
}

// resultText 把工具结果拼成纯文本，便于断言。
func resultText(res actool.Result) string {
	var b strings.Builder
	for _, c := range res.Content {
		b.WriteString(c.Text)
	}
	return b.String()
}

// 未注入 reverseAccess 时，工具必须给出可执行的错误而不是 nil 解引用。
func TestReverseToolsUnavailableWithoutAccess(t *testing.T) {
	old := getReverseAccess()
	SetReverseAccess(nil)
	t.Cleanup(func() { SetReverseAccess(old) })

	ts := newReverseToolSet()
	res, err := ts.reverseListSamples().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.IsError || !strings.Contains(resultText(res), "不可用") {
		t.Fatalf("expected unavailable error, got %+v", res)
	}
}

func TestReverseListSamplesAndSecrets(t *testing.T) {
	old := getReverseAccess()
	fake := &fakeReverseAccess{
		samples: []*db.ReverseSample{{
			ID: 3, TaskID: 7, Filename: "client.exe", Kind: "pe", SizeBytes: 1024,
			Status: "analyzed", SecretCount: 2, DecompileStatus: "done", DecompileEngine: "ghidra",
			Metadata: json.RawMessage(`{"format":"PE","signed":true,"urls":["https://a.example"]}`),
		}},
		secrets: []db.ReverseSecret{
			{SampleID: 3, Rule: "aws-key", Match: "AKIA...", Source: "binary", Confidence: 0.9},
			{SampleID: 3, Rule: "password", Match: "p@ss", Source: "decompile", Confidence: 0.5},
		},
	}
	SetReverseAccess(fake)
	t.Cleanup(func() { SetReverseAccess(old) })

	ts := newReverseToolSet()
	res, err := ts.reverseListSamples().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("list samples failed: %v %+v", err, res)
	}
	if !strings.Contains(resultText(res), "ghidra") || !strings.Contains(resultText(res), "client.exe") {
		t.Fatalf("sample row missing fields: %s", resultText(res))
	}

	res, err = ts.reverseSecrets().Call(context.Background(), json.RawMessage(`{"sample_id":3,"source":"decompile"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("secrets failed: %v %+v", err, res)
	}
	if strings.Contains(resultText(res), "AKIA") {
		t.Fatalf("source filter not applied: %s", resultText(res))
	}
	if !strings.Contains(resultText(res), `"total":1`) {
		t.Fatalf("expected exactly one decompile secret: %s", resultText(res))
	}
}

func TestReverseToolsRequireTaskContext(t *testing.T) {
	old := getReverseAccess()
	SetReverseAccess(&fakeReverseAccess{})
	t.Cleanup(func() { SetReverseAccess(old) })

	ts := NewToolSet(nil, "worker") // taskID 未设置
	res, err := ts.reverseAnalyze().Call(context.Background(), json.RawMessage(`{"sample_id":1}`), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("expected error outside task context, got %+v", res)
	}
}

// 凭据候选转资产 auth 条目：basic 解出用户名/口令，私钥等不可导入的规则跳过。
func TestSecretToAuthItem(t *testing.T) {
	basic := db.ReverseSecret{Rule: "basic_auth", Match: base64.StdEncoding.EncodeToString([]byte("admin:p@ss")), Source: "binary"}
	item, ok := secretToAuthItem(basic, "app.exe")
	if !ok || item["type"] != "basic" || item["username"] != "admin" || item["password"] != "p@ss" {
		t.Fatalf("basic item=%v ok=%v", item, ok)
	}

	tok := db.ReverseSecret{Rule: "github_token", Match: "ghp_1234567890abcdef", Source: "decompile"}
	item, ok = secretToAuthItem(tok, "app.exe")
	if !ok || item["type"] != "github_token" || item["token"] != "ghp_1234567890abcdef" {
		t.Fatalf("token item=%v ok=%v", item, ok)
	}

	if _, ok := secretToAuthItem(db.ReverseSecret{Rule: "private_key", Match: "-----BEGIN PRIVATE KEY-----"}, "app.exe"); ok {
		t.Fatal("private_key 不应被导入")
	}
	if _, ok := secretToAuthItem(db.ReverseSecret{Rule: "internal_url", Match: "http://10.0.0.1/x"}, "app.exe"); ok {
		t.Fatal("internal_url 不应被导入")
	}
}

func TestAuthItemKeyAndMask(t *testing.T) {
	a := map[string]any{"type": "basic", "username": "u", "password": "p", "description": "x"}
	b := map[string]any{"type": "basic", "username": "u", "password": "p", "description": "y"}
	if authItemKey(a) != authItemKey(b) {
		t.Fatal("描述不同不应影响去重键")
	}
	if maskSecret("short") != "***" || maskSecret("AKIA1234567890") != "AKI…7890" {
		t.Fatalf("mask=%q %q", maskSecret("short"), maskSecret("AKIA1234567890"))
	}
}

// 沙箱摘要：统计高频系统调用、只保留关键行为行、截断输出，且绝不回传原始轨迹。
func TestSummarizeSandboxResult(t *testing.T) {
	trace := strings.Join([]string{
		`1234  10:00:00.000001 execve("/tmp/run/sample", ["/tmp/run/sample"], 0x7ffd /* 10 vars */) = 0`,
		`1234  10:00:00.000002 openat(AT_FDCWD, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3`,
		`1234  10:00:00.000003 openat(AT_FDCWD, "/tmp/run/payload.bin", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 4`,
		`1234  10:00:00.000004 openat(AT_FDCWD, "/etc/hosts", O_RDONLY) = 5`,
		`1234  10:00:00.000005 socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = 6`,
		`1234  10:00:00.000006 connect(6, {sa_family=AF_INET, sin_port=htons(4444), sin_addr=inet_addr("203.0.113.9")}, 16) = -1 ENETUNREACH`,
		`1234  10:00:00.000007 +++ exited with 0 +++`,
		`10:00:00.000008 clone(child_stack=0, flags=SIGCHLD) = 1235`,
	}, "\n")
	raw, _ := json.Marshal(map[string]any{
		"image": "alpine:3", "exit_code": 3, "trace_available": true,
		"stdout": strings.Repeat("A", 3000), "trace_log": trace,
		"files": []string{"trace.log"}, "dropped_files": []string{"run/payload.bin"},
	})
	got := summarizeSandboxResult(raw)
	if got == nil {
		t.Fatal("非空结果不应返回 nil")
	}
	if _, rawLeaked := got["trace_log"]; rawLeaked {
		t.Fatal("摘要不应回传原始轨迹")
	}
	if got["trace_lines"] != 8 {
		t.Fatalf("trace_lines=%v", got["trace_lines"])
	}
	top, ok := got["trace_top_syscalls"].([]map[string]any)
	if !ok || len(top) == 0 || top[0]["syscall"] != "openat" || top[0]["count"] != 3 {
		t.Fatalf("top syscalls=%v", got["trace_top_syscalls"])
	}
	notable, _ := got["trace_notable"].([]string)
	joined := strings.Join(notable, "\n")
	for _, want := range []string{"execve", "payload.bin", "connect", "clone"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("notable 缺少 %q：%v", want, notable)
		}
	}
	if strings.Contains(joined, "ld.so.cache") || strings.Contains(joined, "exited with") {
		t.Fatalf("notable 混入低价值行：%v", notable)
	}
	if s, _ := got["stdout"].(string); len(s) <= sandboxSummaryOutCap || !strings.HasSuffix(s, "…") {
		t.Fatalf("stdout 未截断：%d", len(s))
	}
	if summarizeSandboxResult(json.RawMessage(`{}`)) != nil {
		t.Fatal("空结果应返回 nil（避免把未执行误读为退出码 0）")
	}
}

// 不带 asset_id 时只预览，不写库；且输出里不能出现完整凭据。
func TestReverseImportSecretsPreviewOnly(t *testing.T) {
	old := getReverseAccess()
	fake := &fakeReverseAccess{
		samples: []*db.ReverseSample{{ID: 5, TaskID: 7, Filename: "client.exe", Kind: "pe"}},
		secrets: []db.ReverseSecret{
			{SampleID: 5, Rule: "github_token", Match: "ghp_1234567890abcdef", Source: "binary", Confidence: 0.95},
			{SampleID: 5, Rule: "generic_secret", Match: "weakpass123", Source: "binary", Confidence: 0.5},
		},
	}
	SetReverseAccess(fake)
	t.Cleanup(func() { SetReverseAccess(old) })

	ts := newReverseToolSet()
	res, err := ts.reverseImportSecrets().Call(context.Background(), json.RawMessage(`{"sample_id":5}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("import preview failed: %v %+v", err, res)
	}
	body := resultText(res)
	if strings.Contains(body, "ghp_1234567890abcdef") {
		t.Fatalf("preview 泄露完整凭据: %s", body)
	}
	if !strings.Contains(body, `"preview_only":true`) || !strings.Contains(body, `"candidates":1`) {
		t.Fatalf("preview 语义不对: %s", body)
	}
}

// reverse_decompile 把样本置为 running 并回显引擎，模型据此轮询状态。
func TestReverseDecompileAsyncTrigger(t *testing.T) {
	old := getReverseAccess()
	fake := &fakeReverseAccess{samples: []*db.ReverseSample{{ID: 9, TaskID: 7, Filename: "app.apk", Kind: "apk"}}}
	SetReverseAccess(fake)
	t.Cleanup(func() { SetReverseAccess(old) })

	ts := newReverseToolSet()
	res, err := ts.reverseDecompile().Call(context.Background(), json.RawMessage(`{"sample_id":9,"engine":"jadx"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("decompile failed: %v %+v", err, res)
	}
	body := resultText(res)
	if !strings.Contains(body, `"decompile_status":"running"`) || !strings.Contains(body, `"engine":"jadx"`) {
		t.Fatalf("unexpected body: %s", body)
	}
}
