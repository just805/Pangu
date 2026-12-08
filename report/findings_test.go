package report

import (
	"strings"
	"testing"
	"time"

	"github.com/just805/pangu/db"
)

// 单漏洞 Markdown（md-zip/poc-zip）与总报告同源：传入复测记录时渲染该小节。
func TestSingleFindingMarkdownIncludesRetest(t *testing.T) {
	f := &db.DBFinding{ID: 7, Name: "演示漏洞", Severity: "high", VulnClass: "rce"}
	md := SingleFindingMarkdown(f, time.Unix(1763400000, 0).UTC(),
		&db.FindingRetest{Verdict: "reproduced", Summary: "同一 PoC 仍可触发", CreatedAt: time.Unix(1763400000, 0).UTC()})
	if !strings.Contains(md, "**复测记录**") || !strings.Contains(md, "已复现") ||
		!strings.Contains(md, "同一 PoC 仍可触发") {
		t.Fatalf("单漏洞报告缺少复测记录: %s", md)
	}
	// 不传复测时保持原样，不输出空小节。
	if plain := SingleFindingMarkdown(f, time.Unix(1763400000, 0).UTC()); strings.Contains(plain, "复测记录") {
		t.Fatalf("无复测记录时不应输出小节")
	}
}

func TestFindingUnverified(t *testing.T) {
	cases := []struct {
		name string
		f    *db.DBFinding
		want bool
	}{
		{"高危无证据无流量", &db.DBFinding{Severity: "high"}, true},
		{"严重有证据文本", &db.DBFinding{Severity: "critical", Evidence: "curl → 200"}, false},
		{"高危有流量", &db.DBFinding{Severity: "high", TrafficCount: 1}, false},
		{"中危无证据不算", &db.DBFinding{Severity: "medium"}, false},
		{"低危无证据不算", &db.DBFinding{Severity: "low"}, false},
	}
	for _, c := range cases {
		if got := FindingUnverified(c.f); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestFindingsMarkdownSeparatesUnverified(t *testing.T) {
	fs := []*db.DBFinding{
		{ID: 1, Severity: "high", Name: "SQL 注入", Evidence: "curl → 200"},
		{ID: 2, Severity: "high", Name: "命令执行"},
		{ID: 3, Severity: "low", Name: "信息泄露"},
	}
	md := FindingsMarkdown(fs, time.Now())
	if !strings.Contains(md, "未验证 1 条") {
		t.Fatalf("汇总摘要缺少未验证计数:\n%s", md)
	}
	if !strings.Contains(md, "命令执行（未验证）") {
		t.Fatalf("未验证高危缺少标记:\n%s", md)
	}
	if strings.Contains(md, "SQL 注入（未验证）") {
		t.Fatalf("已证实漏洞不应被标记:\n%s", md)
	}
}

// C5 证据分级：只读 proof/verification 绑定与证据文本，不重放、不改 status。
func TestFindingVerifyTier(t *testing.T) {
	cases := []struct {
		name string
		f    *db.DBFinding
		want string
	}{
		{"高危仅有 proof 绑定", &db.DBFinding{Severity: "high",
			TrafficBindings: []db.FindingTrafficBinding{{Role: "proof"}}}, FindingTierVerified},
		{"中危有 verification 绑定也算已证实", &db.DBFinding{Severity: "medium",
			TrafficBindings: []db.FindingTrafficBinding{{Role: "verification"}}}, FindingTierVerified},
		{"高危只有 supporting 绑定", &db.DBFinding{Severity: "high", Evidence: "截图描述",
			TrafficBindings: []db.FindingTrafficBinding{{Role: "supporting"}}}, FindingTierNeedsReview},
		{"高危只有 evidence 文本", &db.DBFinding{Severity: "high", Evidence: "curl → 200"}, FindingTierNeedsReview},
		{"高危只有 baseline 绑定", &db.DBFinding{Severity: "critical", TrafficCount: 1,
			TrafficBindings: []db.FindingTrafficBinding{{Role: "baseline"}}}, FindingTierNeedsReview},
		{"高危无证据无流量", &db.DBFinding{Severity: "critical"}, FindingTierUnverified},
		{"中危无证据不标注", &db.DBFinding{Severity: "medium"}, ""},
		{"低危无证据不标注", &db.DBFinding{Severity: "low"}, ""},
		{"nil 不标注", nil, ""},
	}
	for _, c := range cases {
		if got := FindingVerifyTier(c.f); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

// 导出页各格式与任务报告同源分级：md-single / md-zip / docx-zip / CSV 都要标注。
func TestFindingsExportMarksEvidenceTiers(t *testing.T) {
	fs := []*db.DBFinding{
		{ID: 1, Name: "已证实漏洞", Severity: "high", Evidence: "curl → 200",
			TrafficBindings: []db.FindingTrafficBinding{{Role: "proof"}}},
		{ID: 2, Name: "待复核漏洞", Severity: "high", Evidence: "仅截图描述"},
		{ID: 3, Name: "未验证漏洞", Severity: "critical"},
	}

	md := FindingsMarkdown(fs, time.Now())
	for _, want := range []string{
		"已证实 1 条", "待复核 1 条", "未验证 1 条",
		"- **证据状态**：已证实（有 proof/verification 级流量证据）",
		"- **证据状态**：待复核（仅有文字或辅助证据",
		"- **证据状态**：未验证（缺少证据文本与流量绑定",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("汇总 Markdown missing %q:\n%s", want, head(md))
		}
	}

	single := SingleFindingMarkdown(fs[1], time.Now())
	if !strings.Contains(single, "- **证据状态**：待复核（") {
		t.Errorf("单条 Markdown 缺待复核标注:\n%s", head(single))
	}

	csv := string(FindingsCSV(fs))
	if !strings.Contains(csv, "证据状态") || !strings.Contains(csv, "已证实（有 proof/verification 级流量证据）") {
		t.Errorf("CSV missing 证据状态 column:\n%s", head(csv))
	}

	doc := docXML(t, BuildFindingDocx(FindingDocxInput{Finding: fs[1], GeneratedAt: time.Now()}))
	if !strings.Contains(doc, "证据状态:待复核（仅有文字或辅助证据") {
		t.Errorf("单漏洞 Word 缺证据状态行")
	}
}

// Word 与 Markdown 必须同源标注「已证实/待复核/未验证」，章首统计与逐条证据状态都要出现。
func TestTaskReportsMarkEvidenceTiers(t *testing.T) {
	in := TaskDocxInput{
		Title:       "T",
		GeneratedAt: time.Now(),
		Findings: []*db.DBFinding{
			{ID: 1, Name: "已证实漏洞", Severity: "high", Evidence: "curl → 200",
				TrafficBindings: []db.FindingTrafficBinding{{Role: "proof"}}},
			{ID: 2, Name: "待复核漏洞", Severity: "high", Evidence: "仅截图描述"},
			{ID: 3, Name: "未验证漏洞", Severity: "critical"},
		},
	}
	md := TaskMarkdown(in)
	for _, want := range []string{
		"已证实 1 条", "待复核 1 条", "未验证 1 条",
		"- **证据状态**：已证实（有 proof/verification 级流量证据）",
		"- **证据状态**：待复核（仅有文字或辅助证据",
		"- **证据状态**：未验证（缺少证据文本与流量绑定",
		"未验证漏洞（未验证）",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, head(md))
		}
	}
	doc := docXML(t, BuildTaskDocx(in))
	// Meta 的标签与值是两个 run（XML 里隔开），分别断言。
	for _, want := range []string{
		"已证实 1 条", "待复核 1 条", "未验证 1 条",
		"证据状态：", "已证实（有 proof/verification 级流量证据）", "待复核（仅有文字或辅助证据",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("docx missing %q", want)
		}
	}
}
