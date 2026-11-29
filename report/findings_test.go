package report

import (
	"strings"
	"testing"
	"time"

	"github.com/just805/pangu/db"
)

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
