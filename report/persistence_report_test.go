package report

import (
	"strings"
	"testing"
	"time"

	"github.com/just805/pangu/db"
)

// 保持项清除清单章：有数据出章且标注未清除项；无数据不出章（兼容历史任务）。
func TestPersistenceChapterRender(t *testing.T) {
	items := []db.PersistenceItem{
		{ID: 1, Kind: "scheduled_task", Location: "10.0.0.5: root crontab", Risk: "high",
			Status: db.PersistencePending, CreatedEvidence: "traffic:42"},
		{ID: 2, Kind: "ssh_key", Location: "/root/.ssh/authorized_keys", Risk: "medium",
			Status: db.PersistenceVerified, CleanupEvidence: "已删行", VerifyEvidence: "grep 无命中"},
	}
	in := TaskDocxInput{
		Title:            "红队评估报告",
		GeneratedAt:      time.Now(),
		PersistenceItems: items,
	}
	doc := complianceDocText(t, in)
	for _, want := range []string{"保持项清除清单", "待清除", "已验证", "未清除"} {
		if !strings.Contains(doc, want) {
			t.Errorf("Word 报告缺少 %q", want)
		}
	}

	md := TaskMarkdown(in)
	for _, want := range []string{"## 十、保持项清除清单", "待清除", "已验证"} {
		if !strings.Contains(md, want) {
			t.Errorf("Markdown 报告缺少 %q", want)
		}
	}
}

func TestPersistenceChapterOmittedWithoutData(t *testing.T) {
	in := TaskDocxInput{Title: "普通报告", GeneratedAt: time.Now()}
	if doc := complianceDocText(t, in); strings.Contains(doc, "保持项清除清单") {
		t.Error("无保持项数据时不应出章")
	}
	if md := TaskMarkdown(in); strings.Contains(md, "保持项清除清单") {
		t.Error("无保持项数据时 Markdown 不应出章")
	}
}
