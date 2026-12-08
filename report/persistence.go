package report

import (
	"fmt"
	"strings"

	"github.com/just805/pangu/db"
)

// 保持项清除清单（P0）渲染：Word 与 Markdown 同源（A17 原则）。
// 数据来自 db.persistence_items；无数据时调用方不出章。

func persistenceStatusCN(s string) string {
	switch s {
	case db.PersistencePending:
		return "待清除"
	case db.PersistenceCleaned:
		return "已清除·待复核"
	case db.PersistenceVerified:
		return "已验证"
	case db.PersistenceWaived:
		return "人工豁免"
	default:
		return s
	}
}

func persistenceKindCN(k string) string {
	switch k {
	case "account":
		return "账号"
	case "scheduled_task":
		return "计划任务"
	case "service":
		return "服务"
	case "autorun":
		return "自启项"
	case "ssh_key":
		return "SSH 公钥"
	case "webshell":
		return "WebShell"
	case "db_object":
		return "数据库对象"
	case "acl":
		return "域 ACL"
	case "wmi_subscription":
		return "WMI 订阅"
	default:
		return "其他"
	}
}

func persistenceUnresolved(items []db.PersistenceItem) int {
	n := 0
	for _, it := range items {
		if it.Status == db.PersistencePending || it.Status == db.PersistenceCleaned {
			n++
		}
	}
	return n
}

// writePersistenceDocx 渲染「九、保持项清除清单」章。
func writePersistenceDocx(d *Docx, items []db.PersistenceItem) {
	unresolved := persistenceUnresolved(items)
	d.P(fmt.Sprintf("本章登记测试过程中在目标上临时落地的持久化机制及其清除状态，共 %d 项，其中未清除/未验证 %d 项。",
		len(items), unresolved))
	if unresolved > 0 {
		d.P(fmt.Sprintf("【警示】交付时仍有 %d 项保持项未清除或未验证，需立即处置；未处置不得视为完成交付。", unresolved))
	}
	rows := make([][]string, 0, len(items))
	for i, it := range items {
		loc := it.Location
		if it.Technique != "" {
			loc += "（" + it.Technique + "）"
		}
		ev := it.CleanupEvidence
		if ev == "" {
			ev = it.VerifyEvidence
		}
		if it.Status == db.PersistenceWaived {
			ev = "豁免：" + it.WaiverReason
		}
		rows = append(rows, []string{
			fmt.Sprint(i + 1),
			persistenceKindCN(it.Kind),
			persistenceCell(loc),
			strings.ToUpper(it.Risk),
			persistenceStatusCN(it.Status),
			persistenceCell(ev),
		})
	}
	d.Table([]string{"#", "类型", "位置 / 技术", "风险", "状态", "清除/复核证据"}, rows)
}

// writePersistenceMarkdown 渲染 Markdown 版「九、保持项清除清单」章（与 Word 同源）。
func writePersistenceMarkdown(b *strings.Builder, items []db.PersistenceItem) {
	unresolved := persistenceUnresolved(items)
	fmt.Fprintf(b, "本章登记测试过程中在目标上临时落地的持久化机制及其清除状态，共 %d 项，其中未清除/未验证 %d 项。\n\n",
		len(items), unresolved)
	if unresolved > 0 {
		fmt.Fprintf(b, "> **警示**：交付时仍有 %d 项保持项未清除或未验证，需立即处置；未处置不得视为完成交付。\n\n", unresolved)
	}
	b.WriteString("| # | 类型 | 位置 / 技术 | 风险 | 状态 | 清除/复核证据 |\n|---|---|---|---|---|---|\n")
	for i, it := range items {
		loc := it.Location
		if it.Technique != "" {
			loc += "（" + it.Technique + "）"
		}
		ev := it.CleanupEvidence
		if ev == "" {
			ev = it.VerifyEvidence
		}
		if it.Status == db.PersistenceWaived {
			ev = "豁免：" + it.WaiverReason
		}
		fmt.Fprintf(b, "| %d | %s | %s | %s | %s | %s |\n",
			i+1, persistenceKindCN(it.Kind), mdCell(clipRunes(loc, 200)),
			strings.ToUpper(it.Risk), persistenceStatusCN(it.Status), mdCell(clipRunes(ev, 200)))
	}
	b.WriteString("\n")
}

// persistenceCell 裁剪表格单元格，避免超长文本撑爆 Word 表格。
func persistenceCell(s string) string {
	return clipRunes(strings.TrimSpace(s), 200)
}
