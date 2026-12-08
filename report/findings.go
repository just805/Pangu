package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/just805/pangu/db"
)

// 发现页「导出」用的渲染:把一批 findings 表行渲染成汇总 Markdown、单条 Markdown、
// 或 CSV。JSON 由 server 层直接用 DTO 序列化,不在此处。

// sortFindingsForExport 按严重等级降序、再按时间倒序排,与汇总报告的分组一致。
func sortFindingsForExport(fs []*db.DBFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := sevRank[fs[i].Severity], sevRank[fs[j].Severity]
		if ri != rj {
			return ri < rj // sevRank 越小越严重
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
}

// findingTitle 取漏洞可读标题:名称 → 类别 → 「未分类」。
func findingTitle(f *db.DBFinding) string {
	return nz(f.Name, nz(f.VulnClass, "未分类"))
}

// FindingUnverified 判断高危发现是否缺证据：证据文本为空且未绑定任何流量。
// 与评测基线（db/eval.go）和收尾守卫同一口径。报告据此把「已证实」与「未验证」
// 分开标注——未验证不等于无风险，但也不能和已证实漏洞混在一张统计里。
func FindingUnverified(f *db.DBFinding) bool {
	if f == nil {
		return false
	}
	sev := strings.ToLower(strings.TrimSpace(f.Severity))
	if sev != "critical" && sev != "high" {
		return false
	}
	return strings.TrimSpace(f.Evidence) == "" && f.TrafficCount == 0 && len(f.TrafficBindings) == 0
}

// findingTitleWithEvidence 给未验证的高危发现加醒目标记（报告标题用）。
func findingTitleWithEvidence(f *db.DBFinding) string {
	title := findingTitle(f)
	if FindingUnverified(f) {
		return title + "（未验证）"
	}
	return title
}

// 证据分级（C5 只读自检）：只读现有 proof/verification 流量绑定与证据文本，
// 不重放请求、不新增 findings.status 枚举，仅决定报告里怎么标注。
const (
	FindingTierVerified    = "verified"     // 有 proof/verification 级流量绑定
	FindingTierNeedsReview = "needs_review" // 高危但只有文字/辅助证据
	FindingTierUnverified  = "unverified"   // 高危且既无证据文本也无流量绑定
)

// FindingVerifyTier 判定单条发现的证据强度：
//   - verified：存在 proof/verification 角色的流量绑定，结论有可复现证据支撑；
//   - unverified：高危且证据文本为空、也没有任何流量绑定（与 FindingUnverified 同口径）；
//   - needs_review：高危但只有文字或辅助证据（baseline/supporting），缺 proof/verification 绑定；
//   - ""：中低危且无机械证据，不标注——避免给信息级发现在报告里刷满「待复核」。
func FindingVerifyTier(f *db.DBFinding) string {
	if f == nil {
		return ""
	}
	// 列表查询用 EXISTS 带出的快速标记；导出场景则直接看绑定明细。
	if f.HasVerifyTraffic {
		return FindingTierVerified
	}
	for _, b := range f.TrafficBindings {
		switch strings.ToLower(strings.TrimSpace(b.Role)) {
		case "proof", "verification":
			return FindingTierVerified
		}
	}
	if FindingUnverified(f) {
		return FindingTierUnverified
	}
	sev := strings.ToLower(strings.TrimSpace(f.Severity))
	if sev == "critical" || sev == "high" {
		return FindingTierNeedsReview
	}
	return ""
}

// FindingVerifyLabel 把分级翻成报告可直接展示的中文说明（Word 与 Markdown 共用）。
func FindingVerifyLabel(tier string) string {
	switch tier {
	case FindingTierVerified:
		return "已证实（有 proof/verification 级流量证据）"
	case FindingTierNeedsReview:
		return "待复核（仅有文字或辅助证据，缺 proof/verification 级流量绑定）"
	case FindingTierUnverified:
		return "未验证（缺少证据文本与流量绑定，结论待复核）"
	}
	return ""
}

// findingVerifySummary 生成漏洞明细章首的证据分级统计句。
// 全为中低危且无机械证据时返回空串（此时不打扰读者）。
func findingVerifySummary(fs []*db.DBFinding) string {
	var verified, needsReview, unverified int
	for _, f := range fs {
		switch FindingVerifyTier(f) {
		case FindingTierVerified:
			verified++
		case FindingTierNeedsReview:
			needsReview++
		case FindingTierUnverified:
			unverified++
		}
	}
	if verified+needsReview+unverified == 0 {
		return ""
	}
	parts := make([]string, 0, 3)
	if verified > 0 {
		parts = append(parts, fmt.Sprintf("已证实 %d 条", verified))
	}
	if needsReview > 0 {
		parts = append(parts, fmt.Sprintf("待复核 %d 条", needsReview))
	}
	if unverified > 0 {
		parts = append(parts, fmt.Sprintf("未验证 %d 条", unverified))
	}
	return fmt.Sprintf("本章共 %d 条发现：%s。已证实=有 proof/verification 级流量证据；"+
		"待复核/未验证不等于无风险，修复优先级需人工确认。", len(fs), strings.Join(parts, "、"))
}

// FindingsMarkdown 把一批 findings 整合成一份汇总报告(摘要 + 按严重等级分组,
// 每条含类别/状态/所属任务/证据/详细报告)。
func FindingsMarkdown(fs []*db.DBFinding, generatedAt time.Time) string {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var b strings.Builder
	b.WriteString("# 漏洞发现汇总报告\n\n")
	fmt.Fprintf(&b, "- **生成时间**：%s\n", generatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **发现总数**：%d 个\n\n", len(items))

	// 摘要:各严重等级计数 + 证据分级（C5 只读自检，与任务报告同口径）。
	counts := map[string]int{}
	var verified, needsReview, unverified int
	for _, f := range items {
		counts[f.Severity]++
		switch FindingVerifyTier(f) {
		case FindingTierVerified:
			verified++
		case FindingTierNeedsReview:
			needsReview++
		case FindingTierUnverified:
			unverified++
		}
	}
	b.WriteString("## 摘要\n\n")
	b.WriteString("| 严重等级 | 数量 |\n| --- | --- |\n")
	for _, s := range []struct{ key, label string }{
		{"critical", "严重"}, {"high", "高危"}, {"medium", "中危"}, {"low", "低危"},
	} {
		fmt.Fprintf(&b, "| %s | %d |\n", s.label, counts[s.key])
	}
	if verified+needsReview+unverified > 0 {
		parts := make([]string, 0, 3)
		if verified > 0 {
			parts = append(parts, fmt.Sprintf("已证实 %d 条", verified))
		}
		if needsReview > 0 {
			parts = append(parts, fmt.Sprintf("待复核 %d 条", needsReview))
		}
		if unverified > 0 {
			parts = append(parts, fmt.Sprintf("未验证 %d 条", unverified))
		}
		fmt.Fprintf(&b, "\n> 证据分级：%s（已证实=有 proof/verification 级流量证据；"+
			"待复核/未验证不等于无风险）。\n", strings.Join(parts, "、"))
	}
	b.WriteString("\n")

	if len(items) == 0 {
		b.WriteString("_无匹配的漏洞。_\n")
		return cleanText(b.String())
	}

	b.WriteString("## 漏洞明细\n\n")
	for i, f := range items {
		fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), findingTitleWithEvidence(f))
		if f.VulnClass != "" {
			fmt.Fprintf(&b, "- **类别**：%s\n", f.VulnClass)
		}
		fmt.Fprintf(&b, "- **状态**：%s\n", nz(f.Status, "pending"))
		if tier := FindingVerifyTier(f); tier != "" {
			fmt.Fprintf(&b, "- **证据状态**：%s\n", FindingVerifyLabel(tier))
		}
		if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
			fmt.Fprintf(&b, "- **所属任务**：%s\n", desc)
		}
		fmt.Fprintf(&b, "- **发现时间**：%s\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
		if w := strings.TrimSpace(f.Worker); w != "" {
			fmt.Fprintf(&b, "- **发现者**：%s\n", w)
		}
		if s := strings.TrimSpace(f.Summary); s != "" {
			fmt.Fprintf(&b, "%s\n\n", s)
		}
		if e := strings.TrimSpace(f.Evidence); e != "" {
			fmt.Fprintf(&b, "**证据 / PoC：**\n\n```\n%s\n```\n\n", e)
		}
		if rep := strings.TrimSpace(f.Report); rep != "" {
			b.WriteString("**详细报告：**\n\n")
			b.WriteString(rep)
			b.WriteString("\n\n")
		}
		b.WriteString(findingTrafficMarkdown(f, false))
		b.WriteString("---\n\n")
	}
	return b.String()
}

// SingleFindingMarkdown 渲染单条漏洞为一份独立 Markdown(用于「一漏洞一文件」打包)。
// retests 可选：传入时渲染与总报告同源的「复测记录」小节。
func SingleFindingMarkdown(f *db.DBFinding, generatedAt time.Time, retests ...*db.FindingRetest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# [%s] %s\n\n", strings.ToUpper(nz(f.Severity, "info")), findingTitleWithEvidence(f))
	if f.VulnClass != "" {
		fmt.Fprintf(&b, "- **类别**：%s\n", f.VulnClass)
	}
	fmt.Fprintf(&b, "- **严重等级**：%s\n", nz(f.Severity, "info"))
	fmt.Fprintf(&b, "- **状态**：%s\n", nz(f.Status, "pending"))
	if tier := FindingVerifyTier(f); tier != "" {
		fmt.Fprintf(&b, "- **证据状态**：%s\n", FindingVerifyLabel(tier))
	}
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		fmt.Fprintf(&b, "- **所属任务**：%s\n", desc)
	}
	fmt.Fprintf(&b, "- **发现时间**：%s\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **生成时间**：%s\n\n", generatedAt.Format("2006-01-02 15:04:05"))
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(&b, "## 概述\n\n%s\n\n", s)
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fmt.Fprintf(&b, "## 证据\n\n```\n%s\n```\n\n", e)
	}
	if rep := strings.TrimSpace(f.Report); rep != "" {
		b.WriteString("## 详细报告\n\n")
		b.WriteString(rep)
		b.WriteString("\n")
	}
	b.WriteString(findingTrafficMarkdown(f, true))
	writeRetestMarkdown(&b, retests)
	return cleanText(b.String())
}

var unsafeFilenameChars = regexp.MustCompile(`[^\p{Han}\p{L}\p{N}._-]+`)

// FindingFilename 为「一漏洞一文件」生成安全的 .md 文件名,形如
// `critical_SQL注入_#123.md`。去掉路径分隔符与控制字符,避免 zip 内非法路径。
func FindingFilename(f *db.DBFinding) string {
	sev := nz(f.Severity, "info")
	title := findingTitle(f)
	name := fmt.Sprintf("%s_%s_#%d", sev, title, f.ID)
	name = unsafeFilenameChars.ReplaceAllString(cleanText(name), "_")
	name = strings.Trim(name, "._")
	if name == "" {
		name = fmt.Sprintf("finding_%d", f.ID)
	}
	// 防御性:再剥一层路径,杜绝 zip slip。
	name = path.Base(name)
	// 按字节硬截断会把汉字劈成非法 UTF-8，zip 便不置 UTF-8 标志位，
	// Windows/WinRAR 按 CP437 解码整串乱码；这里按字符边界截断。
	name = truncateUTF8(name, 120)
	return name + ".md"
}

// FindingsCSV 把一批 findings 渲染成 CSV(带 UTF-8 BOM,便于 Excel 正确识别中文)。
// 不含大段 report/evidence 全文,只放摘要类字段;需要全文用 Markdown/JSON 导出。
func FindingsCSV(fs []*db.DBFinding) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF") // UTF-8 BOM
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"ID", "名称", "类别", "严重等级", "状态", "所属任务", "发现时间", "概述", "流量证据数量", "流量证据ID", "证据状态"})
	for _, f := range items {
		_ = w.Write([]string{
			fmt.Sprintf("%d", f.ID),
			findingTitle(f),
			f.VulnClass,
			nz(f.Severity, "info"),
			nz(f.Status, "pending"),
			f.TaskDescription,
			f.CreatedAt.Format("2006-01-02 15:04:05"),
			strings.TrimSpace(f.Summary),
			fmt.Sprint(len(f.TrafficBindings)), findingTrafficIDs(f),
			FindingVerifyLabel(FindingVerifyTier(f)),
		})
	}
	w.Flush()
	return buf.Bytes()
}

func findingTrafficIDs(f *db.DBFinding) string {
	ids := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		ids = append(ids, fmt.Sprint(b.ID))
	}
	return strings.Join(ids, ",")
}

func findingTrafficMarkdown(f *db.DBFinding, attachments bool) string {
	stale := f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion
	if len(f.TrafficBindings) == 0 && !stale {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n## 关联流量证据\n\n")
	fmt.Fprintf(&out, "证据版本：%d；绑定数量：%d。\n\n", f.EvidenceVersion, len(f.TrafficBindings))
	if stale {
		out.WriteString("证据已变更，详细报告待更新。\n\n")
	}
	for i, b := range f.TrafficBindings {
		fmt.Fprintf(&out, "%d. **证据 #%d · %s** — `%s %s`，状态码 %d\n", i+1, b.ID, b.Role, b.Snapshot.Method, strings.ReplaceAll(b.Snapshot.URL, "`", "%60"), b.Snapshot.Status)
		if b.Note != "" {
			fmt.Fprintf(&out, "   %s\n", strings.ReplaceAll(b.Note, "\n", "\n   "))
		}
		if attachments {
			fmt.Fprintf(&out, "   [请求报文](evidence/%d/%d/request.http) · [响应报文](evidence/%d/%d/response.http)\n", f.ID, b.ID, f.ID, b.ID)
		}
	}
	out.WriteString("\n")
	return out.String()
}
