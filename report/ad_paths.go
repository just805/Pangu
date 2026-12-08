package report

// AD 域暴露与权限路径章（AD 图谱入库 P1）。
//
// 数据来自探索图里 kind=ad 的事实（agent/tools_bloodhound.go 写入）：域内会话、
// 特权组成员、关键 ACL 边。本章只做「线索投影」——这些是可达路径的线索，不是
// 已利用的漏洞；是否可利用仍需在授权范围内动态验证并经受拦截链。

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"

	"github.com/just805/pangu/db"
)

// ADPathLine 是一条 AD 线索（摘要 + ATT&CK 编号）。
type ADPathLine struct {
	Summary   string `json:"summary"`
	Technique string `json:"technique,omitempty"`
}

// ADPaths 是「AD 域暴露与权限路径」章的数据，按类别分组。
type ADPaths struct {
	DCs         []ADPathLine `json:"dcs,omitempty"`          // 域控主机（高价值目标）
	LocalAdmins []ADPathLine `json:"local_admins,omitempty"` // 本机本地管理员
	Sessions    []ADPathLine `json:"sessions,omitempty"`     // 域内会话：用户 → 主机
	Groups      []ADPathLine `json:"groups,omitempty"`       // 特权组成员
	ACLs        []ADPathLine `json:"acls,omitempty"`         // 关键 ACL 边
	Other       []ADPathLine `json:"other,omitempty"`        // 其他 AD 线索
}

// Empty 报告据此判断是否出章：没有 AD 线索的历史任务不该凭空多出一章。
func (p *ADPaths) Empty() bool {
	return p == nil || (len(p.DCs) == 0 && len(p.LocalAdmins) == 0 && len(p.Sessions) == 0 &&
		len(p.Groups) == 0 && len(p.ACLs) == 0 && len(p.Other) == 0)
}

// Count 返回线索总条数（章首概述用）。
func (p *ADPaths) Count() int {
	if p == nil {
		return 0
	}
	return len(p.DCs) + len(p.LocalAdmins) + len(p.Sessions) + len(p.Groups) + len(p.ACLs) + len(p.Other)
}

// adPathCategory 归一化类别：优先用 payload.ad_type，缺失时按摘要前缀回退
// （兼容 ad_type 上线前写入的历史事实）。
func adPathCategory(adType, summary string) string {
	switch strings.ToLower(strings.TrimSpace(adType)) {
	case "dc", "localadmin", "session", "group", "acl":
		return strings.ToLower(strings.TrimSpace(adType))
	}
	switch {
	case strings.HasPrefix(summary, "DC："):
		return "dc"
	case strings.HasPrefix(summary, "AD 本地管理员"):
		return "localadmin"
	case strings.HasPrefix(summary, "AD 会话"):
		return "session"
	case strings.HasPrefix(summary, "AD 成员关系"):
		return "group"
	case strings.HasPrefix(summary, "AD ACL"):
		return "acl"
	}
	return "other"
}

// BuildADPaths 把 kind=ad 的探索事实投影成报告章数据。只读现有事实，不写库；
// 没有 AD 事实时返回 nil（报告省略该章）。
func BuildADPaths(facts []*db.Node) *ADPaths {
	p := &ADPaths{}
	for _, n := range facts {
		if n == nil || len(n.Payload) == 0 {
			continue
		}
		var pl struct {
			Summary   string `json:"summary"`
			Kind      string `json:"kind"`
			ADType    string `json:"ad_type"`
			Technique string `json:"technique"`
		}
		if err := json.Unmarshal(n.Payload, &pl); err != nil {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(pl.Kind), "ad") {
			continue
		}
		summary := strings.TrimSpace(pl.Summary)
		if summary == "" {
			continue
		}
		line := ADPathLine{Summary: summary, Technique: strings.TrimSpace(pl.Technique)}
		switch adPathCategory(pl.ADType, summary) {
		case "dc":
			p.DCs = append(p.DCs, line)
		case "localadmin":
			p.LocalAdmins = append(p.LocalAdmins, line)
		case "session":
			p.Sessions = append(p.Sessions, line)
		case "group":
			p.Groups = append(p.Groups, line)
		case "acl":
			p.ACLs = append(p.ACLs, line)
		default:
			p.Other = append(p.Other, line)
		}
	}
	if p.Empty() {
		return nil
	}
	// 事实入库顺序不稳定，按摘要排序让报告可复现。
	for _, lines := range [][]ADPathLine{p.DCs, p.LocalAdmins, p.Sessions, p.Groups, p.ACLs, p.Other} {
		sort.SliceStable(lines, func(i, j int) bool { return lines[i].Summary < lines[j].Summary })
	}
	return p
}

// writeADPathsDocx 渲染「AD 域暴露与权限路径」章（Word）。
func writeADPathsDocx(d *Docx, p *ADPaths) {
	if p == nil {
		return
	}
	d.P("本章基于 BloodHound 采集的 AD 图谱（域控主机、本机本地管理员、域内会话、特权组成员、关键 ACL 边），" +
		"用于说明域内横向移动与提权的可行路径。这些是线索而不是已利用的漏洞：" +
		"是否可利用仍需在授权范围内动态验证，任何实际动作都必须经受平台拦截链。")
	d.P("本章共 " + strconv.Itoa(p.Count()) + " 条线索：域控主机 " + strconv.Itoa(len(p.DCs)) +
		" 条、本地管理员 " + strconv.Itoa(len(p.LocalAdmins)) +
		" 条、域内会话 " + strconv.Itoa(len(p.Sessions)) +
		" 条、特权组成员 " + strconv.Itoa(len(p.Groups)) + " 条、关键 ACL 边 " + strconv.Itoa(len(p.ACLs)) +
		" 条、其他 " + strconv.Itoa(len(p.Other)) + " 条。")

	sections := []struct {
		title string
		lines []ADPathLine
	}{
		{"5.1 域控主机（高价值目标）", p.DCs},
		{"5.2 域内会话（横向移动线索）", p.Sessions},
		{"5.3 特权组成员（提权线索）", p.Groups},
		{"5.4 本地管理员（横向移动线索）", p.LocalAdmins},
		{"5.5 关键 ACL 边（权限配置线索）", p.ACLs},
		{"5.6 其他 AD 线索", p.Other},
	}
	for _, sec := range sections {
		if len(sec.lines) == 0 {
			continue
		}
		d.H2(sec.title)
		for _, l := range sec.lines {
			d.P("• " + l.Summary)
		}
	}
}

// writeADPathsMarkdown 渲染同章的 Markdown 版（与 Word 同源）。
func writeADPathsMarkdown(b *strings.Builder, p *ADPaths) {
	if p == nil {
		return
	}
	b.WriteString("## 五、AD 域暴露与权限路径\n\n")
	b.WriteString("本章基于 BloodHound 采集的 AD 图谱（域控主机、本机本地管理员、域内会话、特权组成员、关键 ACL 边），" +
		"用于说明域内横向移动与提权的可行路径。这些是线索而不是已利用的漏洞：" +
		"是否可利用仍需在授权范围内动态验证，任何实际动作都必须经受平台拦截链。\n\n")
	b.WriteString("本章共 " + strconv.Itoa(p.Count()) + " 条线索：域控主机 " + strconv.Itoa(len(p.DCs)) +
		" 条、本地管理员 " + strconv.Itoa(len(p.LocalAdmins)) +
		" 条、域内会话 " + strconv.Itoa(len(p.Sessions)) +
		" 条、特权组成员 " + strconv.Itoa(len(p.Groups)) + " 条、关键 ACL 边 " + strconv.Itoa(len(p.ACLs)) +
		" 条、其他 " + strconv.Itoa(len(p.Other)) + " 条。\n\n")

	sections := []struct {
		title string
		lines []ADPathLine
	}{
		{"5.1 域控主机（高价值目标）", p.DCs},
		{"5.2 域内会话（横向移动线索）", p.Sessions},
		{"5.3 特权组成员（提权线索）", p.Groups},
		{"5.4 本地管理员（横向移动线索）", p.LocalAdmins},
		{"5.5 关键 ACL 边（权限配置线索）", p.ACLs},
		{"5.6 其他 AD 线索", p.Other},
	}
	for _, sec := range sections {
		if len(sec.lines) == 0 {
			continue
		}
		b.WriteString("### " + sec.title + "\n\n")
		for _, l := range sec.lines {
			b.WriteString("- " + l.Summary + "\n")
		}
		b.WriteString("\n")
	}
}
