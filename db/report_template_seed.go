package db

import (
	"context"
	"fmt"
)

// 内置报告模板：红队评估版（路线图「红队报告模板」落地的第一部分）。
//
// 报告模板只控制「渲染参数」（页眉/密级/章节开关），不改数据、不新增渲染逻辑。
// 红队评估报告与常规渗透报告的差异在于：以「攻击路径（打击链）」和「覆盖矩阵」
// 为主轴，弱化面向合规的等保/CIS 核查章与源码静态扫描章，因此这里显式关掉
// compliance / code_scan，其余章节保持开启。
//
// 种子策略与 Playbook/拦截规则同款：settings flag 记批次，插过即跳过；同名模板
// 已存在（用户改过或删过）时不覆盖、不复活。**不设默认**——模板只进入列表，
// 由用户在「系统设置 → 报告模板」里选择启用，升级不会改变任何存量实例的导出行为。
type builtinReportTemplate struct {
	name           string
	pageHeader     string
	classification string
	sections       map[string]bool
}

var builtinReportTemplates = []builtinReportTemplate{{
	name:           "红队评估报告（打击链 · 覆盖矩阵 · 逆向附录）",
	pageHeader:     "红队安全评估报告",
	classification: "机密",
	sections: map[string]bool{
		"exec_summary": true,  // 一、评估概览
		"coverage":     true,  // 覆盖矩阵（红队报告的「测了什么/没测什么」）
		"attack_chain": true,  // 攻击路径（打击链叙事）
		"ad_paths":     true,  // AD 域暴露与权限路径（有 AD 线索才出章）
		"reverse":      true,  // 客户端/二进制分析
		"appendices":   true,  // 附录资产清单
		"persistence":  true,  // 保持项清除清单（P0）
		"compliance":   false, // 红队报告通常不含等保/CIS 合规核查
		"code_scan":    false, // 非白盒评估不展示源码静态扫描章
	},
},
}

// reportTemplateSeedNames 返回内置报告模板名列表（v2 补键按名定位用）。
func reportTemplateSeedNames() []string {
	names := make([]string, 0, len(builtinReportTemplates))
	for _, tpl := range builtinReportTemplates {
		names = append(names, tpl.name)
	}
	return names
}

// seedBuiltinReportTemplates 种子内置报告模板。独立批次 flag，存量实例升级时
// 补种新模板；同名模板已存在则跳过（不覆盖用户修改）。
func (d *DB) seedBuiltinReportTemplates() error {
	const flag = "report_templates_v1"
	if v, _, _ := d.GetSetting(flag); v == "done" {
		return nil
	}
	ctx := context.Background()
	store := d.ReportTemplates()
	for _, tpl := range builtinReportTemplates {
		var exists bool
		if err := d.QueryRowContext(ctx,
			`SELECT EXISTS(SELECT 1 FROM report_templates WHERE name=$1)`, tpl.name).Scan(&exists); err != nil {
			return fmt.Errorf("report template %q: %w", tpl.name, err)
		}
		if exists {
			continue
		}
		if _, err := store.Create(ctx, ReportTemplate{
			Name:           tpl.name,
			PageHeader:     tpl.pageHeader,
			Classification: tpl.classification,
			Sections:       tpl.sections,
		}); err != nil {
			return fmt.Errorf("report template %q: %w", tpl.name, err)
		}
	}
	return d.SetSetting(flag, "done")
}

// seedBuiltinReportTemplatesV2 给存量实例（v1 已 done）的内置模板补 persistence
// 章节键。仅在 key 缺失时补 true——不覆盖用户显式设置。新装实例 v1 已含该键，
// 这里等同幂等空操作。
func (d *DB) seedBuiltinReportTemplatesV2() error {
	const flag = "report_templates_v2"
	if v, _, _ := d.GetSetting(flag); v == "done" {
		return nil
	}
	ctx := context.Background()
	names := reportTemplateSeedNames()
	if _, err := d.ExecContext(ctx, `
UPDATE report_templates
SET sections = CASE WHEN sections ? 'persistence' THEN sections
                    ELSE sections || '{"persistence": true}'::jsonb END,
    updated_at = now()
WHERE name = ANY($1)`, names); err != nil {
		return fmt.Errorf("report templates v2 persistence key: %w", err)
	}
	return d.SetSetting(flag, "done")
}
