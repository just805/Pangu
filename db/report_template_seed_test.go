package db

import (
	"context"
	"testing"
)

// resetReportTemplateSeeds 清掉报告模板种子的历史痕迹（共享测试库）。
func resetReportTemplateSeeds(t *testing.T, d *DB) {
	t.Helper()
	_, _ = d.Exec(`DELETE FROM report_templates WHERE name = ANY($1)`, reportTemplateSeedNames())
	_, _ = d.Exec(`DELETE FROM settings WHERE key IN ('report_templates_v1','report_templates_v2')`)
}

// 内置报告模板目录本身的结构约束（不依赖数据库）。
func TestBuiltinReportTemplatesCatalog(t *testing.T) {
	if len(builtinReportTemplates) == 0 {
		t.Fatal("builtin report templates is empty")
	}
	seen := map[string]bool{}
	for _, tpl := range builtinReportTemplates {
		if tpl.name == "" || tpl.pageHeader == "" || tpl.classification == "" {
			t.Errorf("模板 %q 的 name/page_header/classification 不能为空", tpl.name)
		}
		if seen[tpl.name] {
			t.Errorf("重复的模板名 %q", tpl.name)
		}
		seen[tpl.name] = true
		// 红队模板的核心口径：打击链与覆盖矩阵开启，合规/源码扫描关闭。
		if !tpl.sections["attack_chain"] {
			t.Errorf("模板 %q 应开启 attack_chain（打击链是红队报告主轴）", tpl.name)
		}
		if !tpl.sections["coverage"] {
			t.Errorf("模板 %q 应开启 coverage（覆盖矩阵）", tpl.name)
		}
		if tpl.sections["compliance"] || tpl.sections["code_scan"] {
			t.Errorf("模板 %q 应关闭 compliance/code_scan", tpl.name)
		}
	}
}

func TestSeedBuiltinReportTemplates(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	resetReportTemplateSeeds(t, d)
	defer resetReportTemplateSeeds(t, d)

	if err := d.seedBuiltinReportTemplates(); err != nil {
		t.Fatalf("seed: %v", err)
	}
	list, err := d.ReportTemplates().List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var got *ReportTemplate
	for i := range list {
		if list[i].Name == builtinReportTemplates[0].name {
			got = &list[i]
			break
		}
	}
	if got == nil {
		t.Fatalf("内置红队报告模板未种入：%q", builtinReportTemplates[0].name)
	}
	// 默认不自动启用：种子只进入列表，不抢默认。
	if got.IsDefault {
		t.Fatal("内置报告模板不应被设为默认（默认不自动启用）")
	}
	if !got.Sections["attack_chain"] || got.Sections["compliance"] {
		t.Fatalf("种子模板 sections 不符：%+v", got.Sections)
	}
	if got.Classification != builtinReportTemplates[0].classification {
		t.Fatalf("密级=%q want %q", got.Classification, builtinReportTemplates[0].classification)
	}

	// 幂等：flag 已 done，再跑不新增。
	before := len(list)
	if err := d.seedBuiltinReportTemplates(); err != nil {
		t.Fatalf("second seed: %v", err)
	}
	after, _ := d.ReportTemplates().List(context.Background())
	if len(after) != before {
		t.Fatalf("重复种子不应新增：before=%d after=%d", before, len(after))
	}
}

// 存量实例升级时：用户已有同名模板（改过）不被覆盖，且 flag 置 done 后不复活。
func TestSeedBuiltinReportTemplatesKeepsUserEdits(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	resetReportTemplateSeeds(t, d)
	defer resetReportTemplateSeeds(t, d)

	name := builtinReportTemplates[0].name
	ctx := context.Background()
	userSections := map[string]bool{"attack_chain": false}
	if _, err := d.ReportTemplates().Create(ctx, ReportTemplate{
		Name:       name,
		PageHeader: "用户自定义页眉",
		Sections:   userSections,
	}); err != nil {
		t.Fatalf("pre-create template: %v", err)
	}
	if err := d.seedBuiltinReportTemplates(); err != nil {
		t.Fatalf("seed: %v", err)
	}
	list, err := d.ReportTemplates().List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got *ReportTemplate
	for i := range list {
		if list[i].Name == name {
			got = &list[i]
			break
		}
	}
	if got == nil {
		t.Fatal("pre-created template disappeared")
	}
	if got.PageHeader != "用户自定义页眉" || got.Sections["attack_chain"] {
		t.Fatalf("播种覆盖了用户内容：%+v", got)
	}
	if v, _, _ := d.GetSetting("report_templates_v1"); v != "done" {
		t.Fatalf("report_templates_v1 flag=%q want done", v)
	}
}
