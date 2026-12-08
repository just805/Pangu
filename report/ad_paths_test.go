package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/just805/pangu/db"
)

func adFact(kind, adType, summary string) *db.Node {
	payload := map[string]any{"kind": kind, "summary": summary, "technique": "T1098"}
	if adType != "" {
		payload["ad_type"] = adType
	}
	raw, _ := json.Marshal(payload)
	return &db.Node{Kind: db.KindFact, Payload: raw}
}

// AD 事实按 ad_type 分组；历史事实缺 ad_type 时按摘要前缀回退；非 AD 事实忽略。
func TestBuildADPathsGroupsByCategory(t *testing.T) {
	facts := []*db.Node{
		adFact("ad", "dc", "DC：dc01.corp.example.com"),
		adFact("ad", "localadmin", "AD 本地管理员：alice 是 web01.corp.example.com 的本地管理员"),
		adFact("ad", "session", "AD 会话：用户 alice 登录到 dc01.corp.example.com"),
		adFact("ad", "group", "AD 成员关系：用户 alice 属于特权组 DOMAIN ADMINS"),
		adFact("ad", "acl", "AD ACL：alice 对 dc01.corp.example.com 拥有 GenericAll（完全控制）"),
		// 历史事实：ad_type 上线前写入，只能靠前缀归类。
		adFact("ad", "", "DC：dc02.corp.example.com"),
		adFact("ad", "", "AD 本地管理员：bob 是 file01.corp.example.com 的本地管理员"),
		adFact("ad", "", "AD ACL：alice 对 corp.example.com 拥有 DCSync（可复制域凭据哈希）"),
		adFact("ad", "", "AD 域信息：corp.example.com 域名"),
		// 非 AD 事实不应进章。
		adFact("web", "", "网页指纹：nginx"),
	}
	p := BuildADPaths(facts)
	if p == nil {
		t.Fatal("有 AD 事实时不应返回 nil")
	}
	if len(p.DCs) != 2 || len(p.LocalAdmins) != 2 || len(p.Sessions) != 1 || len(p.Groups) != 1 ||
		len(p.ACLs) != 2 || len(p.Other) != 1 {
		t.Fatalf("分组不符: dcs=%d localadmins=%d sessions=%d groups=%d acls=%d other=%d",
			len(p.DCs), len(p.LocalAdmins), len(p.Sessions), len(p.Groups), len(p.ACLs), len(p.Other))
	}
	if p.Count() != 9 {
		t.Fatalf("Count=%d want 9", p.Count())
	}
	// 排序稳定：ACL 两条按摘要升序。
	if !strings.Contains(p.ACLs[0].Summary, "DCSync") {
		t.Errorf("ACL 应按摘要排序，首条应为 DCSync，实际 %q", p.ACLs[0].Summary)
	}
}

func TestBuildADPathsNilWithoutFacts(t *testing.T) {
	if BuildADPaths(nil) != nil {
		t.Error("没有事实时应返回 nil（报告省略该章）")
	}
	if BuildADPaths([]*db.Node{adFact("web", "", "普通网页事实")}) != nil {
		t.Error("只有非 AD 事实时应返回 nil")
	}
	if BuildADPaths([]*db.Node{{Kind: db.KindFact, Payload: json.RawMessage("{bad json")}}) != nil {
		t.Error("坏 payload 应被忽略")
	}
}

func sampleADPaths() *ADPaths {
	return &ADPaths{
		DCs:         []ADPathLine{{Summary: "DC：dc01.corp.example.com", Technique: "T1018"}},
		LocalAdmins: []ADPathLine{{Summary: "AD 本地管理员：alice 是 web01.corp.example.com 的本地管理员", Technique: "T1078.002"}},
		Sessions:    []ADPathLine{{Summary: "AD 会话：用户 alice 登录到 dc01.corp.example.com", Technique: "T1087"}},
		Groups:      []ADPathLine{{Summary: "AD 成员关系：用户 alice 属于特权组 DOMAIN ADMINS", Technique: "T1087"}},
		ACLs: []ADPathLine{
			{Summary: "AD ACL：alice 对 dc01.corp.example.com 拥有 GenericAll（完全控制）", Technique: "T1098"},
			{Summary: "AD ACL：alice 对 corp.example.com 拥有 DCSync（可复制域凭据哈希）", Technique: "T1003.006"},
		},
	}
}

// 有 AD 线索时 Word/Markdown 同源出章。
func TestADPathsChapterRender(t *testing.T) {
	in := TaskDocxInput{Title: "T", GeneratedAt: time.Now(), ADPaths: sampleADPaths()}
	doc := complianceDocText(t, in)
	for _, want := range []string{
		"五、AD 域暴露与权限路径", "5.1 域控主机", "5.2 域内会话", "5.3 特权组成员",
		"5.4 本地管理员", "5.5 关键 ACL 边", "DC：dc01.corp.example.com",
		"GenericAll", "DCSync", "线索而不是已利用的漏洞",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("Word 报告缺少 %q", want)
		}
	}
	md := TaskMarkdown(in)
	for _, want := range []string{
		"## 五、AD 域暴露与权限路径", "### 5.2 域内会话", "### 5.4 本地管理员",
		"- AD ACL：alice 对 corp.example.com 拥有 DCSync", "- DC：dc01.corp.example.com",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("Markdown 报告缺少 %q", want)
		}
	}
}

// 无 AD 线索时不出章（兼容历史任务）；模板显式关闭时 Word 也不出章。
func TestADPathsChapterOmitted(t *testing.T) {
	in := TaskDocxInput{Title: "T", GeneratedAt: time.Now()}
	if doc := complianceDocText(t, in); strings.Contains(doc, "AD 域暴露与权限路径") {
		t.Error("无 AD 线索时 Word 不应出章")
	}
	if md := TaskMarkdown(in); strings.Contains(md, "AD 域暴露与权限路径") {
		t.Error("无 AD 线索时 Markdown 不应出章")
	}

	off := TaskDocxInput{Title: "T", GeneratedAt: time.Now(), ADPaths: sampleADPaths(),
		Sections: map[string]bool{"ad_paths": false}}
	if doc := complianceDocText(t, off); strings.Contains(doc, "AD 域暴露与权限路径") {
		t.Error("模板关闭 ad_paths 时 Word 不应出章")
	}
}
