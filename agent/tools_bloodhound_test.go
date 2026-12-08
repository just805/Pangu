package agent

import (
	"archive/zip"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/just805/pangu/db"
)

func TestDomainWithinScope(t *testing.T) {
	scopes := []string{"corp.example.com", "example.org"}
	cases := []struct {
		host string
		want bool
	}{
		{"corp.example.com", true},
		{"dc01.corp.example.com", true},
		{"DC01.CORP.EXAMPLE.COM.", true},
		{"evilcorp.example.com", false}, // 不是 corp.example.com 的子域
		{"example.org", true},
		{"a.example.org", true},
		{"example.net", false},
		{"", false},
	}
	for _, c := range cases {
		if got := domainWithinScope(c.host, scopes); got != c.want {
			t.Errorf("domainWithinScope(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

const bhComputersJSON = `[
 {"ObjectIdentifier":"S-1","Properties":{"name":"DC01.CORP.Example.com","domain":"corp.example.com","operatingsystem":"Windows Server 2019","enabled":true}},
 {"ObjectIdentifier":"S-2","Properties":{"name":"WEB01.corp.example.com","domain":"corp.example.com","enabled":false}}
]`

func TestReadBloodHoundFromDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "computers.json"), []byte(bhComputersJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	files, err := readBloodHoundInput(dir)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := parseBHComputers(files["computers.json"])
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 2 || cs[0].ObjectIdentifier != "S-1" {
		t.Fatalf("computers 解析不符: %+v", cs)
	}
}

func TestReadBloodHoundFromZip(t *testing.T) {
	zipPath := filepath.Join(t.TempDir(), "bh.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("20261208/computers.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(bhComputersJSON)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	files, err := readBloodHoundInput(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["computers.json"]; !ok {
		t.Fatal("zip 内 computers.json 未被读取")
	}
}

// zip 条目名含 .. 时必须拒绝（即便我们不解压到磁盘）。
func TestReadBloodHoundZipSlipRejected(t *testing.T) {
	zipPath := filepath.Join(t.TempDir(), "evil.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, _ := zw.Create("../evil/computers.json")
	_, _ = w.Write([]byte(bhComputersJSON))
	_ = zw.Close()
	_ = f.Close()

	if _, err := readBloodHoundInput(zipPath); err == nil {
		t.Fatal("含 ../ 的 zip 条目应被拒绝")
	}
}

func TestReadBloodHoundRejectsUnknownAndEmpty(t *testing.T) {
	zipPath := filepath.Join(t.TempDir(), "empty.zip")
	f, _ := os.Create(zipPath)
	zw := zip.NewWriter(f)
	w, _ := zw.Create("notes.txt")
	_, _ = w.Write([]byte("hi"))
	_ = zw.Close()
	_ = f.Close()
	if _, err := readBloodHoundInput(zipPath); err == nil {
		t.Fatal("没有 BloodHound JSON 的 zip 应报错")
	}
}

// ACL 关键权限过滤：只放行真正能提权/横向的权限，其余丢弃。
func TestBHACLRight(t *testing.T) {
	cases := []struct {
		raw       string
		wantRight string
		wantOK    bool
	}{
		{"GenericAll", "GenericAll", true},
		{"genericall", "GenericAll", true},
		{"WriteDacl", "WriteDACL", true},
		{"Write-DACL", "WriteDACL", true},
		{"WriteOwner", "WriteOwner", true},
		{"User-Force-Change-Password", "ForceChangePassword", true},
		{"AddKeyCredentialLink", "AddKeyCredentialLink", true},
		{"AllExtendedRights", "AllExtendedRights", true},
		{"ReadLAPSPassword", "ReadLAPSPassword", true},
		{"DCSync", "DCSync", true},
		{"AddMember", "AddMember", true},
		{"ReadProperty", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		right, _, ok := bhACLRight(c.raw)
		if ok != c.wantOK || right != c.wantRight {
			t.Errorf("bhACLRight(%q) = (%q,%v), want (%q,%v)", c.raw, right, ok, c.wantRight, c.wantOK)
		}
	}
	if bhACLTechnique("DCSync") != "T1003.006" {
		t.Error("DCSync 应归凭据访问 T1003.006")
	}
	if bhACLTechnique("GenericAll") != "T1098" {
		t.Error("其它 ACL 关键边应归 T1098")
	}
}

// DC 判定三条信号（显式 isdc / DN 落在 Domain Controllers OU / 组成员）与内置 SID 过滤。
func TestBHDCAndWellKnownSID(t *testing.T) {
	var dc bhComputer
	dc.Properties.DistinguishedName = "CN=DC01,OU=Domain Controllers,DC=CORP,DC=LOCAL"
	if !bhIsDC(dc, nil) {
		t.Error("DN 落在 Domain Controllers OU 应判为 DC")
	}
	var member bhComputer
	member.ObjectIdentifier = "S-DC"
	if !bhIsDC(member, map[string]bool{"S-DC": true}) {
		t.Error("DOMAIN CONTROLLERS 组成员应判为 DC")
	}
	var plain bhComputer
	plain.ObjectIdentifier = "S-WEB"
	if bhIsDC(plain, map[string]bool{"S-DC": true}) {
		t.Error("普通主机不应判为 DC")
	}
	yes := true
	var explicit bhComputer
	explicit.Properties.IsDC = &yes
	if !bhIsDC(explicit, nil) {
		t.Error("显式 isdc=true 应判为 DC")
	}

	for _, sid := range []string{"S-1-5-32-544", "S-1-5-18", "S-1-5-11", "S-1-1-0"} {
		if !bhWellKnownSID(sid) {
			t.Errorf("%s 应判为内置/系统 SID", sid)
		}
	}
	for _, sid := range []string{"S-1-5-21-1-2-3-1001", ""} {
		if bhWellKnownSID(sid) {
			t.Errorf("%s 不应判为内置 SID", sid)
		}
	}
}

// 真实 DB：范围内计算机入资产图、范围外跳过、会话/特权组写事实。
func TestIngestBloodHoundDB(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	ctx := context.Background()
	task, err := d.CreateTask("ad ingest", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	as := d.Assets()
	if _, err := as.AddAgentScope(task.ID, "root_domain", "corp.example.com", "test", "agent"); err != nil {
		t.Fatalf("配置任务 scope: %v", err)
	}
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("computers.json", `[
	 {"ObjectIdentifier":"S-1","Aces":[
	   {"PrincipalSID":"U-1","PrincipalType":"User","RightName":"GenericAll","IsInherited":false},
	   {"PrincipalSID":"U-1","PrincipalType":"User","RightName":"ReadProperty","IsInherited":false}
	 ],"LocalAdmins":{"Collected":true,"Results":[
	   {"ObjectIdentifier":"U-1","ObjectType":"User"},
	   {"ObjectIdentifier":"S-1-5-32-544","ObjectType":"Group"}
	 ]},"Properties":{"name":"DC01.corp.example.com","domain":"corp.example.com",
	   "distinguishedname":"CN=DC01,OU=Domain Controllers,DC=CORP,DC=EXAMPLE,DC=COM","enabled":true}},
	 {"ObjectIdentifier":"S-2","Aces":[
	   {"PrincipalSID":"U-1","PrincipalType":"User","RightName":"WriteDACL","IsInherited":true}
	 ],"LocalAdmins":{"Collected":true,"Results":[
	   {"ObjectIdentifier":"U-1","ObjectType":"User"}
	 ]},"Properties":{"name":"WEB01.corp.example.com","domain":"corp.example.com","enabled":true}},
	 {"ObjectIdentifier":"S-9","Aces":[
	   {"PrincipalSID":"U-1","PrincipalType":"User","RightName":"DCSync","IsInherited":false}
	 ],"LocalAdmins":{"Collected":true,"Results":[
	   {"ObjectIdentifier":"U-1","ObjectType":"User"}
	 ]},"Properties":{"name":"ATTACKER.evil.example.com","domain":"evil.example.com","enabled":true}}
	]`)
	write("users.json", `[{"ObjectIdentifier":"U-1","Properties":{"name":"alice","domain":"corp.example.com"}}]`)
	write("sessions.json", `[{"UserSID":"U-1","ComputerSID":"S-1","ComputerName":"DC01.corp.example.com"}]`)
	write("groups.json", `[{"ObjectIdentifier":"G-1","Properties":{"name":"DOMAIN ADMINS@CORP.EXAMPLE.COM","domain":"corp.example.com"},
	 "Members":[{"ObjectIdentifier":"U-1","PrincipalType":"User"}]}]`)
	write("domains.json", `[{"ObjectIdentifier":"D-1","Aces":[
	   {"PrincipalSID":"U-1","PrincipalType":"User","RightName":"DCSync","IsInherited":false}
	 ],"Properties":{"name":"CORP.EXAMPLE.COM","domain":"corp.example.com"}}]`)

	tset := &ToolSet{ts: d.Exploration(task.ExplorationID), as: as, cs: d.Companies(), worker: "test"}
	tset.SetTaskID(task.ID)
	raw, _ := json.Marshal(map[string]any{"file_path": dir, "root_domain": "corp.example.com"})
	res, err := tset.ingestBloodHound().Call(ctx, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("解析结果失败: %v", err)
	}
	if got := int(out["in_scope"].(float64)); got != 2 {
		t.Fatalf("in_scope=%d want 2 (%v)", got, out)
	}
	if got := int(out["skipped_out_of_scope"].(float64)); got != 1 {
		t.Fatalf("skipped_out_of_scope=%d want 1 (%v)", got, out)
	}

	assets, err := as.QueryByType("subdomain", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, a := range assets {
		have[strings.ToLower(a.Domain)] = true
	}
	if !have["dc01.corp.example.com"] || !have["web01.corp.example.com"] {
		t.Fatalf("范围内计算机未入资产图: %v", have)
	}
	if have["attacker.evil.example.com"] {
		t.Fatal("范围外计算机不应入库")
	}

	facts, _ := tset.ts.ListByKind(db.KindFact, 100)
	if len(facts) == 0 {
		t.Fatal("应写入会话/特权组事实")
	}

	// ACL 关键边：DC01.GenericAll + WEB01.WriteDACL(继承) + 域 DCSync，范围外主机不写。
	if got := int(out["acl_edges"].(float64)); got != 3 {
		t.Fatalf("acl_edges=%d want 3 (%v)", got, out)
	}
	if got := int(out["acl_facts_written"].(float64)); got != 3 {
		t.Fatalf("acl_facts_written=%d want 3 (%v)", got, out)
	}
	if got := int(out["acl_ignored_rights"].(float64)); got != 1 {
		t.Fatalf("acl_ignored_rights=%d want 1（ReadProperty 应被忽略）(%v)", got, out)
	}
	var aclGeneric, aclDCSync bool
	for _, f := range facts {
		var p map[string]any
		_ = json.Unmarshal(f.Payload, &p)
		s, _ := p["summary"].(string)
		if strings.Contains(s, "GenericAll") && strings.Contains(s, "dc01.corp.example.com") {
			aclGeneric = true
		}
		if strings.Contains(s, "DCSync") {
			aclDCSync = true
		}
		if strings.Contains(s, "attacker.evil.example.com") {
			t.Fatalf("范围外主机的 ACL 不应成事实: %s", s)
		}
	}
	if !aclGeneric || !aclDCSync {
		t.Fatalf("ACL 事实缺失: GenericAll=%v DCSync=%v", aclGeneric, aclDCSync)
	}

	// DC 事实：仅 S-1（distinguishedname 落在 Domain Controllers OU）写一条「DC：<fqdn>」。
	if got := int(out["dc_hosts"].(float64)); got != 1 {
		t.Fatalf("dc_hosts=%d want 1 (%v)", got, out)
	}
	// 本地管理员：S-1/S-2 各一条；内置 S-1-5-32-544 跳过；范围外 S-9 不写。
	if got := int(out["local_admins_facts_written"].(float64)); got != 2 {
		t.Fatalf("local_admins_facts_written=%d want 2 (%v)", got, out)
	}
	var dcFact, dc01LA, web01LA bool
	for _, f := range facts {
		var p map[string]any
		_ = json.Unmarshal(f.Payload, &p)
		s, _ := p["summary"].(string)
		typ, _ := p["ad_type"].(string)
		switch {
		case typ == "dc" && strings.Contains(s, "DC：dc01.corp.example.com"):
			dcFact = true
		case typ == "localadmin" && strings.Contains(s, "dc01.corp.example.com"):
			dc01LA = true
		case typ == "localadmin" && strings.Contains(s, "web01.corp.example.com"):
			web01LA = true
		}
		if typ == "localadmin" && strings.Contains(s, "S-1-5-32-544") {
			t.Errorf("内置 SID 不应写本地管理员事实: %s", s)
		}
		if typ == "localadmin" && strings.Contains(s, "attacker.evil.example.com") {
			t.Errorf("范围外主机不应写本地管理员事实: %s", s)
		}
	}
	if !dcFact || !dc01LA || !web01LA {
		t.Fatalf("DC/本地管理员事实缺失: dc=%v dc01LA=%v web01LA=%v", dcFact, dc01LA, web01LA)
	}

	// ad_type 是报告层分组的依据（DC/本地管理员/会话/成员/ACL），必须落进 payload。
	wantTypes := map[string]bool{"dc": false, "localadmin": false, "session": false, "group": false, "acl": false}
	for _, f := range facts {
		var p map[string]any
		_ = json.Unmarshal(f.Payload, &p)
		if ty, _ := p["ad_type"].(string); ty != "" {
			wantTypes[ty] = true
		}
	}
	for ty, ok := range wantTypes {
		if !ok {
			t.Errorf("事实 payload 缺少 ad_type=%q", ty)
		}
	}
}
