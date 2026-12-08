package agent

// ═══ AD 图谱入库（BloodHound → 资产图/探索事实，P0）═══
//
// 输入是 bloodhound-python 产出的 zip 或目录（computers/users/groups/sessions JSON）。
// 输出：授权范围内的计算机并入资产图（subdomain，自动挂 root_domain）；会话与关键
// 组成员关系写成探索事实（fact），锚定到对应主机资产，供 planner 后续复用。
//
// 安全底线：
//   - fail-closed：root_domain 必须落在任务授权范围内，否则整次拒绝；
//   - 范围外计算机一律跳过，不入库、不写事实；
//   - 不解压落盘（zip 只在内存读，拒绝非法条目名）；
//   - 不写任何凭据/密钥字段；
//   - 仍走资产拦截规则（block/allow）。

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/just805/pangu/db"
)

const (
	bhMaxFileBytes   = 64 << 20  // 单个 JSON 解压上限
	bhMaxZipBytes    = 256 << 20 // zip 文件上限
	bhDefaultFacts   = 300
	bhMaxFacts       = 1000
	bhSampleFacts    = 8
	bhMaxACLPerRight = 40 // 单一权限最多写多少条 ACL 事实，防刷屏
)

// BloodHound 输出里我们关心的成员文件。
var bhKnownFiles = map[string]bool{
	"computers.json": true,
	"users.json":     true,
	"groups.json":    true,
	"sessions.json":  true,
	"domains.json":   true,
}

// bhACE 是一条访问控制项：PrincipalSID 对宿主对象拥有 RightName 权限。
// 它挂在哪个对象上就表示「对哪个对象」有权限（computers.json 里即该主机）。
type bhACE struct {
	PrincipalSID  string `json:"PrincipalSID"`
	PrincipalType string `json:"PrincipalType"`
	RightName     string `json:"RightName"`
	IsInherited   bool   `json:"IsInherited"`
}

type bhComputer struct {
	ObjectIdentifier string  `json:"ObjectIdentifier"`
	Aces             []bhACE `json:"Aces"`
	// LocalAdmins 是 bloodhound-python 采集的本机本地管理员列表：Results 里的主体
	// 通过 AdminTo 关系成为该机本地管理员。未采集时 Results 为空，自然不写事实。
	LocalAdmins struct {
		Results []struct {
			ObjectIdentifier string `json:"ObjectIdentifier"`
			ObjectType       string `json:"ObjectType"`
		} `json:"Results"`
	} `json:"LocalAdmins"`
	Properties struct {
		Name              string `json:"name"`
		Domain            string `json:"domain"`
		DistinguishedName string `json:"distinguishedname"` // 域控默认位于 OU=Domain Controllers
		OperatingSystem   string `json:"operatingsystem"`
		Enabled           *bool  `json:"enabled"`
		IsDC              *bool  `json:"isdc"` // 部分收集器直接给出，缺失时回退 DN/组成员判定
	} `json:"Properties"`
}

type bhUser struct {
	ObjectIdentifier string  `json:"ObjectIdentifier"`
	Aces             []bhACE `json:"Aces"`
	Properties       struct {
		Name   string `json:"name"`
		Domain string `json:"domain"`
	} `json:"Properties"`
}

type bhGroup struct {
	ObjectIdentifier string  `json:"ObjectIdentifier"`
	Aces             []bhACE `json:"Aces"`
	Properties       struct {
		Name   string `json:"name"`
		Domain string `json:"domain"`
	} `json:"Properties"`
	Members []struct {
		ObjectIdentifier string `json:"ObjectIdentifier"`
		PrincipalType    string `json:"PrincipalType"`
	} `json:"Members"`
}

// bhDomain 是域对象（DCSync 等域级权限挂在这里，不对应单台主机）。
type bhDomain struct {
	ObjectIdentifier string  `json:"ObjectIdentifier"`
	Aces             []bhACE `json:"Aces"`
	Properties       struct {
		Name   string `json:"name"`
		Domain string `json:"domain"`
	} `json:"Properties"`
}

type bhSession struct {
	UserSID      string `json:"UserSID"`
	ComputerSID  string `json:"ComputerSID"`
	ComputerName string `json:"ComputerName"`
}

// ── 输入读取 ───────────────────────────────────────────────

// readBloodHoundInput 读 zip 或目录里的 BloodHound JSON（只读、不落盘）。
func readBloodHoundInput(p string) (map[string][]byte, error) {
	st, err := os.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("读取 BloodHound 输入失败：%w（先跑 bloodhound-python --zip 并写到可用路径）", err)
	}
	if st.IsDir() {
		out := map[string][]byte{}
		for name := range bhKnownFiles {
			b, err := os.ReadFile(filepath.Join(p, name))
			if err != nil {
				continue
			}
			if len(b) > bhMaxFileBytes {
				return nil, fmt.Errorf("%s 超过 %d MB 上限", name, bhMaxFileBytes>>20)
			}
			out[name] = b
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("目录里没有 BloodHound JSON（computers/users/groups/sessions/domains）")
		}
		return out, nil
	}
	if !strings.HasSuffix(strings.ToLower(p), ".zip") {
		return nil, fmt.Errorf("file_path 需要是 .zip 或包含 JSON 的目录")
	}
	if st.Size() > bhMaxZipBytes {
		return nil, fmt.Errorf("zip %d MB 超过上限 %d MB", st.Size()>>20, bhMaxZipBytes>>20)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := zip.NewReader(f, st.Size())
	if err != nil {
		return nil, fmt.Errorf("不是合法的 zip：%w", err)
	}
	out := map[string][]byte{}
	for _, e := range zr.File {
		base := filepath.Base(e.Name)
		if !bhKnownFiles[base] {
			continue
		}
		if strings.Contains(e.Name, "..") || strings.HasPrefix(e.Name, "/") || strings.Contains(e.Name, `:\`) {
			return nil, fmt.Errorf("zip 含非法条目名：%q", e.Name)
		}
		if e.UncompressedSize64 > uint64(bhMaxFileBytes) {
			return nil, fmt.Errorf("zip 条目 %s 超过 %d MB 上限", base, bhMaxFileBytes>>20)
		}
		rc, err := e.Open()
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(rc, bhMaxFileBytes+1))
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
		if len(b) > bhMaxFileBytes {
			return nil, fmt.Errorf("zip 条目 %s 解压后超过上限", base)
		}
		out[base] = b
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("zip 里没有 BloodHound JSON（computers/users/groups/sessions/domains）")
	}
	return out, nil
}

func parseBHComputers(b []byte) ([]bhComputer, error) {
	var out []bhComputer
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("computers.json 解析失败：%w", err)
	}
	return out, nil
}

func parseBHUsers(b []byte) ([]bhUser, error) {
	var out []bhUser
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("users.json 解析失败：%w", err)
	}
	return out, nil
}

func parseBHGroups(b []byte) ([]bhGroup, error) {
	var out []bhGroup
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("groups.json 解析失败：%w", err)
	}
	return out, nil
}

func parseBHSessions(b []byte) ([]bhSession, error) {
	var out []bhSession
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("sessions.json 解析失败：%w", err)
	}
	return out, nil
}

func parseBHDomains(b []byte) ([]bhDomain, error) {
	var out []bhDomain
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("domains.json 解析失败：%w", err)
	}
	return out, nil
}

// ── ACL 关键权限过滤 ────────────────────────────────────────

// bhACLRight 归一化 BloodHound 的 RightName，只放行真正能做提权/横向的关键权限。
// 返回规范名（用于摘要）与风险标签；第二返回值为 false 表示非关键权限，直接丢弃。
// 不做「全图 ACL 算法」，只挑明确可利用的边（设计稿 §4）。
func bhACLRight(raw string) (right, severity string, ok bool) {
	r := strings.ToLower(strings.TrimSpace(raw))
	r = strings.NewReplacer("-", "", "_", "", " ", "").Replace(r)
	switch r {
	case "genericall":
		return "GenericAll", "完全控制", true
	case "genericwrite":
		return "GenericWrite", "可写入属性", true
	case "writedacl", "writepermissions":
		return "WriteDACL", "可改 ACL", true
	case "writeowner":
		return "WriteOwner", "可改所有者", true
	case "owns":
		return "Owns", "所有者", true
	case "forcechangepassword", "userforcechangepassword":
		return "ForceChangePassword", "可重置口令", true
	case "addkeycredentiallink":
		return "AddKeyCredentialLink", "可写影子凭据", true
	case "allextendedrights":
		return "AllExtendedRights", "全部扩展权限", true
	case "readlapspassword":
		return "ReadLAPSPassword", "可读 LAPS 本地管理员口令", true
	case "writespn":
		return "WriteSPN", "可写 SPN（可配合 Kerberoast）", true
	case "dcsync":
		return "DCSync", "可复制域凭据哈希", true
	case "addmember":
		return "AddMember", "可加组成员", true
	}
	return "", "", false
}

// bhACLTechnique 给关键边挂 ATT&CK 编号：DCSync 归凭据访问，其余归账号/权限操纵。
func bhACLTechnique(right string) string {
	if right == "DCSync" {
		return "T1003.006"
	}
	return "T1098"
}

// bhIsDC 判断计算机是否为域控。bloodhound-python 不直接输出 isdc 字段，可靠信号是
// distinguishedname 落在 Domain Controllers OU，其次是该机是 DOMAIN CONTROLLERS 组成员；
// 部分收集器会直接给 isdc。漏判只影响「高价值目标」提示，不涉及任何安全边界。
func bhIsDC(c bhComputer, dcSIDs map[string]bool) bool {
	if c.Properties.IsDC != nil && *c.Properties.IsDC {
		return true
	}
	if strings.Contains(strings.ToUpper(c.Properties.DistinguishedName), "OU=DOMAIN CONTROLLERS") {
		return true
	}
	return c.ObjectIdentifier != "" && dcSIDs[c.ObjectIdentifier]
}

// bhWellKnownSID 过滤内置/系统 SID（BUILTIN 本地组、SYSTEM、Everyone 等）。
// 这些出现在每台机器的本地管理员列表里但没有情报价值，写进事实只会刷屏。
func bhWellKnownSID(sid string) bool {
	s := strings.ToUpper(strings.TrimSpace(sid))
	switch {
	case strings.HasPrefix(s, "S-1-5-32-"): // BUILTIN 本地组（Administrators 等）
		return true
	case s == "S-1-5-18", s == "S-1-5-19", s == "S-1-5-20": // LOCAL SYSTEM / SERVICE / NETWORK SERVICE
		return true
	case s == "S-1-5-11", s == "S-1-1-0": // Authenticated Users / Everyone
		return true
	}
	return false
}

// ── 范围判定 ───────────────────────────────────────────────

func normDomain(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// domainWithinScope 判断 host 是否等于某个授权域或其后代。
func domainWithinScope(host string, domains []string) bool {
	h := normDomain(host)
	if h == "" {
		return false
	}
	for _, d := range domains {
		d = normDomain(d)
		if d == "" {
			continue
		}
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

// authorizedADDomains 取本任务授权域：优先任务级 scope，其次企业 scope。
// 返回空表示没有可用授权范围（调用方必须 fail-closed）。
func (t *ToolSet) authorizedADDomains(ctx context.Context) []string {
	if t.as == nil || t.taskID <= 0 {
		return nil
	}
	seen := map[string]bool{}
	out := []string{}
	add := func(v string) {
		v = normDomain(v)
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	if scopes, err := t.as.ListTaskScope(t.taskID); err == nil {
		for _, s := range scopes {
			switch s.Kind {
			case "root_domain", "subdomain", "domain":
				add(s.Domain)
				if s.Domain == "" {
					add(s.Value)
				}
			}
		}
	}
	if len(out) == 0 && t.cs != nil && t.ts != nil {
		if ids, err := t.ts.TaskCompanies(t.taskID); err == nil && len(ids) > 0 {
			want := map[int64]bool{}
			for _, id := range ids {
				want[id] = true
			}
			if cos, err := t.cs.ListCompanies(); err == nil {
				for _, c := range cos {
					if c == nil || !want[c.ID] {
						continue
					}
					for _, sc := range c.Scope {
						if sc.Domain != "" {
							add(sc.Domain)
						}
					}
				}
			}
		}
	}
	return out
}

// ── 工具 ──────────────────────────────────────────────────

func (t *ToolSet) ingestBloodHound() actool.CoreTool {
	return t.writeExpTool("ingest_bloodhound",
		"把 BloodHound（bloodhound-python --zip）输出解析入库：授权范围内的计算机并入资产图，"+
			"域控、本机本地管理员、会话/关键组成员关系/关键 ACL 边写成探索事实（供 planner 复用）。\n"+
			"必须给 root_domain（AD 域 apex），且必须落在本任务授权范围内，否则整次拒绝。"+
			"范围外计算机一律跳过；ACL 只保留指向范围内主机的关键权限（GenericAll/WriteDACL/"+
			"ForceChangePassword/DCSync 等），每类限量；不解压落盘；不写凭据。dry_run=true 只预览不落库。",
		obj(map[string]any{
			"file_path":        str("bloodhound-python 产出的 zip 或包含 JSON 的目录路径"),
			"root_domain":      str("AD 域 apex（如 corp.example.com），用于范围判定"),
			"dry_run":          map[string]any{"type": "boolean", "description": "true=只解析并返回统计，不落库"},
			"skip_sessions":    map[string]any{"type": "boolean", "description": "true=不写会话事实"},
			"skip_acl":         map[string]any{"type": "boolean", "description": "true=不写 ACL 关键边事实"},
			"limit_facts":      intp("事实条数上限，默认 300，上限 1000"),
			"include_disabled": map[string]any{"type": "boolean", "description": "true=连禁用的计算机也登记"},
		}, "file_path", "root_domain"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FilePath        string `json:"file_path"`
				RootDomain      string `json:"root_domain"`
				DryRun          bool   `json:"dry_run"`
				SkipSessions    bool   `json:"skip_sessions"`
				SkipACL         bool   `json:"skip_acl"`
				LimitFacts      int    `json:"limit_facts"`
				IncludeDisabled bool   `json:"include_disabled"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.as == nil || t.ts == nil {
				return actool.Errorf("ingest_bloodhound 需要资产库与探索库上下文（当前 agent 不在任务内运行）"), nil
			}
			path := strings.TrimSpace(a.FilePath)
			root := normDomain(a.RootDomain)
			if path == "" || root == "" {
				return actool.Errorf("file_path 与 root_domain 均必填"), nil
			}
			scopes := t.authorizedADDomains(ctx)
			if len(scopes) == 0 {
				return actool.Errorf("本任务没有已配置的授权域（scope），拒绝入库；先给任务配置授权范围"), nil
			}
			if !domainWithinScope(root, scopes) {
				return actool.Errorf(fmt.Sprintf("root_domain %q 不在任务授权范围内，拒绝入库", root)), nil
			}

			files, err := readBloodHoundInput(path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var computers []bhComputer
			var users []bhUser
			var groups []bhGroup
			var sessions []bhSession
			var domains []bhDomain
			if b, ok := files["computers.json"]; ok {
				if computers, err = parseBHComputers(b); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if b, ok := files["users.json"]; ok {
				if users, err = parseBHUsers(b); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if b, ok := files["groups.json"]; ok {
				if groups, err = parseBHGroups(b); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if b, ok := files["sessions.json"]; ok {
				if sessions, err = parseBHSessions(b); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if b, ok := files["domains.json"]; ok {
				if domains, err = parseBHDomains(b); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}

			limit := a.LimitFacts
			if limit <= 0 {
				limit = bhDefaultFacts
			}
			if limit > bhMaxFacts {
				limit = bhMaxFacts
			}

			// 资产闸门规则（block=全局∪任务；allow=任务级）。
			blockRules, _ := t.as.ListAssetInterceptRules()
			var allowRules []db.AssetInterceptRule
			if t.taskID > 0 {
				if tb, ta, err := t.as.TaskInterceptRulesSplit(t.taskID); err == nil {
					blockRules = append(blockRules, tb...)
					allowRules = ta
				}
			}

			res := map[string]any{
				"root_domain": root, "dry_run": a.DryRun,
			}
			computersTotal := len(computers)
			inScope, skippedScope, skippedDisabled, skippedBlocked := 0, 0, 0, 0
			assetsCreated := 0
			errs := 0
			sidAsset := map[string]int64{}
			sidFQDN := map[string]string{}
			var samples []string

			// DOMAIN CONTROLLERS 组成员 SID 是 DC 判定的一条可靠回退（另一条是
			// distinguishedname 落在 Domain Controllers OU）。在计算机循环前建好。
			dcSIDs := map[string]bool{}
			for _, g := range groups {
				if !strings.Contains(strings.ToLower(strings.TrimSpace(g.Properties.Name)), "domain controllers") {
					continue
				}
				for _, m := range g.Members {
					if m.ObjectIdentifier != "" {
						dcSIDs[m.ObjectIdentifier] = true
					}
				}
			}
			var dcHosts []struct{ sid, fqdn string }

			for _, c := range computers {
				fqdn := normDomain(c.Properties.Name)
				if fqdn == "" {
					continue
				}
				if !domainWithinScope(fqdn, []string{root}) {
					skippedScope++
					continue
				}
				if c.Properties.Enabled != nil && !*c.Properties.Enabled && !a.IncludeDisabled {
					skippedDisabled++
					continue
				}
				if gate := db.EvaluateAssetGate(blockRules, allowRules, []string{fqdn}, nil, nil); !gate.Allowed {
					skippedBlocked++
					continue
				}
				inScope++
				// 范围内 FQDN 无论是否 dry_run 都记下：会话/ACL 事实要靠它判定目标
				// 是否真的在范围内（dry_run 只预览，不写库）。
				if c.ObjectIdentifier != "" {
					sidFQDN[c.ObjectIdentifier] = fqdn
				}
				// 域控识别与 dry_run 无关：dry_run 也要在预览里体现。
				if bhIsDC(c, dcSIDs) {
					dcHosts = append(dcHosts, struct{ sid, fqdn string }{c.ObjectIdentifier, fqdn})
				}
				if a.DryRun {
					continue
				}
				id, err := t.as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: fqdn, TaskID: t.taskID})
				if err != nil {
					errs++
					continue
				}
				assetsCreated++
				if c.ObjectIdentifier != "" {
					sidAsset[c.ObjectIdentifier] = id
				}
			}
			res["computers_total"] = computersTotal
			res["in_scope"] = inScope
			res["skipped_out_of_scope"] = skippedScope
			res["skipped_disabled"] = skippedDisabled
			res["skipped_blocked"] = skippedBlocked
			res["assets_created"] = assetsCreated
			if errs > 0 {
				res["asset_errors"] = errs
			}

			// 用户 SID → 名称；ACL 的 PrincipalSID 可能是用户也可能是组，两者都建索引。
			principalName := map[string]string{}
			for _, u := range users {
				if u.ObjectIdentifier != "" {
					principalName[u.ObjectIdentifier] = u.Properties.Name
				}
			}
			for _, g := range groups {
				if g.ObjectIdentifier != "" {
					principalName[g.ObjectIdentifier] = g.Properties.Name
				}
			}
			userName := map[string]string{}
			for _, u := range users {
				if u.ObjectIdentifier != "" {
					userName[u.ObjectIdentifier] = u.Properties.Name
				}
			}

			factsWritten, factsDropped := 0, 0
			// extra 追加到事实 payload：ad_type 让报告层能可靠分组（会话/成员/ACL），
			// 不依赖摘要文案；历史事实没有该字段时报告按摘要前缀回退。
			writeFact := func(summary, technique string, extra map[string]any, anchors []int64) bool {
				if factsWritten >= limit {
					factsDropped++
					return false
				}
				if a.DryRun {
					factsWritten++
					if len(samples) < bhSampleFacts {
						samples = append(samples, summary)
					}
					return true
				}
				payload := map[string]any{
					"summary": summary, "kind": "ad", "technique": technique, "confidence": "observed",
				}
				for k, v := range extra {
					payload[k] = v
				}
				id, err := t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, anchors)
				if err != nil {
					errs++
					return false
				}
				if t.ownerNode > 0 {
					_ = t.ts.Link(t.ownerNode, db.RelYields, id)
				}
				factsWritten++
				if len(samples) < bhSampleFacts {
					samples = append(samples, summary)
				}
				return true
			}

			// 域控事实：给 planner 一个明确的「高价值目标」线索（设计稿 §4）。
			// 只是优先级提示，不代表已控制；实际动作仍要经受拦截链。
			for _, d := range dcHosts {
				var anchors []int64
				if id := sidAsset[d.sid]; id > 0 {
					anchors = []int64{id}
				}
				if !writeFact("DC："+d.fqdn, "T1018", map[string]any{"ad_type": "dc"}, anchors) {
					break
				}
			}
			res["dc_hosts"] = len(dcHosts)

			// 会话事实：用户登录到范围内主机。
			if !a.SkipSessions {
				for _, s := range sessions {
					fqdn := sidFQDN[s.ComputerSID]
					if fqdn == "" {
						fqdn = normDomain(s.ComputerName)
						if fqdn == "" || !domainWithinScope(fqdn, []string{root}) {
							continue
						}
					}
					uname := userName[s.UserSID]
					if uname == "" {
						uname = "SID:" + s.UserSID
					}
					var anchors []int64
					if id := sidAsset[s.ComputerSID]; id > 0 {
						anchors = []int64{id}
					}
					if !writeFact(fmt.Sprintf("AD 会话：用户 %s 登录到 %s", uname, fqdn), "T1087",
						map[string]any{"ad_type": "session"}, anchors) {
						break
					}
				}
			}

			// 关键组（域管/企业管/本地管理员）成员关系事实。
			for _, g := range groups {
				gname := strings.TrimSpace(g.Properties.Name)
				lg := strings.ToLower(gname)
				if !strings.Contains(lg, "domain admins") && !strings.Contains(lg, "enterprise admins") &&
					!strings.Contains(lg, "administrators") {
					continue
				}
				if !domainWithinScope(g.Properties.Domain, scopes) {
					continue
				}
				for _, m := range g.Members {
					uname := userName[m.ObjectIdentifier]
					if uname == "" {
						continue // 只记录已知用户成员，避免把计算机/组 SID 当人
					}
					if !writeFact(fmt.Sprintf("AD 成员关系：用户 %s 属于特权组 %s", uname, gname), "T1087",
						map[string]any{"ad_type": "group"}, nil) {
						break
					}
				}
			}

			// 本地管理员事实：LocalAdmins.Results 里的域用户/域组是本机本地管理员
			// （BloodHound 语义即 AdminTo）。只对已判范围的计算机写；内置/系统 SID
			// 无情报价值，直接跳过。设计稿 §4「group 对 in-scope 主机的本地管理员」。
			localAdminsWritten := 0
			for _, c := range computers {
				fqdn := sidFQDN[c.ObjectIdentifier]
				if fqdn == "" {
					continue // 范围外/被拦截/禁用未登记
				}
				if len(c.LocalAdmins.Results) == 0 {
					continue
				}
				var anchors []int64
				if id := sidAsset[c.ObjectIdentifier]; id > 0 {
					anchors = []int64{id}
				}
				for _, la := range c.LocalAdmins.Results {
					if la.ObjectIdentifier == "" || bhWellKnownSID(la.ObjectIdentifier) {
						continue
					}
					name := principalName[la.ObjectIdentifier]
					if name == "" {
						name = "SID:" + la.ObjectIdentifier
					}
					if !writeFact(fmt.Sprintf("AD 本地管理员：%s 是 %s 的本地管理员", name, fqdn), "T1078.002",
						map[string]any{"ad_type": "localadmin"}, anchors) {
						break
					}
					localAdminsWritten++
				}
			}
			res["local_admins_facts_written"] = localAdminsWritten

			// ACL 关键边：只保留「指向范围内主机」的高危权限，每类限量。
			// 不建用户/组资产，边一律落为事实（锚定目标主机），避免动 assets.type。
			aclEdges, aclWritten, aclDroppedByLimit, aclIgnored := 0, 0, 0, 0
			aclPerRight := map[string]int{}
			seenACL := map[string]bool{}
			if !a.SkipACL {
				recordACL := func(principalSID, target string, ace bhACE, anchors []int64) {
					right, label, ok := bhACLRight(ace.RightName)
					if !ok {
						aclIgnored++
						return
					}
					if principalSID == "" {
						aclIgnored++
						return
					}
					key := principalSID + "|" + right + "|" + target
					if seenACL[key] {
						return // 同一主体/权限/目标的重复 ACE（显式+继承）只留一条
					}
					seenACL[key] = true
					aclEdges++
					if aclPerRight[right] >= bhMaxACLPerRight {
						aclDroppedByLimit++
						return
					}
					name := principalName[principalSID]
					if name == "" {
						name = "SID:" + principalSID
					}
					inherited := ""
					if ace.IsInherited {
						inherited = "（继承）"
					}
					summary := fmt.Sprintf("AD ACL：%s 对 %s 拥有 %s（%s）%s",
						name, target, right, label, inherited)
					if !writeFact(summary, bhACLTechnique(right), map[string]any{"ad_type": "acl"}, anchors) {
						aclDroppedByLimit++
						return
					}
					aclPerRight[right]++
					aclWritten++
				}

				// 主机上的 ACE：target 必须是我们已经判过范围的主机。
				for _, c := range computers {
					if c.ObjectIdentifier == "" || len(c.Aces) == 0 {
						continue
					}
					fqdn := sidFQDN[c.ObjectIdentifier]
					if fqdn == "" {
						continue // 范围外/被拦截/禁用未登记
					}
					var anchors []int64
					if id := sidAsset[c.ObjectIdentifier]; id > 0 {
						anchors = []int64{id}
					}
					for _, ace := range c.Aces {
						recordACL(ace.PrincipalSID, fqdn, ace, anchors)
					}
				}
				// 域对象上的 ACE（DCSync 等）：只认本任务已校验的 AD 域。
				for _, dom := range domains {
					dname := normDomain(dom.Properties.Name)
					if dname == "" {
						dname = normDomain(dom.Properties.Domain)
					}
					if dname == "" || !domainWithinScope(dname, []string{root}) {
						continue
					}
					for _, ace := range dom.Aces {
						recordACL(ace.PrincipalSID, dname, ace, nil)
					}
				}
			}
			if !a.SkipACL {
				res["acl_edges"] = aclEdges
				res["acl_facts_written"] = aclWritten
				res["acl_ignored_rights"] = aclIgnored
				if aclDroppedByLimit > 0 {
					res["acl_dropped"] = aclDroppedByLimit
				}
			}

			res["facts_written"] = factsWritten
			res["facts_dropped"] = factsDropped
			if len(samples) > 0 {
				res["sample_facts"] = samples
			}
			if a.DryRun {
				res["note"] = "dry_run：以上为将写入的统计，未落库。确认后把 dry_run 设为 false 再执行。"
			} else {
				res["note"] = "已完成入库：计算机进资产图，会话/特权组/ACL 关键边进探索事实（锚定对应主机）。" +
					"这些是线索不是漏洞；横向/利用仍需动态验证并经受拦截链。"
			}
			return jsonResult(res)
		})
}
