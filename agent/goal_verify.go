package agent

// 目标的结构化验收标准（可程序核对）
//
// 背景：目标拆解与 prove_goal 过去只靠自然语言 criteria，模型很容易用一句
// 「已确认」把目标标 met——尤其「读取 N 条数据 / 双身份对照 / 落盘 artifact」
// 这类本可量化的验收点。这里给 goal 节点挂一个可选的 verification 规格，
// prove_goal 前按数值/身份/附件做确定性核对，不满足就拒绝标记 met。
//
// 缺省不启用（旧库/旧目标没有 verification 字段），保持向后兼容。

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/just805/pangu/db"
)

// GoalVerification 是挂在 goal payload.verification 下的量化验收标准。
type GoalVerification struct {
	// MinRecords 要求证据里明确给出「读取/影响 ≥ N 条」的数据量（0=不要求）。
	MinRecords int `json:"min_records,omitempty"`
	// MinIdentities 要求证据覆盖 ≥ N 个身份对照（如匿名 + 用户B，2=双身份；0=不要求）。
	MinIdentities int `json:"min_identities,omitempty"`
	// RequireArtifact 要求证据提到 artifact/落盘文件/sha256（大数据集/截图）。
	RequireArtifact bool `json:"require_artifact,omitempty"`
	// Object 要求证据里出现的目标对象（URL/路径/参数名），用于避免拿别处证据冒充。
	Object string `json:"object,omitempty"`
}

// goalVerificationSchema 是 set_goals 里 verification 字段的 JSON schema。
func goalVerificationSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"description": "可选：可程序核对的量化验收标准。设置后 prove_goal 会先按它核对证据，不达标拒绝标记 met。" +
			"只写能从目标推断出的硬指标，拿不准就省略整个对象（省略=不做量化核对）。",
		"properties": map[string]any{
			"min_records":      map[string]any{"type": "integer", "description": "要求证据声明读到/影响 ≥N 条数据（0 或省略=不要求）"},
			"min_identities":   map[string]any{"type": "integer", "description": "要求 ≥N 个身份对照（如匿名+用户B=2；0 或省略=不要求）"},
			"require_artifact": map[string]any{"type": "boolean", "description": "是否要求 save_evidence 登记 artifact/sha256（大数据集、截图类目标）"},
			"object":           map[string]any{"type": "string", "description": "目标对象（URL/路径/参数名），要求证据里出现，防止拿别处证据冒充"},
		},
	}
}

// goalVerificationOf 从 goal 节点 payload 解析结构化验收标准。无或空规格 → nil。
func goalVerificationOf(n *db.Node) *GoalVerification {
	if n == nil {
		return nil
	}
	var p struct {
		Verification *GoalVerification `json:"verification"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	v := p.Verification
	if v == nil {
		return nil
	}
	if v.MinRecords <= 0 && v.MinIdentities <= 0 && !v.RequireArtifact && strings.TrimSpace(v.Object) == "" {
		return nil
	}
	return v
}

var (
	// recordCountRe 抓「10 条 / 共 1,234 行 / 10 records / 25 rows」这类数据量声明。
	recordCountRe = regexp.MustCompile(`(?i)(\d{1,3}(?:,\d{3})+|\d+)\s*(?:条|行|笔|records?|rows?|entries|items)`)
	// artifactRefRe 抓 artifact id / sha256 / save_evidence 痕迹。
	artifactRefRe = regexp.MustCompile(`(?i)(artifact:\d+|artifact\s*id|save_evidence|sha256)`)
)

// evidenceText 抽取证据节点里可用于核对的正文：
// finding 节点把 PoC 存在 evidence.poc 下，fact 节点则把 detail/evidence 存成字符串。
func evidenceText(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		return string(n.Payload)
	}
	var b strings.Builder
	for _, k := range []string{"text", "name", "summary", "detail", "control_point"} {
		if s, ok := p[k].(string); ok {
			b.WriteString(s)
			b.WriteString("\n")
		}
	}
	switch ev := p["evidence"].(type) {
	case string:
		b.WriteString(ev)
	case map[string]any:
		if poc, ok := ev["poc"].(string); ok {
			b.WriteString(poc)
		}
	}
	return b.String()
}

// maxRecordCount 返回证据里声明的最大记录条数（没有 → 0）。
func maxRecordCount(text string) int {
	max := 0
	for _, m := range recordCountRe.FindAllStringSubmatch(text, -1) {
		if len(m) < 2 {
			continue
		}
		n, err := strconv.Atoi(strings.ReplaceAll(m[1], ",", ""))
		if err == nil && n > max {
			max = n
		}
	}
	return max
}

// objectMentioned 判断证据是否提到目标对象（容忍 URL 带不带 scheme/域名）。
func objectMentioned(text, object string) bool {
	object = strings.TrimSpace(object)
	if object == "" {
		return true
	}
	lower := strings.ToLower(text)
	candidates := []string{strings.ToLower(object)}
	if u, err := url.Parse(object); err == nil {
		if p := strings.TrimSpace(strings.TrimPrefix(u.Path, "/")); len(p) >= 3 {
			candidates = append(candidates, strings.ToLower(p))
		}
	}
	for _, c := range candidates {
		if c != "" && strings.Contains(lower, c) {
			return true
		}
	}
	return false
}

// verificationEvidenceError 按目标的结构化验收标准核对证据。
// 返回非空串 = 证据不满足量化标准，prove_goal 应拒绝并把缺什么告诉模型。
func verificationEvidenceError(goal, evidence *db.Node) string {
	v := goalVerificationOf(goal)
	if v == nil {
		return ""
	}
	text := evidenceText(evidence)
	if strings.TrimSpace(text) == "" {
		return "该目标设置了结构化验收标准（verification），但关联的证据节点没有可核对的正文；请用带 evidence/detail 的事实或高危漏洞节点证明。"
	}
	var missing []string
	if v.MinRecords > 0 {
		if n := maxRecordCount(text); n < v.MinRecords {
			missing = append(missing, "数据量不足：验收要求 ≥"+strconv.Itoa(v.MinRecords)+" 条，证据里最多只声明了 "+strconv.Itoa(n)+" 条（写明「共 N 条/行/records」并把全量落盘）")
		}
	}
	if v.MinIdentities > 0 {
		if n := len(identityHitRe.FindAllString(text, -1)); n < v.MinIdentities {
			missing = append(missing, "身份对照不足：验收要求 ≥"+strconv.Itoa(v.MinIdentities)+" 个身份，证据里只识别到 "+strconv.Itoa(n)+" 处（附匿名/低权/高权各自身份的请求与响应）")
		}
	}
	if v.RequireArtifact && !artifactRefRe.MatchString(text) {
		missing = append(missing, "缺少落地附件：验收要求 save_evidence 登记（artifact id / sha256 / 数据集文件），证据里没有")
	}
	if !objectMentioned(text, v.Object) {
		missing = append(missing, "证据未提及目标对象「"+v.Object+"」：请用针对该对象本身的请求/响应证明，而不是别处结果")
	}
	if len(missing) == 0 {
		return ""
	}
	return "证据未通过目标的结构化验收标准（verification）：" + strings.Join(missing, "；") +
		"。补齐后重新 prove_goal；若客观无法补齐，请用 record_fact 写明阻塞原因，不要强行标记目标达成。"
}
