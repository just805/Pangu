package server

// C5 证据复核（默认关、手动触发）：对缺少 proof/verification 级绑定的
// critical/high 发现，重放它已绑定的基线/支撑流量，比对状态码与响应特征，
// 把结论写进 finding_retests（复用复测徽标）。
//
// 设计约束：
//   - 默认关闭，只有在设置里显式开启后才允许发请求；关闭时接口直接 409。
//   - 只重放「已录制、已绑定」的流量，不凭空构造请求。
//   - 重放前必须过授权范围守卫（scope_guard 同一套域名/网段口径），范围外
//     一律跳过，绝不向未授权目标发包。
//   - 只记录结论，不改 findings.status——自动比对不能替代人工分拣。

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/just805/pangu/db"
	"github.com/just805/pangu/traffic"
)

// settingEvidenceReplay 证据复核开关（默认关）。与写入期的
// finding_evidence_verify（off/warn/block 逐字回验）是两件事：那个在 Agent
// 入库时校验证据出处，这个在事后对已绑定流量做主动重放。
const settingEvidenceReplay = "evidence_replay_enabled"

const (
	evidenceReplayLimit   = 10
	evidenceReplayTimeout = 20 * time.Second
)

type evidenceVerifyItem struct {
	FindingID      int64  `json:"finding_id,string"`
	Name           string `json:"name"`
	VulnClass      string `json:"vulnclass"`
	Severity       string `json:"severity"`
	SnapshotID     string `json:"snapshot_id,omitempty"`
	TrafficID      string `json:"traffic_id,omitempty"`
	Role           string `json:"role,omitempty"`
	URL            string `json:"url,omitempty"`
	BaselineStatus int    `json:"baseline_status,omitempty"`
	ReplayStatus   int    `json:"replay_status,omitempty"`
	Verdict        string `json:"verdict"` // reproduced / fixed / inconclusive / skipped
	Reason         string `json:"reason"`
	RetestID       int64  `json:"retest_id,omitempty"`
}

// verifyTaskEvidence 手动触发一次任务级证据复核。同步执行：候选最多
// evidenceReplayLimit 条，逐条重放；单条超时 20 秒，最坏耗时可控。
func (s *Server) verifyTaskEvidence(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !pg.GetBool(settingEvidenceReplay, false) {
		writeErr(w, http.StatusConflict, "证据复核未开启：请先在系统设置中开启「证据复核」")
		return
	}
	task := s.m.ResolveTask(r.PathValue("id"))
	if task == nil {
		writeErr(w, 404, "task not found")
		return
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 503, "流量记录未启用，无法复核证据")
		return
	}
	candidates, err := pg.EvidenceVerifyCandidates(taskID, evidenceReplayLimit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 授权范围只查一次（任务执行期间 company scope 很少变）。placed=false 表示
	// 该任务没有配任何 scope，与拦截链一致：无白名单可判，不误伤。
	var scope taskScope
	if len(task.CompanyIDs) > 0 {
		if sc, serr := scopeForCompanies(s, task.CompanyIDs); serr == nil {
			scope = sc
		}
	}
	items := make([]evidenceVerifyItem, 0, len(candidates))
	for _, c := range candidates {
		items = append(items, s.verifyOneFinding(r, pg, tr, scope, c))
	}
	summary := map[string]int{"total": len(items)}
	for _, it := range items {
		summary[it.Verdict]++
	}
	writeJSON(w, 200, map[string]any{"enabled": true, "items": items, "summary": summary})
}

func (s *Server) verifyOneFinding(r *http.Request, pg *db.DB, tr *traffic.Traffic, scope taskScope, c db.EvidenceVerifyCandidate) evidenceVerifyItem {
	item := evidenceVerifyItem{FindingID: c.FindingID, Name: c.Name, VulnClass: c.VulnClass, Severity: c.Severity}
	fail := func(reason string) evidenceVerifyItem {
		item.Verdict = "skipped"
		item.Reason = reason
		return item
	}
	list, err := pg.GetFindingTraffic(r.Context(), c.FindingID)
	if err != nil {
		return fail("读取证据绑定失败：" + err.Error())
	}
	binding := pickReplayBinding(list.Bindings)
	if binding == nil {
		return fail("没有可重放的流量绑定")
	}
	snap := binding.Snapshot
	item.SnapshotID = snap.ID
	item.TrafficID = snap.SourceTrafficID
	item.Role = binding.Role
	item.URL = snap.URL
	item.BaselineStatus = snap.Status

	// 范围守卫：scope_guard 只挂在工具调用链上，这里显式校验。
	if scope.placed {
		u, perr := url.Parse(snap.URL)
		if perr != nil || u.Hostname() == "" {
			return fail("证据 URL 无法解析，跳过重放")
		}
		if !hostInScope(strings.ToLower(u.Hostname()), scope.domains, scope.nets) {
			return fail(fmt.Sprintf("%s 不在任务授权范围内，已跳过重放", u.Hostname()))
		}
	}

	method, rawURL, header, body, err := tr.RecordedRequest(snap.SourceTrafficID)
	if err != nil {
		return fail("读取录制请求失败：" + err.Error())
	}
	res, err := tr.ReplayRaw(r.Context(), method, rawURL, header, body, evidenceReplayTimeout)
	if err != nil {
		return fail("重放失败：" + err.Error())
	}
	item.ReplayStatus = res.Status
	verdict, reason := judgeReplayEvidence(snap, res)
	item.Verdict = verdict
	item.Reason = reason

	detail, _ := json.Marshal(map[string]any{
		"mode":              "auto_evidence_replay",
		"finding_id":        c.FindingID,
		"snapshot_id":       snap.ID,
		"traffic_id":        snap.SourceTrafficID,
		"binding_role":      binding.Role,
		"url":               snap.URL,
		"method":            method,
		"baseline_status":   snap.Status,
		"baseline_resp_len": snap.RespLen,
		"replay_status":     res.Status,
		"replay_bytes":      res.Bytes,
		"replay_millis":     res.Millis,
		"reason":            reason,
	})
	summary := fmt.Sprintf("自动证据复核：%s（原始 %d → 重放 %d）。%s", replayVerdictLabel(verdict), snap.Status, res.Status, reason)
	evidence := "本次为平台自动重放比对，未修改漏洞状态。\n\n```json\n" + string(detail) + "\n```"
	retest, err := pg.CreateAutomatedFindingRetest(r.Context(), c.FindingID, verdict, summary, evidence, detail)
	if err != nil {
		log.Printf("[evidence-verify] 写入复核记录失败 finding=%d: %v", c.FindingID, err)
		return item
	}
	item.RetestID = retest.ID
	return item
}

// pickReplayBinding 选一条最适合重放的绑定：proof > verification > baseline >
// supporting，同类按绑定顺序取第一条（候选查询已排除 proof/verification，
// 这里保留完整优先级，便于以后放宽候选条件）。
func pickReplayBinding(bindings []db.FindingTrafficBinding) *db.FindingTrafficBinding {
	rank := func(role string) int {
		switch role {
		case "proof":
			return 0
		case "verification":
			return 1
		case "baseline":
			return 2
		default:
			return 3
		}
	}
	var best *db.FindingTrafficBinding
	for i := range bindings {
		if best == nil || rank(bindings[i].Role) < rank(best.Role) {
			best = &bindings[i]
		}
	}
	return best
}

// judgeReplayEvidence 用原始快照与本次重放结果做启发式判定：
//   - reproduced：状态码一致且响应逐字节相同，或长度高度接近（±10%）；
//   - fixed：原本成功现在 4xx/5xx，或状态码一致但响应体显著缩短（≤50%）；
//   - 其余 inconclusive——宁可标无法确认，也不误报已修复。
func judgeReplayEvidence(base db.TrafficEvidenceSnapshot, res *traffic.ReplayResult) (verdict, reason string) {
	sum := sha256.Sum256(res.Body)
	hash := hex.EncodeToString(sum[:])
	ratio := 1.0
	if base.RespLen > 0 {
		ratio = float64(len(res.Body)) / float64(base.RespLen)
	}
	switch {
	case res.Status == base.Status && base.RespHash != "" && hash == base.RespHash:
		return "reproduced", "响应与原始证据逐字节一致"
	case res.Status == base.Status && base.RespLen > 0 && ratio >= 0.9 && ratio <= 1.1:
		return "reproduced", fmt.Sprintf("状态码一致（%d），响应长度相近（%d → %d 字节）", base.Status, base.RespLen, len(res.Body))
	case base.Status < 400 && res.Status >= 400:
		return "fixed", fmt.Sprintf("原始返回 %d，重放返回 %d——目标已拒绝该请求", base.Status, res.Status)
	case res.Status == base.Status && base.RespLen >= 64 && ratio <= 0.5:
		return "fixed", fmt.Sprintf("状态码一致（%d）但响应体显著缩短（%d → %d 字节）", base.Status, base.RespLen, len(res.Body))
	case res.Status != base.Status:
		return "inconclusive", fmt.Sprintf("状态码变化（%d → %d），需人工确认", base.Status, res.Status)
	default:
		return "inconclusive", fmt.Sprintf("状态码一致但响应长度差异较大（%d → %d 字节）", base.RespLen, len(res.Body))
	}
}

func replayVerdictLabel(verdict string) string {
	switch verdict {
	case "reproduced":
		return "仍可复现"
	case "fixed":
		return "疑似已修复"
	case "inconclusive":
		return "无法确认"
	default:
		return "已跳过"
	}
}
