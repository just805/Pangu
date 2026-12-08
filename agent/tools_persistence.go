package agent

import (
	"context"
	"encoding/json"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/just805/pangu/db"
)

// 保持项清除清单（P0）：Agent 侧登记与推进接口。
//
// 纪律（代码固定尾巴 persistenceDisciplineGuidance 同步强调）：为证明影响而
// 临时落地任何持久化机制后，必须立即 register_persistence 并附创建证据；
// 收尾前清除并 update_persistence_status=cleaned，再做只读复核置 verified。
// 工具本身不执行删除——清除动作仍由 Agent 用既有执行面完成并过审批。

func (t *ToolSet) registerPersistence() actool.CoreTool {
	return t.writeExpTool("register_persistence",
		"登记一个在目标上落地的【保持项】（持久化机制）：计划任务/服务/自启/SSH key/"+
			"WebShell/数据库对象/域 ACL/WMI 订阅/账号等。\n"+
			"何时用：只要你为证明影响在目标上**临时**建立了任何持久化，就必须立即登记。"+
			"created_evidence 必填（流量ID/附件ID/sha256/命令输出摘要），否则无法复核。\n"+
			"收尾前必须清除（update_persistence_status=cleaned）并做只读复核（=verified）；"+
			"平台不允许带着未清除项交付。本工具只登记，不执行删除。",
		obj(map[string]any{
			"kind":             str("类型：account|scheduled_task|service|autorun|ssh_key|webshell|db_object|acl|wmi_subscription|other"),
			"location":         str("位置：主机/路径/服务名/注册表键/账号（必填）"),
			"name":             str("人类可读标识（可选）"),
			"technique":        str("ATT&CK 技术 ID（可选，如 T1053.005）"),
			"risk":             str("风险 low|medium|high（默认 medium）"),
			"created_evidence": str("创建证据：流量ID/附件ID/sha256/命令输出摘要（必填）"),
			"cleanup_command":  str("建议清除命令（脱敏，勿含明文凭据）"),
			"asset_id":         idp("落在哪个本任务授权资产（可选；越界会被拒绝）"),
			"note":             str("备注"),
		}, "kind", "location", "created_evidence"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var a struct {
				Kind            string `json:"kind"`
				Location        string `json:"location"`
				Name            string `json:"name"`
				Technique       string `json:"technique"`
				Risk            string `json:"risk"`
				CreatedEvidence string `json:"created_evidence"`
				CleanupCommand  string `json:"cleanup_command"`
				AssetID         int64  `json:"asset_id"`
				Note            string `json:"note"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			id, err := t.ts.Persistence().Register(ctx, t.taskID, t.ts.ID(), db.PersistenceInput{
				Kind:            a.Kind,
				Location:        a.Location,
				Name:            a.Name,
				Technique:       a.Technique,
				Risk:            a.Risk,
				CreatedEvidence: a.CreatedEvidence,
				CleanupCommand:  a.CleanupCommand,
				Note:            a.Note,
				AssetID:         a.AssetID,
				IntentID:        t.ownerNode,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"id": id, "status": db.PersistencePending,
				"hint": "已登记。收尾前用 update_persistence_status 置 cleaned（附清除证据），再只读复核置 verified。",
			})
		})
}

func (t *ToolSet) updatePersistenceStatus() actool.CoreTool {
	return t.writeExpTool("update_persistence_status",
		"推进一条保持项的状态：pending→cleaned（附清除证据）→verified（附只读复核证据）；"+
			"或 waived（附豁免原因，人工确认）。非法迁移会被拒绝。",
		obj(map[string]any{
			"id":            idp("保持项 id（register_persistence 返回）"),
			"status":        str("目标状态：cleaned|verified|waived|pending"),
			"evidence":      str("cleaned/verified 必填：清除证据或只读复核证据"),
			"waiver_reason": str("waived 必填：人工豁免原因"),
		}, "id", "status"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var a struct {
				ID           int64  `json:"id"`
				Status       string `json:"status"`
				Evidence     string `json:"evidence"`
				WaiverReason string `json:"waiver_reason"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.ID <= 0 {
				return actool.Errorf("id 必填"), nil
			}
			if err := t.ts.Persistence().UpdateStatus(ctx, t.taskID, a.ID, a.Status, a.Evidence, a.WaiverReason); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"id": a.ID, "status": a.Status})
		})
}

func (t *ToolSet) listPersistence() actool.CoreTool {
	return t.readExpTool("list_persistence",
		"列出本任务的保持项与清除状态。status 可选：pending|cleaned|verified|waived（留空=全部）。"+
			"收尾前用它确认没有 pending/cleaned 的遗留项。",
		obj(map[string]any{
			"status": str("按状态过滤（可选）"),
		}),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var a struct {
				Status string `json:"status"`
			}
			_ = json.Unmarshal(raw, &a)
			items, err := t.ts.Persistence().List(ctx, t.taskID, a.Status)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			sum, _ := t.ts.Persistence().Summary(ctx, t.taskID)
			return jsonResult(map[string]any{"items": items, "summary": sum})
		})
}
