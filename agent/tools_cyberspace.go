package agent

import (
	"context"
	"encoding/json"
	"strings"
	"sync"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/just805/pangu/cyberspace"
)

// CyberspaceAccess is implemented by server. The Agent never sees provider
// credentials and cannot choose an arbitrary task ID.
type CyberspaceAccess interface {
	SearchForAgent(ctx context.Context, actorTaskID int64, req cyberspace.SearchRequest, providers []string) (map[string]any, error)
	ImportForAgent(ctx context.Context, actorTaskID int64, batchID int64, rowKeys []string) (map[string]any, error)
}

var (
	cyberspaceAccessMu sync.RWMutex
	cyberspaceAccess   CyberspaceAccess
)

func SetCyberspaceAccess(a CyberspaceAccess) {
	cyberspaceAccessMu.Lock()
	cyberspaceAccess = a
	cyberspaceAccessMu.Unlock()
}

func getCyberspaceAccess() CyberspaceAccess {
	cyberspaceAccessMu.RLock()
	defer cyberspaceAccessMu.RUnlock()
	return cyberspaceAccess
}

func (t *ToolSet) searchCyberspace() actool.CoreTool {
	return readTool("search_cyberspace",
		"查询网络空间测绘数据（FOFA/Hunter/Quake/ZoomEye/Shodan），返回压缩后的结构化资产与 batch_id。"+
			"query 必须使用所选引擎自己的语法；外部结果只是线索，不代表已授权。"+
			"可用返回的 batch_id + row_keys 调 import_cyberspace_assets 登记到当前任务。",
		obj(map[string]any{
			"query": str("测绘查询语句，例如 domain=\"example.com\"；不同厂商语法不同"),
			"providers": map[string]any{
				"type": "array", "items": map[string]any{"type": "string", "enum": []string{"fofa", "hunter", "quake", "zoomeye", "shodan"}},
				"description": "可选数据源；省略=全部已启用源，可多选",
			},
			"page":      intp("页码，默认 1"),
			"page_size": intp("每源每页条数，默认 20，最大 100"),
		}, "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			access := getCyberspaceAccess()
			if access == nil {
				return actool.Errorf("测绘查询未启用：请先在「网络空间搜索 → 数据源」配置并启用至少一个引擎。"), nil
			}
			var a struct {
				Query     string   `json:"query"`
				Providers []string `json:"providers"`
				Page      int      `json:"page"`
				PageSize  int      `json:"page_size"`
			}
			if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.Query) == "" {
				return actool.Errorf("query 必填且必须是字符串"), nil
			}
			out, err := access.SearchForAgent(ctx, t.taskID, cyberspace.SearchRequest{
				Query: a.Query, Page: a.Page, PageSize: a.PageSize,
			}, a.Providers)
			if err != nil {
				return actool.Errorf("测绘查询失败: " + err.Error()), nil
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) importCyberspaceAssets() actool.CoreTool {
	return writeTool("import_cyberspace_assets",
		"把 search_cyberspace 返回的结果导入资产台账并关联到当前任务，作为可追溯线索。"+
			"task_id 由服务端从当前任务上下文确定，不接受模型传入；本工具【不会】新增或扩大 task_scope。"+
			"若目标确属授权范围，应由 planner/人走既有 add_task_scope 并说明理由。",
		obj(map[string]any{
			"batch_id": idp("search_cyberspace 返回的批次 ID"),
			"row_keys": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "要导入的 row_key 列表，最多 200 条"},
		}, "batch_id", "row_keys"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			access := getCyberspaceAccess()
			if access == nil {
				return actool.Errorf("测绘资产导入未启用。"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("import_cyberspace_assets 需要任务上下文；当前 agent 不在任务内运行。"), nil
			}
			var a struct {
				BatchID int64    `json:"batch_id"`
				RowKeys []string `json:"row_keys"`
				TaskID  int64    `json:"task_id"` // ignored: authoritative server context
			}
			if err := json.Unmarshal(in, &a); err != nil || a.BatchID <= 0 || len(a.RowKeys) == 0 {
				return actool.Errorf("batch_id 与 row_keys 必填"), nil
			}
			out, err := access.ImportForAgent(ctx, t.taskID, a.BatchID, a.RowKeys)
			if err != nil {
				return actool.Errorf("测绘资产导入失败: " + err.Error()), nil
			}
			out["scope_changed"] = false
			out["note"] = "仅登记为当前任务资产线索，未修改 task_scope；未获明确授权的目标不得探测。"
			return jsonResult(out)
		})
}

func (t *ToolSet) cyberspaceTools() []actool.CoreTool {
	return []actool.CoreTool{t.searchCyberspace(), t.importCyberspaceAssets()}
}
