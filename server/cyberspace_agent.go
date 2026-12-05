package server

import (
	"context"
	"fmt"

	"github.com/just805/pangu/agent"
	"github.com/just805/pangu/cyberspace"
	"github.com/just805/pangu/db"
)

// cyberspaceAgentAccess adapts Agent tool calls to the same search/import
// services used by HTTP. No credential or arbitrary task ID crosses this edge.
type cyberspaceAgentAccess struct{ s *Server }

func (a cyberspaceAgentAccess) SearchForAgent(ctx context.Context, actorTaskID int64, req cyberspace.SearchRequest, providers []string) (map[string]any, error) {
	s := a.s
	if s.m == nil || s.m.PG() == nil {
		return nil, fmt.Errorf("需要 PostgreSQL")
	}
	sr := req.Normalized()
	if err := sr.Validate(); err != nil {
		return nil, err
	}
	selections, err := s.cyberspaceSelections(providers, true)
	if err != nil {
		return nil, err
	}
	if len(selections) == 0 {
		return nil, fmt.Errorf("没有已启用且配置完整的数据源")
	}
	names := make([]string, 0, len(selections))
	for _, sel := range selections {
		names = append(names, sel.Name)
	}
	store := s.m.PG().Cyberspace()
	batch := dbCyberspaceBatch(sr, names, actorTaskID)
	batchID, err := store.CreateBatch(ctx, &batch)
	if err != nil {
		return nil, err
	}
	resp := (&cyberspace.Runner{}).SearchAll(ctx, sr, selections)
	if err := store.CompleteBatch(ctx, batchID, resp.Providers, resp.Results, ""); err != nil {
		return nil, err
	}
	rows := make([]map[string]any, 0, len(resp.Results))
	for _, r := range resp.Results {
		rows = append(rows, map[string]any{
			"row_key": r.RowKey, "provider": r.Provider, "host": r.Host, "ip": r.IP,
			"port": r.Port, "protocol": r.Protocol, "url": r.URL, "title": truncateCyberspaceText(r.Title, 200),
			"technologies": r.Technologies, "status_code": r.StatusCode,
		})
	}
	return map[string]any{
		"batch_id": batchID, "count": len(rows), "results": rows,
		"providers": resp.Providers, "took_ms": resp.TookMS,
		"note": "测绘结果仅为外部线索，不等于授权范围；导入不会自动扩大 task_scope。",
	}, nil
}

func (a cyberspaceAgentAccess) ImportForAgent(ctx context.Context, actorTaskID, batchID int64, rowKeys []string) (map[string]any, error) {
	if actorTaskID <= 0 {
		return nil, fmt.Errorf("需要当前任务上下文")
	}
	if len(rowKeys) > cyberspace.MaxImportRows {
		return nil, fmt.Errorf("单次最多 %d 行", cyberspace.MaxImportRows)
	}
	result, err := a.s.importCyberspaceRows(ctx, cyberspaceImportRequest{
		BatchID: batchID, RowKeys: rowKeys, TaskID: actorTaskID,
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"requested": result.Requested, "created": result.Created, "existing": result.Existing,
		"attached": result.Attached, "errors": result.Errors, "rows": result.Rows, "warnings": result.Warnings,
	}, nil
}

func dbCyberspaceBatch(req cyberspace.SearchRequest, providers []string, taskID int64) db.CyberspaceBatch {
	actor := "agent"
	if taskID > 0 {
		actor = fmt.Sprintf("agent:task:%d", taskID)
	}
	return db.CyberspaceBatch{Query: req.Query, Providers: providers, Page: req.Page, PageSize: req.PageSize, Actor: actor}
}

var _ agent.CyberspaceAccess = cyberspaceAgentAccess{}

func (s *Server) wireCyberspaceAgent() {
	agent.SetCyberspaceAccess(cyberspaceAgentAccess{s: s})
}
