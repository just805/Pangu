package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/just805/pangu/db"
)

// ═══ 保持项清除清单（P0）HTTP 面 ═══
//
// 只读写记录与状态；不执行任何删除。收尾门禁见 persistenceSettleGate。

func (s *Server) listPersistence(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	items, err := pg.Persistence().List(r.Context(), taskID, r.URL.Query().Get("status"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sum, _ := pg.Persistence().Summary(r.Context(), taskID)
	writeJSON(w, 200, map[string]any{"items": items, "summary": sum})
}

func (s *Server) createPersistence(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	var in db.PersistenceInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var expID int64
	if task := s.m.ResolveTask(r.PathValue("id")); task != nil && task.Store != nil {
		expID = task.Store.ID()
	}
	id, err := pg.Persistence().Register(r.Context(), taskID, expID, in)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "status": db.PersistencePending})
}

func (s *Server) updatePersistence(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	pid, ok := pathInt(r, "pid")
	if !ok || pid <= 0 {
		writeErr(w, 400, "bad persistence id")
		return
	}
	var req struct {
		Status       string `json:"status"`
		Evidence     string `json:"evidence"`
		WaiverReason string `json:"waiver_reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := pg.Persistence().UpdateStatus(r.Context(), taskID, pid, req.Status, req.Evidence, req.WaiverReason); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// persistenceSettleGate 返回未清除/未验证项数量与是否强制拦截。
// 默认 warn（只告警不拦截）；task-level setting persistence_gate=enforce 才拦截 done。
func (e *Engine) persistenceSettleGate(ctx context.Context, taskID int64) (int, bool) {
	if e.m == nil || e.m.pg == nil {
		return 0, false
	}
	n, err := e.m.pg.Persistence().CountUnresolved(ctx, taskID)
	if err != nil || n == 0 {
		return 0, false
	}
	enforce := false
	if v, _, err := e.m.pg.GetSetting("persistence_gate"); err == nil {
		enforce = strings.EqualFold(strings.TrimSpace(v), "enforce")
	}
	return n, enforce
}
