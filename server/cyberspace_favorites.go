package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/just805/pangu/cyberspace"
	"github.com/just805/pangu/db"
)

func (s *Server) listCyberspaceFavorites(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeJSON(w, http.StatusOK, map[string]any{"favorites": []any{}})
		return
	}
	list, err := pg.Cyberspace().ListFavorites(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"favorites": list})
}

func (s *Server) createCyberspaceFavorite(w http.ResponseWriter, r *http.Request) {
	var f db.CyberspaceFavorite
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&f); err != nil {
		writeErr(w, http.StatusBadRequest, "参数无效")
		return
	}
	if err := validateCyberspaceFavorite(&f); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	f.ID = 0
	id, err := s.m.PG().Cyberspace().CreateFavorite(r.Context(), &f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

func (s *Server) updateCyberspaceFavorite(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效收藏 ID")
		return
	}
	var f db.CyberspaceFavorite
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&f); err != nil {
		writeErr(w, http.StatusBadRequest, "参数无效或过大")
		return
	}
	f.ID = id
	if err := validateCyberspaceFavorite(&f); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.m.PG().Cyberspace().UpdateFavorite(r.Context(), &f); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "收藏不存在")
			return
		}
		if errors.Is(err, db.ErrCyberspaceFavoriteRunning) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, "收藏更新失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func validateCyberspaceFavorite(f *db.CyberspaceFavorite) error {
	if f.Name == "" {
		f.Name = f.Query
	}
	if len([]rune(f.Name)) > 200 {
		return errString("收藏名称过长")
	}
	if f.Query == "" {
		return errString("查询语句不能为空")
	}
	if len([]rune(f.Query)) > 4096 {
		return errString("查询语句过长（最多 4096 字符）")
	}
	if len(f.Providers) > len(cyberspace.Providers) {
		return errString("数据源过多或重复")
	}
	if f.PageSize <= 0 || f.PageSize > cyberspace.MaxPageSize {
		f.PageSize = cyberspace.DefaultPageSize
	}
	if len(f.Providers) == 0 {
		return errString("至少选择一个数据源")
	}
	seenProviders := map[string]bool{}
	for _, p := range f.Providers {
		name := strings.ToLower(strings.TrimSpace(p))
		if !cyberspace.ValidProvider(name) {
			return errString("包含无效数据源: " + p)
		}
		if seenProviders[name] {
			return errString("数据源不能重复")
		}
		seenProviders[name] = true
	}
	if f.MonitorEnabled && f.IntervalMinutes < 60 {
		return errString("监控间隔不能小于 60 分钟")
	}
	if f.IntervalMinutes <= 0 {
		f.IntervalMinutes = 1440
	}
	return nil
}

type errString string

func (e errString) Error() string { return string(e) }

func (s *Server) deleteCyberspaceFavorite(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效收藏 ID")
		return
	}
	if err := s.m.PG().Cyberspace().DeleteFavorite(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": 1})
}

func (s *Server) listCyberspaceChanges(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效收藏 ID")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	changes, err := s.m.PG().Cyberspace().ListChanges(r.Context(), id, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"changes": changes})
}

func (s *Server) runCyberspaceFavoriteNow(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效收藏 ID")
		return
	}
	token, claimed, err := s.m.PG().Cyberspace().ClaimFavoriteToken(r.Context(), id, false, 15*time.Minute)
	if err != nil || !claimed {
		writeErr(w, http.StatusConflict, "该收藏正在运行")
		return
	}
	go s.runCyberspaceFavorite(id, "manual_monitor", token)
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "running": true})
}

func (s *Server) startCyberspaceMonitorLoop() {
	if s.m.PG() == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(45 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				s.runDueCyberspaceFavorites()
			}
		}
	}()
}

func (s *Server) runDueCyberspaceFavorites() {
	store := s.m.PG().Cyberspace()
	ids, err := store.ListDueFavorites(s.ctx, 5)
	if err != nil {
		return
	}
	for _, id := range ids {
		token, claimed, err := store.ClaimFavoriteToken(s.ctx, id, true, 15*time.Minute)
		if err == nil && claimed {
			s.runCyberspaceFavorite(id, "monitor", token)
		}
	}
}

var cyberspaceSearchRunner = func(ctx context.Context, req cyberspace.SearchRequest, selections []cyberspace.ProviderSelection) cyberspace.SearchAllResponse {
	return (&cyberspace.Runner{}).SearchAll(ctx, req, selections)
}

func (s *Server) searchCyberspaceSources(ctx context.Context, req cyberspace.SearchRequest, selections []cyberspace.ProviderSelection) cyberspace.SearchAllResponse {
	return cyberspaceSearchRunner(ctx, req, selections)
}

func (s *Server) runCyberspaceFavorite(id int64, kind, token string) {
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	store := s.m.PG().Cyberspace()
	favorite, err := store.GetFavorite(ctx, id)
	if err != nil {
		return
	}
	requested := make(map[string]bool, len(favorite.Providers))
	for _, name := range favorite.Providers {
		requested[strings.ToLower(strings.TrimSpace(name))] = true
	}
	selections, err := s.cyberspaceSelections(favorite.Providers, false)
	if err != nil || len(favorite.Providers) != len(requested) || len(selections) != len(requested) {
		_, _ = store.FinishFavoriteRunIfOwned(ctx, id, token, 0, false, nil, "收藏包含无效或重复数据源，保留上一成功基线", favorite.IntervalMinutes)
		return
	}
	unavailable := make([]string, 0)
	for _, sel := range selections {
		if !sel.Config.Enabled || strings.TrimSpace(sel.Config.APIKey) == "" {
			unavailable = append(unavailable, sel.Name)
		}
	}
	if len(unavailable) > 0 {
		_, _ = store.FinishFavoriteRunIfOwned(ctx, id, token, 0, false, nil,
			"数据源不可用（禁用或缺少密钥）："+strings.Join(unavailable, ", ")+"；保留上一成功基线", favorite.IntervalMinutes)
		return
	}
	batchID, err := store.CreateBatch(ctx, &db.CyberspaceBatch{
		FavoriteID: &id, Kind: kind, Query: favorite.Query, Providers: favorite.Providers,
		Page: 1, PageSize: favorite.PageSize, Actor: "monitor",
	})
	if err != nil {
		_, _ = store.FinishFavoriteRunIfOwned(ctx, id, token, 0, false, nil, err.Error(), favorite.IntervalMinutes)
		return
	}
	resp := s.searchCyberspaceSources(ctx, cyberspace.SearchRequest{
		Query: favorite.Query, Page: 1, PageSize: favorite.PageSize,
	}, selections)
	succeeded := map[string]bool{}
	for _, st := range resp.Providers {
		if st.OK {
			succeeded[st.Provider] = true
		}
	}
	completeErr := ""
	if len(succeeded) == 0 {
		completeErr = "所有数据源均查询失败，保留上一成功基线"
	} else if len(succeeded) < len(requested) {
		// Partial provider coverage is not comparable to the previous snapshot.
		// Advancing the baseline would manufacture false "removed" assets.
		completeErr = "部分数据源失败：本轮仅保存结果，不计算消失/变化，也不推进比较基线"
	}
	if err := store.CompleteBatch(ctx, batchID, resp.Providers, resp.Results, completeErr); err != nil {
		return
	}
	if len(succeeded) == 0 || len(succeeded) < len(requested) {
		_, _ = store.FinishFavoriteRunIfOwned(ctx, id, token, batchID, false, nil, completeErr, favorite.IntervalMinutes)
		return
	}
	baseline := favorite.BaselineBatchID == nil || *favorite.BaselineBatchID == 0
	var diff *cyberspace.Diff
	var previous *int64
	advance := true
	if !baseline {
		previous = favorite.BaselineBatchID
		before, err := store.ListResults(ctx, *previous)
		if err != nil {
			advance = false
			_, _ = store.FinishFavoriteRunIfOwned(ctx, id, token, batchID, false, nil, "读取上一基线失败，未推进基线", favorite.IntervalMinutes)
			return
		}
		d := cyberspace.Compare(before, resp.Results)
		diff = &d
		if len(d.Added)+len(d.Removed)+len(d.Changed) > 0 {
			changeID, err := store.SaveChange(ctx, id, batchID, previous, d)
			if err == nil {
				s.notifyCyberspaceChange(favorite.ID, favorite.Name, changeID, d)
			}
		}
	}
	_, _ = store.FinishFavoriteRunIfOwned(ctx, id, token, batchID, advance, diff, "", favorite.IntervalMinutes)
}
