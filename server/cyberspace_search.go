package server

import (
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/just805/pangu/cyberspace"
	"github.com/just805/pangu/db"
)

const maxCyberspaceSearchBody = 1 << 20

type cyberspaceSearchRequest struct {
	Query     string   `json:"query"`
	Providers []string `json:"providers"`
	Page      int      `json:"page"`
	PageSize  int      `json:"page_size"`
}

func (s *Server) cyberspaceSearch(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "需要 PostgreSQL")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxCyberspaceSearchBody)
	var req cyberspaceSearchRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "查询参数无效")
		return
	}
	sr := cyberspace.SearchRequest{Query: req.Query, Page: req.Page, PageSize: req.PageSize}.Normalized()
	if err := sr.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	selections, err := s.cyberspaceSelections(req.Providers, true)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(selections) == 0 {
		writeErr(w, http.StatusBadRequest, "所选数据源均未启用或未配置 API Key")
		return
	}
	names := make([]string, 0, len(selections))
	for _, sel := range selections {
		names = append(names, sel.Name)
	}
	store := pg.Cyberspace()
	batchID, err := store.CreateBatch(r.Context(), &db.CyberspaceBatch{
		Query: sr.Query, Providers: names, Page: sr.Page, PageSize: sr.PageSize, Actor: s.cyberspaceActor(r),
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "创建查询批次失败")
		return
	}
	resp := (&cyberspace.Runner{}).SearchAll(r.Context(), sr, selections)
	errText := ""
	if len(resp.Results) == 0 {
		for _, st := range resp.Providers {
			if st.Error != "" {
				errText += st.Provider + ": " + st.Error + "; "
			}
		}
	}
	if err := store.CompleteBatch(r.Context(), batchID, resp.Providers, resp.Results, errText); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存查询结果失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"batch_id": batchID, "query": resp.Query, "page": resp.Page, "page_size": resp.PageSize,
		"results": resp.Results, "providers": resp.Providers, "took_ms": resp.TookMS,
	})
}

func (s *Server) listCyberspaceBatches(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeJSON(w, http.StatusOK, map[string]any{"batches": []any{}, "total": 0})
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	favoriteID, _ := strconv.ParseInt(r.URL.Query().Get("favorite_id"), 10, 64)
	batches, total, err := pg.Cyberspace().ListBatches(r.Context(), favoriteID, limit, offset)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"batches": batches, "total": total})
}

func (s *Server) getCyberspaceBatch(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "需要 PostgreSQL")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效批次 ID")
		return
	}
	store := pg.Cyberspace()
	batch, err := store.GetBatch(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "查询批次不存在")
		return
	}
	results, err := store.ListResults(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	q := r.URL.Query()
	results = filterCyberspaceResults(results, q.Get("provider"), q.Get("q"), q.Get("type"), q.Get("status"))
	writeJSON(w, http.StatusOK, map[string]any{"batch": batch, "results": results, "count": len(results)})
}

func filterCyberspaceResults(results []cyberspace.Result, provider, keyword, typ, status string) []cyberspace.Result {
	provider = strings.ToLower(strings.TrimSpace(provider))
	keyword = strings.ToLower(strings.TrimSpace(keyword))
	out := make([]cyberspace.Result, 0, len(results))
	for _, r := range results {
		if provider != "" && r.Provider != provider {
			continue
		}
		if typ != "" && cyberspaceResultType(r) != typ {
			continue
		}
		if status != "" && strconv.Itoa(r.StatusCode) != status {
			continue
		}
		if keyword != "" {
			hay := strings.ToLower(strings.Join([]string{r.Host, r.IP, r.Title, r.URL, strings.Join(r.Technologies, " "), r.ICP}, " "))
			if !strings.Contains(hay, keyword) {
				continue
			}
		}
		out = append(out, r)
	}
	return out
}

func cyberspaceResultType(r cyberspace.Result) string {
	if r.Port > 0 || r.URL != "" {
		return "service"
	}
	if net.ParseIP(r.Host) != nil || r.IP != "" {
		return "ip"
	}
	return "domain"
}
