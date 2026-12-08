package server

import (
	"net/http"
	"strconv"
)

// ═══ 代码资产（M-02）只读浏览 API ═══
//
// 只读：登记/扫描/入库/增量基线前移都由 Agent 工具完成（code_asset_register /
// code_scan_plan / code_scan_ingest）。这里只把结果暴露给页面。

func (s *Server) listCodeAssets(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	companyID, _ := strconv.ParseInt(r.URL.Query().Get("company_id"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	assets, err := pg.CodeAssets().ListCodeAssets(r.Context(), companyID, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"assets": assets})
}

func (s *Server) getCodeAssetDetail(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad code asset id")
		return
	}
	asset, err := pg.CodeAssets().GetCodeAsset(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if asset == nil {
		writeErr(w, 404, "代码资产不存在")
		return
	}
	summary, _ := pg.CodeAssets().CodeScanSummary(r.Context(), id)
	sinks, _ := pg.CodeAssets().ListCodeSinks(r.Context(), id, "", 50)
	writeJSON(w, 200, map[string]any{"asset": asset, "summary": summary, "sinks": sinks})
}
