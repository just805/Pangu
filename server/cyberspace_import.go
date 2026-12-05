package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	neturl "net/url"
	"strconv"
	"strings"

	"github.com/just805/pangu/cyberspace"
	"github.com/just805/pangu/db"
)

const maxCyberspaceImportBody = 2 << 20

type cyberspaceImportRequest struct {
	BatchID          int64    `json:"batch_id"`
	RowKeys          []string `json:"row_keys"`
	CompanyID        int64    `json:"company_id,omitempty"`
	TaskID           int64    `json:"task_id,omitempty"`
	AddToScope       bool     `json:"add_to_scope,omitempty"`
	ConfirmScope     bool     `json:"confirm_scope,omitempty"`
	ScopeRoot        bool     `json:"scope_root,omitempty"`
	AddCompanyScope  bool     `json:"add_company_scope,omitempty"`
	ConfirmCompany   bool     `json:"confirm_company_scope,omitempty"`
	CompanyScopeRoot bool     `json:"company_scope_root,omitempty"`
	Preview          bool     `json:"preview,omitempty"`
	RequestID        string   `json:"-"`
	RequestToken     string   `json:"-"`
	FactDone         bool     `json:"-"`
}

type cyberspaceImportRow struct {
	RowKey       string `json:"row_key"`
	Status       string `json:"status"` // imported|existing|attached|skipped|error
	AssetID      int64  `json:"asset_id,omitempty"`
	Message      string `json:"message,omitempty"`
	Scope        string `json:"scope,omitempty"`
	CompanyScope string `json:"company_scope,omitempty"`
}

type cyberspaceImportResult struct {
	Requested  int                   `json:"requested"`
	Created    int                   `json:"created"`
	Existing   int                   `json:"existing"`
	Attached   int                   `json:"attached"`
	ScopeAdded int                   `json:"scope_added"`
	Errors     int                   `json:"errors"`
	Rows       []cyberspaceImportRow `json:"rows"`
	Warnings   []string              `json:"warnings,omitempty"`
	// Retryable is internal to task-request recovery. Permanent row errors and
	// explicit scope skips are reported to the operator but do not force the
	// same request to rerun forever.
	Retryable bool `json:"-"`
}

// importCyberspaceRows is shared by the HTTP API, task creation and Agent tool.
// taskID is authoritative when called by Agent; callers must never pass a
// model-controlled value into that path.
func (s *Server) importCyberspaceRows(ctx context.Context, req cyberspaceImportRequest) (cyberspaceImportResult, error) {
	out := cyberspaceImportResult{Rows: []cyberspaceImportRow{}}
	pg := s.m.PG()
	if pg == nil {
		return out, fmt.Errorf("需要 PostgreSQL")
	}
	if req.BatchID <= 0 || len(req.RowKeys) == 0 {
		return out, fmt.Errorf("batch_id 与 row_keys 必填")
	}
	if len(req.RowKeys) > cyberspace.MaxImportRows {
		return out, fmt.Errorf("单次最多导入 %d 行", cyberspace.MaxImportRows)
	}
	if req.AddToScope && !req.ConfirmScope {
		return out, fmt.Errorf("加入任务授权范围前必须显式确认")
	}
	if req.AddToScope && req.TaskID <= 0 {
		return out, fmt.Errorf("加入授权范围必须选择已有任务或新任务")
	}
	if req.AddCompanyScope && req.CompanyID <= 0 {
		return out, fmt.Errorf("同步企业范围必须选择企业")
	}
	if req.AddCompanyScope && !req.ConfirmCompany {
		return out, fmt.Errorf("同步企业范围前必须显式确认")
	}
	if req.CompanyID > 0 {
		company, err := pg.Companies().GetCompany(req.CompanyID)
		if err != nil {
			return out, err
		}
		if company == nil {
			return out, fmt.Errorf("%w: #%d", db.ErrCompanyNotFound, req.CompanyID)
		}
	}
	rows, err := pg.Cyberspace().GetResultsByKeys(ctx, req.BatchID, req.RowKeys)
	if err != nil {
		return out, err
	}
	byKey := map[string]cyberspace.Result{}
	for _, r := range rows {
		byKey[r.RowKey] = r
	}
	as := s.m.Assets()
	if as == nil {
		return out, fmt.Errorf("资产库未初始化")
	}
	if req.TaskID > 0 {
		if _, ok := s.m.Task(strconv.FormatInt(req.TaskID, 10)); !ok {
			// Manager may not have loaded a task after restart; verify in PG before rejecting.
			task, err := pg.GetTask(req.TaskID)
			if err != nil {
				return out, err
			}
			if task == nil {
				return out, fmt.Errorf("%w: #%d", db.ErrTaskAssetTaskNotFound, req.TaskID)
			}
		}
	}
	batch, _ := pg.Cyberspace().GetBatch(ctx, req.BatchID)
	query := ""
	if batch != nil {
		query = batch.Query
	}
	selected := make([]cyberspace.Result, 0, len(req.RowKeys))
	for _, key := range req.RowKeys {
		r, ok := byKey[key]
		if !ok {
			out.Errors++
			out.Rows = append(out.Rows, cyberspaceImportRow{RowKey: key, Status: "error", Message: "该批次中不存在此结果行"})
			continue
		}
		selected = append(selected, r)
	}
	if req.Preview {
		for _, r := range selected {
			row := cyberspaceImportRow{RowKey: r.RowKey}
			if _, err := cyberspaceAssetPlan(r); err != nil {
				row.Status = "invalid"
				row.Message = err.Error()
				out.Errors++
			} else {
				assetID, created := previewCyberspaceAsset(as, r)
				if created {
					row.Status = "new"
					row.Message = "将创建新资产"
					out.Created++
				} else {
					row.Status = "existing"
					row.AssetID = assetID
					row.Message = "将合并到已有资产并保留多源记录"
					out.Existing++
				}
			}
			if req.TaskID > 0 && row.AssetID > 0 {
				row.Message += "；将关联到任务"
			}
			if req.AddToScope {
				kind, value, err := cyberspaceScopeTarget(r, req.ScopeRoot)
				if err != nil {
					row.Status = "skipped"
					row.Message = err.Error()
				} else {
					row.Scope = kind + ":" + value
					row.Message += "；确认后将加入任务范围"
				}
			}
			if req.AddCompanyScope {
				kind, value, err := cyberspaceCompanyScopeTarget(r, req.CompanyScopeRoot)
				if err != nil {
					row.Status = "skipped"
					row.Message = err.Error()
				} else {
					row.CompanyScope = kind + ":" + value
					row.Message += "；确认后将同步企业范围"
				}
			}
			out.Rows = append(out.Rows, row)
		}
		out.Requested = len(req.RowKeys)
		return out, nil
	}
	var taskAssetIDs []int64
	for _, r := range selected {
		row := cyberspaceImportRow{RowKey: r.RowKey}
		if _, planErr := cyberspaceAssetPlan(r); planErr != nil {
			row.Status = "invalid"
			row.Message = planErr.Error()
			out.Errors++
			out.Rows = append(out.Rows, row)
			continue
		}
		assetID, created, err := upsertCyberspaceAsset(as, r)
		if err != nil {
			row.Status = "error"
			row.Message = err.Error()
			out.Errors++
			out.Retryable = true
			out.Rows = append(out.Rows, row)
			continue
		}
		row.AssetID = assetID
		if created {
			out.Created++
			row.Status = "imported"
		} else {
			out.Existing++
			row.Status = "existing"
		}
		if err := pg.Cyberspace().UpsertAssetSource(ctx, assetID, r.Provider, r.Identity, req.BatchID, r.RowKey, query, r.URL, r.Title, r.Raw); err != nil {
			out.Retryable = true
			out.Warnings = append(out.Warnings, fmt.Sprintf("资产 #%d 已导入，但来源记录保存失败: %v", assetID, err))
		}
		if req.TaskID > 0 {
			taskAssetIDs = append(taskAssetIDs, assetID)
			row.Status = "attached"
		}
		if req.CompanyID > 0 {
			attributed, err := as.SetCyberspaceAssetCompany(ctx, assetID, req.CompanyID)
			if err != nil {
				out.Retryable = true
				out.Warnings = append(out.Warnings, fmt.Sprintf("资产 #%d 的企业归属保存失败: %v", assetID, err))
			} else if !attributed {
				out.Warnings = append(out.Warnings, fmt.Sprintf("资产 #%d 已属于其它企业的显式归属，未覆盖", assetID))
			}
		}
		if req.AddCompanyScope && req.CompanyID > 0 {
			kind, value, err := cyberspaceCompanyScopeTarget(r, req.CompanyScopeRoot)
			if err == nil {
				added, skipped, invalid, validationErrs, storeErr := as.Companies().AddScopeInputsChecked(req.CompanyID, []db.ScopeInput{{Kind: kind, Value: value}}, "人工确认的网络空间测绘企业范围")
				if storeErr != nil {
					out.Retryable = !errors.Is(storeErr, db.ErrCompanyNotFound)
					out.Warnings = append(out.Warnings, fmt.Sprintf("%s 企业范围写入失败: %v", r.Host, storeErr))
				} else if invalid > 0 || len(validationErrs) > 0 {
					out.Warnings = append(out.Warnings, fmt.Sprintf("%s 企业范围未加入: %s", r.Host, strings.Join(validationErrs, "; ")))
				} else if added > 0 {
					out.ScopeAdded++
				} else if skipped > 0 {
					row.Message = "企业范围已存在"
				}
			} else {
				out.Warnings = append(out.Warnings, err.Error())
			}
		}
		if req.AddToScope && req.TaskID > 0 {
			kind, value, err := cyberspaceScopeTarget(r, req.ScopeRoot)
			if err != nil {
				out.Warnings = append(out.Warnings, err.Error())
			} else {
				scope, err := as.AddAgentScope(req.TaskID, kind, value, "人工确认的网络空间测绘导入范围", "manual")
				if err != nil {
					out.Retryable = s.cyberspaceTaskRetryable(ctx, req.TaskID)
					out.Warnings = append(out.Warnings, fmt.Sprintf("任务范围 %s 未加入: %v", value, err))
				} else {
					out.ScopeAdded++
					row.Scope = scope.Kind + ":" + value
				}
			}
		}
		out.Rows = append(out.Rows, row)
	}
	if req.TaskID > 0 && len(taskAssetIDs) > 0 {
		// Deduplicate IDs before AttachAssetsToTask; it normalizes but duplicate
		// rows would distort counts. Attach is idempotent and never adds scope.
		ids := uniqueInt64(taskAssetIDs)
		mutation, err := as.AttachAssetsToTask(req.TaskID, ids, fmt.Sprintf("网络空间测绘批次 #%d：%s", req.BatchID, truncateCyberspaceText(query, 180)))
		if err != nil {
			permanentAttachError := errors.Is(err, db.ErrTaskAssetTaskNotFound) || errors.Is(err, db.ErrTaskAssetInvalid)
			out.Retryable = !permanentAttachError && s.cyberspaceTaskRetryable(ctx, req.TaskID)
			out.Warnings = append(out.Warnings, "关联任务资产失败: "+err.Error())
		} else {
			out.Attached = mutation.Attached + mutation.Existing
			for i := range out.Rows {
				if out.Rows[i].AssetID > 0 {
					if sourceErr := as.SetTaskAssetSource(req.TaskID, out.Rows[i].AssetID, "cyberspace", "网络空间测绘结果导入", nil); sourceErr != nil && !errors.Is(sourceErr, db.ErrTaskAssetInvalid) {
						out.Retryable = s.cyberspaceTaskRetryable(ctx, req.TaskID)
						out.Warnings = append(out.Warnings, fmt.Sprintf("任务资产 #%d 来源说明保存失败: %v", out.Rows[i].AssetID, sourceErr))
					}
				}
			}
			if t, ok := s.m.Task(strconv.FormatInt(req.TaskID, 10)); ok && !req.FactDone {
				if _, factErr := t.Store.AddNode(db.KindFact, map[string]any{
					"summary": fmt.Sprintf("网络空间测绘批次 #%d 导入 %d 个资产线索；查询：%s。未确认扩权时仅为线索，不代表已授权或已测试。", req.BatchID, len(ids), truncateCyberspaceText(query, 500)),
				}, 0, "confirmed", "cyberspace", ids); factErr != nil {
					out.Retryable = true
					out.Warnings = append(out.Warnings, "任务导入记录保存失败: "+factErr.Error())
				} else if req.RequestID != "" {
					if markErr := pg.Cyberspace().MarkTaskRequestFactDone(ctx, req.RequestID, req.RequestToken); markErr != nil {
						out.Retryable = true
						out.Warnings = append(out.Warnings, "任务导入记录完成标记保存失败: "+markErr.Error())
					} else {
						t.Notify()
					}
				} else {
					t.Notify()
				}
			}
		}
	}
	out.Requested = len(req.RowKeys)
	return out, nil
}

func (s *Server) cyberspaceTaskRetryable(ctx context.Context, taskID int64) bool {
	if taskID <= 0 {
		return false
	}
	task, err := s.m.PG().GetTask(taskID)
	if err != nil {
		return true // unknown DB state: retain the retry lease
	}
	return task != nil
}

func upsertCyberspaceAsset(as *db.AssetStore, r cyberspace.Result) (int64, bool, error) {
	before := as.FindCyberspaceAssetID(r)
	created := before == 0
	plan, err := cyberspaceAssetPlan(r)
	if err != nil {
		return 0, false, err
	}
	var id int64
	switch plan.kind {
	case "http":
		id, err = as.UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL: plan.url, Technologies: r.Technologies, StatusCode: intPtrIf(r.StatusCode),
			ContentLength: int64PtrIf(r.ContentLength), PageTitle: r.Title, IP: plan.ip,
		})
	case "service":
		id, err = as.UpsertOtherService(db.UpsertOtherServiceReq{
			Domain: plan.domain, IP: plan.ip, Port: r.Port, ServiceName: plan.service,
		})
	case "ip":
		id, err = as.UpsertIP(db.UpsertIPReq{IP: plan.ip})
	case "root":
		id, err = as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: plan.domain})
	case "subdomain":
		id, err = as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: plan.domain})
	default:
		err = fmt.Errorf("结果缺少可导入的 host/ip/port")
	}
	if err != nil {
		return 0, false, err
	}
	return id, created, nil
}

type cyberspaceImportPlan struct {
	kind    string
	url     string
	domain  string
	ip      string
	service string
}

// cyberspaceAssetPlan is the single source of truth for preview and commit.
// In particular, a port alone is not enough: service upserts require a domain
// or IP, and HTTP synthesis requires a usable host.
func cyberspaceAssetPlan(r cyberspace.Result) (cyberspaceImportPlan, error) {
	host := firstNonEmptyString(r.Domain, r.Host)
	ip := strings.TrimSpace(r.IP)
	if net.ParseIP(host) != nil {
		if ip == "" {
			ip = host
		}
		host = ""
	}
	if err := db.ValidateAssetIP(ip); err != nil {
		return cyberspaceImportPlan{}, err
	}
	if r.URL != "" || (r.Port > 0 && (strings.EqualFold(r.Protocol, "http") || strings.EqualFold(r.Protocol, "https"))) {
		u := strings.TrimSpace(r.URL)
		if u == "" {
			if host == "" && ip == "" {
				return cyberspaceImportPlan{}, fmt.Errorf("HTTP 结果缺少主机或 IP，无法导入")
			}
			target := host
			if target == "" {
				target = ip
			}
			scheme := strings.ToLower(strings.TrimSpace(r.Protocol))
			if scheme != "https" {
				scheme = "http"
			}
			u = scheme + "://" + target + ":" + strconv.Itoa(r.Port)
		}
		parsed, err := neturl.Parse(u)
		if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return cyberspaceImportPlan{}, fmt.Errorf("URL 无效或缺少主机")
		}
		return cyberspaceImportPlan{kind: "http", url: u, ip: ip}, nil
	}
	if r.Port > 0 {
		if host == "" && ip == "" {
			return cyberspaceImportPlan{}, fmt.Errorf("仅有端口、缺少域名或 IP 的结果不能导入")
		}
		service := strings.TrimSpace(r.Protocol)
		if service == "" {
			service = "unknown"
		}
		return cyberspaceImportPlan{kind: "service", domain: domainIfHost(host), ip: ip, service: service}, nil
	}
	if ip != "" {
		return cyberspaceImportPlan{kind: "ip", ip: ip}, nil
	}
	if host != "" {
		root, _ := db.RootDomain(host)
		if root != "" && strings.EqualFold(root, host) {
			return cyberspaceImportPlan{kind: "root", domain: host}, nil
		}
		return cyberspaceImportPlan{kind: "subdomain", domain: host}, nil
	}
	return cyberspaceImportPlan{}, fmt.Errorf("结果缺少可导入的 host/ip/port")
}

func cyberspaceScopeTarget(r cyberspace.Result, root bool) (kind, value string, err error) {
	host := firstNonEmptyString(r.Domain, r.Host)
	if ip := net.ParseIP(host); ip != nil {
		return "ip", ip.String(), nil
	}
	if host == "" {
		if net.ParseIP(r.IP) != nil {
			return "ip", r.IP, nil
		}
		return "", "", fmt.Errorf("没有可加入范围的主机或 IP")
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if root {
		rootDomain, _ := db.RootDomain(host)
		if rootDomain == "" {
			return "", "", fmt.Errorf("无法识别根域 %s", host)
		}
		return "root_domain", rootDomain, nil
	}
	return "subdomain", host, nil
}

func cyberspaceCompanyScopeTarget(r cyberspace.Result, root bool) (kind, value string, err error) {
	host := firstNonEmptyString(r.Domain, r.Host)
	if net.ParseIP(host) != nil || (host == "" && net.ParseIP(r.IP) != nil) {
		kind, value, err = cyberspaceScopeTarget(r, false)
	} else if !root {
		return "", "", fmt.Errorf("企业域名范围按根域匹配；如确认扩大到同根域，请显式选择企业根域选项")
	} else {
		kind, value, err = cyberspaceScopeTarget(r, true)
	}
	if kind == "root_domain" {
		kind = "domain"
	}
	return
}

// previewCyberspaceAsset reports whether upsert would create or merge a row
// without writing anything. FindCyberspaceAssetID uses the same identity lookup
// as the import path; cyberspaceAssetPlan validates the actual target shape.
func previewCyberspaceAsset(as *db.AssetStore, r cyberspace.Result) (int64, bool) {
	id := as.FindCyberspaceAssetID(r)
	return id, id == 0
}

func domainIfHost(host string) string {
	if net.ParseIP(host) != nil {
		return ""
	}
	return host
}

func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func intPtrIf(v int) *int {
	if v <= 0 {
		return nil
	}
	return &v
}

func int64PtrIf(v int64) *int64 {
	if v <= 0 {
		return nil
	}
	return &v
}

func truncateCyberspaceText(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max]) + "…"
}

func uniqueInt64(in []int64) []int64 {
	seen := map[int64]bool{}
	out := make([]int64, 0, len(in))
	for _, id := range in {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func (s *Server) previewCyberspaceImport(w http.ResponseWriter, r *http.Request) {
	s.handleCyberspaceImport(w, r, true)
}

func (s *Server) commitCyberspaceImport(w http.ResponseWriter, r *http.Request) {
	s.handleCyberspaceImport(w, r, false)
}

func (s *Server) handleCyberspaceImport(w http.ResponseWriter, r *http.Request, preview bool) {
	r.Body = http.MaxBytesReader(w, r.Body, maxCyberspaceImportBody)
	var req cyberspaceImportRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "导入参数无效或过大")
		return
	}
	req.Preview = preview
	if req.AddToScope && !req.ConfirmScope {
		writeErr(w, http.StatusBadRequest, "扩大任务授权范围前必须明确确认")
		return
	}
	if req.AddCompanyScope && !req.ConfirmCompany {
		writeErr(w, http.StatusBadRequest, "同步企业范围前必须明确确认")
		return
	}
	result, err := s.importCyberspaceRows(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}
