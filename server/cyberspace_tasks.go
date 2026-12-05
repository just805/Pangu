package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/just805/pangu/agent"
	"github.com/just805/pangu/cyberspace"
	"github.com/just805/pangu/db"
)

type cyberspaceCreateTaskRequest struct {
	RequestID        string   `json:"request_id"`
	BatchID          int64    `json:"batch_id"`
	RowKeys          []string `json:"row_keys"`
	Name             string   `json:"name"`
	Goal             string   `json:"goal"`
	CompanyIDs       []int64  `json:"company_ids"`
	LLMProfileIDs    []int64  `json:"llm_profile_ids"`
	TimeoutSeconds   int      `json:"timeout_seconds"`
	PlanHeartbeat    int      `json:"plan_heartbeat_seconds"`
	Authorized       bool     `json:"authorized"`
	AddToScope       bool     `json:"add_to_scope"`
	ScopeRoot        bool     `json:"scope_root"`
	AddCompanyScope  bool     `json:"add_company_scope"`
	ConfirmCompany   bool     `json:"confirm_company_scope"`
	CompanyScopeRoot bool     `json:"company_scope_root"`
	CoverageEnabled  *bool    `json:"coverage_enabled"`
	SeedFirstIntent  *bool    `json:"seed_first_intent"`
	StartPaused      bool     `json:"start_paused"`
}

func (s *Server) createCyberspaceTask(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "需要 PostgreSQL")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxCyberspaceImportBody)
	var req cyberspaceCreateTaskRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数无效或过大")
		return
	}
	req.RequestID = strings.TrimSpace(req.RequestID)
	if req.RequestID == "" || len(req.RequestID) > 128 {
		writeErr(w, http.StatusBadRequest, "request_id 必填且不超过 128 字符")
		return
	}
	if req.BatchID <= 0 || len(req.RowKeys) == 0 || len(req.RowKeys) > cyberspace.MaxImportRows {
		writeErr(w, http.StatusBadRequest, "batch_id 与 1–200 个 row_keys 必填")
		return
	}
	if req.AddToScope && !req.Authorized {
		writeErr(w, http.StatusBadRequest, "加入授权范围前必须确认目标已获授权")
		return
	}
	if req.AddCompanyScope && !req.ConfirmCompany {
		writeErr(w, http.StatusBadRequest, "同步企业范围前必须明确确认企业授权")
		return
	}
	if req.AddCompanyScope && len(req.CompanyIDs) == 0 {
		writeErr(w, http.StatusBadRequest, "同步企业范围必须选择企业")
		return
	}
	if len([]rune(req.Name)) > 200 || len([]rune(req.Goal)) > 12000 {
		writeErr(w, http.StatusBadRequest, "任务名称或目标过长（名称最多 200 字符，目标最多 12000 字符）")
		return
	}
	if req.TimeoutSeconds < 0 || req.TimeoutSeconds > 30*24*3600 {
		writeErr(w, http.StatusBadRequest, "任务超时必须在 0 到 30 天之间")
		return
	}
	if len(req.CompanyIDs) > db.MaxTaskCompanyCount {
		writeErr(w, http.StatusBadRequest, "关联企业过多")
		return
	}
	if len(uniqueInt64(req.CompanyIDs)) > 1 {
		writeErr(w, http.StatusBadRequest, "测绘结果导入当前只支持选择一家企业；请缩小为一家或分批导入")
		return
	}
	companyIDs, err := db.NormalizeTaskCompanyIDs(req.CompanyIDs)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "关联企业无效")
		return
	}
	req.CompanyIDs = companyIDs
	req.RowKeys = uniqueStrings(req.RowKeys)
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rows, err := pg.Cyberspace().GetResultsByKeys(r.Context(), req.BatchID, req.RowKeys)
	if err != nil || len(rows) != len(uniqueStrings(req.RowKeys)) {
		writeErr(w, http.StatusBadRequest, "所选结果不存在或不属于该批次")
		return
	}
	batch, _ := pg.Cyberspace().GetBatch(r.Context(), req.BatchID)
	query := ""
	if batch != nil {
		query = batch.Query
	}
	targets := make([]string, 0, len(rows))
	for _, row := range rows {
		target := firstNonEmptyString(row.URL, row.Host, row.IP)
		if target != "" {
			targets = append(targets, target)
		}
	}
	if len(targets) == 0 {
		writeErr(w, http.StatusBadRequest, "所选结果没有可作为目标的主机/IP")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "测绘侦察任务"
	}
	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		goal = "对本次授权范围内的测绘资产进行攻击面梳理与漏洞验证；范围外目标只记录，不测试。"
	}
	var desc strings.Builder
	desc.WriteString("来源：网络空间搜索\n")
	desc.WriteString("查询语句：")
	desc.WriteString(truncateCyberspaceText(query, 800))
	desc.WriteString("\n测绘目标线索（")
	desc.WriteString(strconv.Itoa(len(targets)))
	desc.WriteString(" 个）：\n")
	for i, target := range targets {
		if i >= 200 {
			break
		}
		desc.WriteString("- ")
		desc.WriteString(truncateCyberspaceText(target, 500))
		desc.WriteByte('\n')
	}
	if req.AddToScope && req.Authorized {
		desc.WriteString("\n授权说明：操作员已确认将本次勾选的具体主机/IP 加入任务范围；不得借此扩大到其它资产或整个企业。\n")
	} else {
		desc.WriteString("\n注意：以下内容仅为外部测绘线索，未作为任务授权范围。不得自行调用 add_task_scope、关联企业范围或根据意图资产自动扩权；未获明确授权的目标不得探测或测试。\n")
	}
	description := truncateCyberspaceText(desc.String(), 30000)

	store := pg.Cyberspace()
	unlockRequest, lockErr := store.LockTaskRequest(r.Context(), req.RequestID)
	if lockErr != nil {
		writeErr(w, http.StatusInternalServerError, "任务请求串行化失败，请稍后重试")
		return
	}
	defer unlockRequest()
	requestHash := hashCyberspaceTaskRequest(req)
	payload, _ := json.Marshal(req)
	state, acquired, err := store.BeginTaskRequestWithPayload(r.Context(), req.RequestID, requestHash, payload)
	if err != nil {
		if errors.Is(err, db.ErrCyberspaceRequestHash) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		if errors.Is(err, db.ErrCyberspaceRequestInProgress) {
			// The advisory lock serializes live creators. An unbound creating
			// row with a valid lease therefore belongs to a crashed request;
			// ask the operator to retry after the lease expires rather than
			// inserting a second task.
			writeErr(w, http.StatusConflict, "相同 request_id 的任务仍在创建，请稍后重试或查询任务列表，勿更换 request_id")
			return
		} else {
			writeErr(w, http.StatusInternalServerError, "任务幂等占位失败")
			return
		}
	}

	// The PostgreSQL request advisory lock is held until this handler returns;
	// no other live instance can execute creation or recovery concurrently.
	state, err = store.GetTaskRequest(r.Context(), req.RequestID)
	if err != nil || state == nil || state.LeaseToken == "" {
		writeErr(w, http.StatusInternalServerError, "读取任务幂等租约失败，请稍后按任务 ID 查询")
		return
	}
	existing, findErr := pg.GetTaskByCyberspaceRequest(req.RequestID)
	if findErr != nil {
		writeErr(w, http.StatusInternalServerError, "查询任务幂等记录失败")
		return
	}
	if existing == nil && state != nil && state.TaskID > 0 {
		existing, findErr = pg.GetTask(state.TaskID)
		if findErr != nil {
			writeErr(w, http.StatusInternalServerError, "查询已创建任务失败")
			return
		}
	}
	if existing != nil {
		if state != nil && len(state.Payload) > 0 && string(state.Payload) != "{}" {
			var saved cyberspaceCreateTaskRequest
			if json.Unmarshal(state.Payload, &saved) == nil && saved.BatchID > 0 {
				req = saved
			}
		}
		task, taskID := s.cyberspaceTaskFromPG(existing)
		importResult := s.finishCyberspaceTaskRequest(r.Context(), req, state, task, taskID, acquired, true)
		s.writeCyberspaceTaskResponse(w, task, taskID, importResult, true, true, http.StatusOK)
		return
	}
	if !acquired {
		writeErr(w, http.StatusConflict, "相同 request_id 的任务仍在创建，请稍后重试或查询任务列表")
		return
	}
	task, err := s.m.CreateTaskWithOptions(description, goal, db.TaskCreateOptions{
		Name: name, CompanyIDs: companyIDs, LLMProfileIDs: req.LLMProfileIDs,
		TimeoutSeconds: req.TimeoutSeconds, PlanHeartbeatSeconds: req.PlanHeartbeat,
		CoverageEnabled: req.CoverageEnabled, SuppressScopeBootstrap: true, CompanyIDsForDisplay: true,
		CyberspaceRequestID: req.RequestID,
	})
	if err != nil {
		// A concurrent recovery or retried request may already have committed
		// the same durable request ID. Return that task instead of surfacing a
		// unique-index error or creating a second task.
		if existing, findErr := pg.GetTaskByCyberspaceRequest(req.RequestID); findErr == nil && existing != nil {
			loaded, taskID := s.cyberspaceTaskFromPG(existing)
			importResult := s.finishCyberspaceTaskRequest(r.Context(), req, state, loaded, taskID, acquired, true)
			s.writeCyberspaceTaskResponse(w, loaded, taskID, importResult, true, true, http.StatusOK)
			return
		}
		_ = store.FailTaskRequest(r.Context(), req.RequestID, err.Error())
		writeErr(w, http.StatusInternalServerError, "创建任务失败: "+err.Error())
		return
	}
	createdID, _ := strconv.ParseInt(task.ID, 10, 64)
	importResult := s.finishCyberspaceTaskRequest(r.Context(), req, state, task, createdID, true, false)
	s.writeCyberspaceTaskResponse(w, task, createdID, importResult, false, false, http.StatusCreated)
}

// finishCyberspaceTaskRequest performs the side effects that follow the task
// row commit. Import links/scopes are idempotent; start is only compensated
// for a never-admitted bootstrap task. The request row stores the receipt so
// duplicate/recovered responses can render the same result.
func (s *Server) finishCyberspaceTaskRequest(
	ctx context.Context,
	req cyberspaceCreateTaskRequest,
	state *db.CyberspaceTaskRequest,
	task *Task,
	taskID int64,
	acquired bool,
	recovered bool,
) cyberspaceImportResult {
	store := s.m.PG().Cyberspace()
	result := cyberspaceImportResult{Rows: []cyberspaceImportRow{}}
	if state != nil && len(state.ImportResult) > 0 && string(state.ImportResult) != "null" {
		if err := json.Unmarshal(state.ImportResult, &result); err != nil {
			result = cyberspaceImportResult{Rows: []cyberspaceImportRow{}}
		}
	}
	// Only the lease owner should execute missing work. A waiter that observed
	// the task row while another request still owns the lease must not race it.
	shouldImport := acquired && (state == nil || !state.ImportDone)
	if shouldImport {
		var importErr error
		result, importErr = s.importCyberspaceRows(ctx, cyberspaceImportRequest{
			BatchID: req.BatchID, RowKeys: req.RowKeys, TaskID: taskID,
			AddToScope: req.AddToScope && req.Authorized, ConfirmScope: req.Authorized,
			ScopeRoot: req.ScopeRoot, CompanyID: firstCompanyID(req.CompanyIDs),
			AddCompanyScope: req.AddCompanyScope && req.ConfirmCompany, ConfirmCompany: req.ConfirmCompany,
			CompanyScopeRoot: req.CompanyScopeRoot,
			RequestID:        req.RequestID,
			RequestToken:     state.LeaseToken,
			FactDone:         state.FactDone,
		})
		if importErr != nil {
			result.Warnings = append(result.Warnings, "资产关联未完成: "+importErr.Error())
			result.Retryable = cyberspaceImportRetryable(importErr)
		}
		importComplete := !result.Retryable && !cyberspaceImportRetryable(importErr)
		if err := store.SaveTaskRequestImportOwned(ctx, req.RequestID, state.LeaseToken, taskID, result, importComplete); err != nil {
			result.Retryable = true
			result.Warnings = append(result.Warnings, "幂等导入回执保存失败，请记录任务 ID: "+strconv.FormatInt(taskID, 10))
		}
	}
	if acquired && (state == nil || !state.StartDone) && task != nil {
		if startErr := s.finishCyberspaceTaskStart(task, taskID, req.StartPaused, req.SeedFirstIntent != nil && *req.SeedFirstIntent); startErr != nil {
			result.Warnings = append(result.Warnings, startErr.Error())
		} else if err := store.FinishTaskRequestStartOwned(ctx, req.RequestID, state.LeaseToken, taskID); err != nil {
			result.Warnings = append(result.Warnings, "任务启动状态保存失败，请记录任务 ID: "+strconv.FormatInt(taskID, 10))
		}
	} else if !acquired && !recovered {
		result.Warnings = append(result.Warnings, "相同请求正在完成资产关联/启动，请稍后刷新任务查看")
	}
	return result
}

func cyberspaceImportRetryable(err error) bool {
	if err == nil {
		return false
	}
	// Missing task/company and invalid request shape are permanent for this
	// request. Database outages and unknown storage errors remain retryable.
	return !errors.Is(err, db.ErrTaskAssetTaskNotFound) &&
		!errors.Is(err, db.ErrTaskAssetInvalid) &&
		!errors.Is(err, db.ErrCompanyNotFound) &&
		!errors.Is(err, db.ErrCyberspaceFavoriteRunning)
}

// ensureCyberspaceInitialGoal closes the admission/decomposition race by
// synchronously persisting the operator-provided goal before the engine can
// run. The general LLM goal decomposition is intentionally skipped for these
// lead tasks; the explicit goal and scope are the authoritative bootstrap.
func (s *Server) ensureCyberspaceInitialGoal(task *Task, taskID int64) error {
	if task == nil || !task.ScopeBootstrapSuppressed {
		return nil
	}
	taskIDText := strconv.FormatInt(taskID, 10)
	unlock, lockErr := s.m.pg.Cyberspace().LockTaskRequest(s.ctx, "task-initial-goal:"+taskIDText)
	if lockErr != nil {
		return fmt.Errorf("串行化初始目标写入失败: %w", lockErr)
	}
	defer unlock()
	goals, err := task.Store.ListByKind(db.KindGoal, 1)
	if err != nil {
		return fmt.Errorf("检查任务目标失败: %w", err)
	}
	if len(goals) == 0 {
		goal := strings.TrimSpace(task.Goal)
		if goal == "" {
			goal = "对已确认授权的测绘资产进行攻击面梳理与漏洞验证；范围外目标只记录，不测试。"
		}
		origin, _ := task.Store.OriginFactID()
		id, addErr := task.Store.AddNode(db.KindGoal, map[string]any{"text": goal}, 0, "open", "system", nil)
		if addErr != nil {
			return fmt.Errorf("写入初始任务目标失败: %w", addErr)
		}
		if origin > 0 && id > 0 {
			_ = task.Store.Link(origin, db.RelSpawns, id)
		}
	}
	if err := s.m.pg.MarkBootstrapDecomposeDone(taskID); err != nil {
		return fmt.Errorf("保存目标初始化状态失败: %w", err)
	}
	task.BootstrapDecomposeDone = true
	return nil
}

func (s *Server) finishCyberspaceTaskStart(task *Task, taskID int64, startPaused, seedFirstIntent bool) error {
	if task == nil {
		return fmt.Errorf("任务句柄不可用，未确认启动状态")
	}
	lifecycle := task.lifecycleSnapshot()
	if !isTerminalStatus(lifecycle.Status) {
		if err := s.ensureCyberspaceInitialGoal(task, taskID); err != nil {
			return err
		}
	}
	if startPaused {
		if lifecycle.Paused {
			return nil
		}
		if s.engine.Started(task.ID) || lifecycle.Queued || lifecycle.Status != "created" {
			if _, err := s.applyTaskControl(task, "pause"); err != nil && !strings.Contains(err.Error(), "已经暂停") {
				return fmt.Errorf("任务已创建，但初始暂停失败: %w", err)
			}
			return nil
		}
		if err := s.m.ApplyTaskPause(task.ID); err != nil {
			return fmt.Errorf("任务已创建，但初始暂停失败: %w", err)
		}
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = true
			state.Queued = false
			// ApplyTaskPause intentionally preserves the existing status
			// (created/running); admission uses that status as its CAS old
			// value and clears paused on resume. Do not invent "paused".
		})
		s.engine.Pause(task.ID, agent.AbortPausedByUser)
		return nil
	}
	if isTerminalStatus(lifecycle.Status) {
		return nil
	}
	// Never revive a terminal task or clear a user pause while retrying the
	// task-request receipt. Paused/queued tasks keep their durable scheduler
	// state; their goals are now ready for a later resume.
	if lifecycle.Paused || lifecycle.Queued {
		return nil
	}
	if lifecycle.Status == "running" || lifecycle.FirstRunAt > 0 {
		// Already admitted before a crash/retry. Do not call admit again: a
		// concurrent pause/terminal transition could otherwise be overwritten.
		return nil
	}
	if lifecycle.Status != "created" {
		return nil
	}
	if err := s.launchTaskWithResult(task, "", seedFirstIntent); err != nil {
		return fmt.Errorf("任务启动失败，可稍后重试: %w", err)
	}
	return nil
}

func (s *Server) cyberspaceTaskFromPG(pt *db.Task) (*Task, int64) {
	if pt == nil {
		return nil, 0
	}
	id := strconv.FormatInt(pt.ID, 10)
	if cached, ok := s.m.Task(id); ok {
		return cached, pt.ID
	}
	task := taskFromPG(pt, s.m.pg.Exploration(pt.ExplorationID), s.m.interceptor)
	s.m.mu.Lock()
	if cached, ok := s.m.tasks[id]; ok {
		s.m.mu.Unlock()
		return cached, pt.ID
	}
	s.m.tasks[id] = task
	s.m.mu.Unlock()
	return task, pt.ID
}

func (s *Server) writeCyberspaceTaskResponse(w http.ResponseWriter, task *Task, taskID int64, result cyberspaceImportResult, duplicate, recovered bool, status int) {
	resp := map[string]any{
		"task_id": taskID, "import": result, "duplicate": duplicate, "recovered": recovered,
	}
	if task != nil {
		resp["task"] = taskDTO(task, s.resolvedTaskStatus(task))
	}
	writeJSON(w, status, resp)
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}

// restoreCyberspaceBootstrap repairs the narrow crash window between task
// admission (status=running) and persistence of the first decomposed goal.
// It runs before engine loops are started on reload. The task-level lock keeps
// multiple server instances from decomposing the same task concurrently.
// restoreCyberspaceBootstrap synchronously persists the explicit initial goal
// before engine loops start. Unlike the old asynchronous decomposition path,
// there is no empty-goal window in which planner could settle the task.
func (s *Server) restoreCyberspaceBootstrap(t *Task) {
	if t == nil || !t.ScopeBootstrapSuppressed || t.BootstrapDecomposeDone {
		return
	}
	lifecycle := t.lifecycleSnapshot()
	if isTerminalStatus(lifecycle.Status) {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	unlock, err := s.m.pg.Cyberspace().LockTaskRequest(s.ctx, "task-bootstrap:"+t.ID)
	if err != nil {
		return
	}
	defer unlock()
	current, err := s.m.pg.GetTask(taskID)
	if err != nil || current == nil {
		return
	}
	if current.BootstrapDecomposeDone {
		t.BootstrapDecomposeDone = true
		return
	}
	_ = s.ensureCyberspaceInitialGoal(t, taskID)
}

func firstCompanyID(ids []int64) int64 {
	if len(ids) > 0 {
		return ids[0]
	}
	return 0
}

func hashCyberspaceTaskRequest(req cyberspaceCreateTaskRequest) string {
	// Row order is semantically irrelevant for import, so normalize before hash.
	keys := append([]string(nil), req.RowKeys...)
	sortStrings(keys)
	companyIDs := append([]int64(nil), req.CompanyIDs...)
	sortInt64s(companyIDs)
	// LLM profile order is meaningful (primary then failover); do not sort it.
	profileIDs := append([]int64(nil), req.LLMProfileIDs...)
	payload, _ := json.Marshal(map[string]any{
		"batch_id": req.BatchID, "row_keys": keys, "name": req.Name, "goal": req.Goal,
		"company_ids": companyIDs, "authorized": req.Authorized,
		"add_to_scope": req.AddToScope, "confirm_scope": req.Authorized, "scope_root": req.ScopeRoot,
		"add_company_scope": req.AddCompanyScope, "confirm_company_scope": req.ConfirmCompany,
		"company_scope_root": req.CompanyScopeRoot,
		"llm_profile_ids":    profileIDs, "timeout_seconds": req.TimeoutSeconds,
		"plan_heartbeat_seconds": req.PlanHeartbeat, "coverage_enabled": req.CoverageEnabled,
		"seed_first_intent": req.SeedFirstIntent, "start_paused": req.StartPaused,
	})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}

func sortInt64s(values []int64) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}
