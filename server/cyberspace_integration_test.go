package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/just805/pangu/cyberspace"
	"github.com/just805/pangu/db"
)

func TestCyberspaceImportDoesNotWidenTaskScopeWithoutConfirmation(t *testing.T) {
	m, err := NewManager(testDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := &Server{m: m}
	ctx := context.Background()
	stamp := time.Now().UnixNano()

	task, err := m.CreateTaskWithOptions(fmt.Sprintf("cyberspace-import-%d", stamp), "test", db.TaskCreateOptions{
		SuppressScopeBootstrap: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.pg.DeleteTask(parseTaskIDForTest(task.ID)) }()
	taskID := parseTaskIDForTest(task.ID)

	batchID, keys := seedCyberspaceBatchForTest(t, m, "import.example.com", "203.0.113.77")
	before, _ := m.Assets().ListTaskScope(taskID)
	result, err := s.importCyberspaceRows(ctx, cyberspaceImportRequest{BatchID: batchID, RowKeys: keys, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	if result.Errors != 0 || result.Created+result.Existing == 0 || result.Attached == 0 {
		t.Fatalf("import result = %+v", result)
	}
	after, _ := m.Assets().ListTaskScope(taskID)
	if len(after) != len(before) {
		t.Fatalf("scope changed implicitly: before=%+v after=%+v", before, after)
	}
	var links int
	if err := m.pg.QueryRow(`SELECT count(*) FROM task_asset_links WHERE task_id=$1`, taskID).Scan(&links); err != nil {
		t.Fatal(err)
	}
	if links == 0 {
		t.Fatal("expected task asset link")
	}

	// Exact host opt-in must add a subdomain scope, not a root-domain scope.
	scoped, err := s.importCyberspaceRows(ctx, cyberspaceImportRequest{
		BatchID: batchID, RowKeys: keys, TaskID: taskID, AddToScope: true, ConfirmScope: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if scoped.ScopeAdded == 0 {
		t.Fatalf("expected scope addition, warnings=%v", scoped.Warnings)
	}
	scope, _ := m.Assets().ListTaskScope(taskID)
	foundExact := false
	for _, row := range scope {
		if row.Kind == "subdomain" && row.Domain == "import.example.com" {
			foundExact = true
		}
		if row.Kind == "root_domain" {
			t.Fatalf("unexpected root-domain widening: %+v", row)
		}
	}
	if !foundExact {
		t.Fatalf("exact host scope missing: %+v", scope)
	}
}

func TestCyberspacePreviewDistinguishesNewAndInvalid(t *testing.T) {
	m, err := NewManager(testDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := &Server{m: m}
	ctx := context.Background()
	batchID, keys := seedCyberspaceBatchForTest(t, m, "preview-new.example.net", "203.0.113.84")
	result, err := s.importCyberspaceRows(ctx, cyberspaceImportRequest{BatchID: batchID, RowKeys: keys, Preview: true})
	if err != nil || result.Created != 1 || result.Errors != 0 || len(result.Rows) != 1 || result.Rows[0].Status != "new" {
		t.Fatalf("new asset preview=%+v err=%v", result, err)
	}
	invalidBatch, err := m.pg.Cyberspace().CreateBatch(ctx, &db.CyberspaceBatch{Query: "invalid", Providers: []string{"fofa"}})
	if err != nil {
		t.Fatal(err)
	}
	invalid := cyberspace.Result{Provider: "fofa", Title: "no target"}
	invalid.Finalize("fofa")
	if err := m.pg.Cyberspace().CompleteBatch(ctx, invalidBatch, nil, []cyberspace.Result{invalid}, ""); err != nil {
		t.Fatal(err)
	}
	invalidPreview, err := s.importCyberspaceRows(ctx, cyberspaceImportRequest{BatchID: invalidBatch, RowKeys: []string{invalid.RowKey}, Preview: true})
	if err != nil || invalidPreview.Errors != 1 || len(invalidPreview.Rows) != 1 || invalidPreview.Rows[0].Status != "invalid" {
		t.Fatalf("invalid preview=%+v err=%v", invalidPreview, err)
	}
}

func TestCyberspaceCompanyAssociationDoesNotWidenCompanyScope(t *testing.T) {
	m, err := NewManager(testDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := &Server{m: m}
	ctx := context.Background()
	companyID, _, err := m.pg.Companies().UpsertCompany("cs-import-company-"+fmt.Sprint(time.Now().UnixNano()), "")
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UnixNano()
	host := fmt.Sprintf("company-%d.example.com", stamp)
	batchID, keys := seedCyberspaceBatchForTest(t, m, host, "203.0.113.79")
	result, err := s.importCyberspaceRows(ctx, cyberspaceImportRequest{BatchID: batchID, RowKeys: keys, CompanyID: companyID})
	if err != nil || result.Errors != 0 {
		t.Fatalf("import result=%+v err=%v", result, err)
	}
	var rules int
	if err := m.pg.QueryRow(`SELECT count(*) FROM company_scope WHERE company_id=$1`, companyID).Scan(&rules); err != nil {
		t.Fatal(err)
	}
	if rules != 0 {
		t.Fatalf("company association wrote %d scope rules without explicit opt-in", rules)
	}
	var attributed int
	if err := m.pg.QueryRow(`SELECT count(*) FROM assets WHERE company_id=$1 AND company_source='explicit'`, companyID).Scan(&attributed); err != nil {
		t.Fatal(err)
	}
	if attributed != 1 {
		var warnings []string
		for _, row := range result.Rows {
			warnings = append(warnings, row.Message)
		}
		t.Fatalf("company association attributed %d assets, want 1; warnings=%v rows=%v", attributed, result.Warnings, warnings)
	}
	missingBatch, missingKeys := seedCyberspaceBatchForTest(t, m, "missing-task.example.net", "203.0.113.81")
	_, err = s.importCyberspaceRows(ctx, cyberspaceImportRequest{BatchID: missingBatch, RowKeys: missingKeys, TaskID: 1 << 62})
	if !errors.Is(err, db.ErrTaskAssetTaskNotFound) {
		t.Fatalf("nonexistent task err=%v, want ErrTaskAssetTaskNotFound", err)
	}
	_, err = s.importCyberspaceRows(ctx, cyberspaceImportRequest{BatchID: missingBatch, RowKeys: missingKeys, CompanyID: 1 << 62})
	if !errors.Is(err, db.ErrCompanyNotFound) {
		t.Fatalf("nonexistent company err=%v, want ErrCompanyNotFound", err)
	}
	var sources int
	if err := m.pg.QueryRow(`SELECT count(*) FROM cyberspace_asset_sources WHERE batch_id=$1`, missingBatch).Scan(&sources); err != nil {
		t.Fatal(err)
	}
	if sources != 0 {
		t.Fatalf("nonexistent task preview/commit wrote %d source rows", sources)
	}
}

func TestCyberspaceAuthorizedButNoScopeOptInStillHasNoCompanyScope(t *testing.T) {
	m, err := NewManager(testDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	companyID, _, err := m.pg.Companies().UpsertCompany("cs-strict-company-"+fmt.Sprint(time.Now().UnixNano()), "")
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTaskWithOptions("strict", "goal", db.TaskCreateOptions{
		CompanyIDs: []int64{companyID}, CompanyIDsForDisplay: true, SuppressScopeBootstrap: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.pg.DeleteTask(parseTaskIDForTest(task.ID)) }()
	scope, err := m.Assets().ListTaskScope(parseTaskIDForTest(task.ID))
	if err != nil {
		t.Fatal(err)
	}
	if len(scope) != 0 {
		t.Fatalf("company display association widened scope: %+v", scope)
	}
	if len(task.CompanyIDs) != 0 || len(task.DisplayCompanyIDs) != 1 || task.DisplayCompanyIDs[0] != companyID {
		t.Fatalf("authorization/display company split incorrect: company=%v display=%v", task.CompanyIDs, task.DisplayCompanyIDs)
	}
	loaded, err := m.pg.GetTask(parseTaskIDForTest(task.ID))
	if err != nil || loaded == nil {
		t.Fatalf("reload task: %v", err)
	}
	if len(loaded.CompanyIDs) != 0 || len(loaded.DisplayCompanyIDs) != 1 || loaded.DisplayCompanyIDs[0] != companyID {
		t.Fatalf("persisted company split incorrect: company=%v display=%v", loaded.CompanyIDs, loaded.DisplayCompanyIDs)
	}
	_, err = m.pg.CreateTaskWithOptions("invalid display company", "goal", db.TaskCreateOptions{
		CompanyIDs: []int64{companyID, 1 << 62}, CompanyIDsForDisplay: true, SuppressScopeBootstrap: true,
	})
	if !errors.Is(err, db.ErrTaskCompanyNotFound) {
		t.Fatalf("display-only company validation err=%v, want ErrTaskCompanyNotFound", err)
	}
}

func TestCyberspaceCreateTaskSuppressesScopeBootstrap(t *testing.T) {
	m, err := NewManager(testDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := New(context.Background(), m, testDir(t), testDir(t), testDir(t))
	defer s.Close()
	batchID, keys := seedCyberspaceBatchForTest(t, m, "lead.example.net", "203.0.113.88")
	body, _ := json.Marshal(map[string]any{
		"request_id": fmt.Sprintf("cs-create-%d", time.Now().UnixNano()),
		"batch_id":   batchID, "row_keys": keys, "name": "unauthorized leads",
		"authorized": false, "add_to_scope": false,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/cyberspace/tasks", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	s.createCyberspaceTask(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		TaskID int64 `json:"task_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.TaskID <= 0 {
		t.Fatalf("response=%s err=%v", rec.Body.String(), err)
	}
	defer func() { _ = m.pg.DeleteTask(resp.TaskID) }()
	scope, err := m.Assets().ListTaskScope(resp.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(scope) != 0 {
		t.Fatalf("unauthorized lead task acquired scope automatically: %+v", scope)
	}
}

func TestCyberspaceCreateTaskStartPaused(t *testing.T) {
	m, err := NewManager(testDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := New(context.Background(), m, testDir(t), testDir(t), testDir(t))
	defer s.Close()
	batchID, keys := seedCyberspaceBatchForTest(t, m, "paused.example.net", "203.0.113.82")
	body, _ := json.Marshal(map[string]any{
		"request_id": fmt.Sprintf("cs-paused-%d", time.Now().UnixNano()),
		"batch_id":   batchID, "row_keys": keys, "name": "paused leads",
		"start_paused": true,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/cyberspace/tasks", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	s.createCyberspaceTask(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		TaskID int64 `json:"task_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.pg.DeleteTask(resp.TaskID) }()
	persisted, err := m.pg.GetTask(resp.TaskID)
	if err != nil || persisted == nil || !persisted.Paused || persisted.Status != "created" || !persisted.BootstrapDecomposeDone {
		t.Fatalf("task was not persisted paused with goal ready and original created status: %+v err=%v", persisted, err)
	}
	goals, goalErr := m.pg.Exploration(persisted.ExplorationID).ListByKind(db.KindGoal, 1)
	if goalErr != nil || len(goals) == 0 {
		t.Fatalf("paused task initial goals=%d err=%v", len(goals), goalErr)
	}
	cached, ok := s.m.Task(fmt.Sprint(resp.TaskID))
	if !ok {
		t.Fatal("created task missing from manager")
	}
	if _, err := s.applyTaskControl(cached, "resume"); err != nil {
		t.Fatalf("resume immediately after create must not fail lifecycle CAS: %v", err)
	}
}

func TestCyberspaceConcurrentCreateTaskReturnsSameID(t *testing.T) {
	m, err := NewManager(testDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := New(context.Background(), m, testDir(t), testDir(t), testDir(t))
	defer s.Close()
	batchID, keys := seedCyberspaceBatchForTest(t, m, "concurrent.example.net", "203.0.113.85")
	requestID := fmt.Sprintf("cs-concurrent-%d", time.Now().UnixNano())
	body, _ := json.Marshal(map[string]any{
		"request_id": requestID, "batch_id": batchID, "row_keys": keys,
		"name": "concurrent leads", "start_paused": true,
	})
	type outcome struct {
		code   int
		taskID int64
	}
	outcomes := make(chan outcome, 2)
	for i := 0; i < 2; i++ {
		go func() {
			req := httptest.NewRequest(http.MethodPost, "/api/cyberspace/tasks", bytes.NewReader(body))
			rec := httptest.NewRecorder()
			s.createCyberspaceTask(rec, req)
			var resp struct {
				TaskID int64 `json:"task_id"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &resp)
			outcomes <- outcome{code: rec.Code, taskID: resp.TaskID}
		}()
	}
	first, second := <-outcomes, <-outcomes
	if first.taskID <= 0 || first.taskID != second.taskID ||
		!((first.code == 201 && second.code == 200) || (first.code == 200 && second.code == 201)) {
		t.Fatalf("outcomes=%+v %+v", first, second)
	}
	defer func() { _ = m.pg.DeleteTask(first.taskID) }()
	var count int
	if err := m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE cyberspace_request_id=$1`, requestID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("tasks for request=%d, want 1", count)
	}
}

func TestCyberspaceTaskRequestIdempotency(t *testing.T) {
	m, err := NewManager(testDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	store := m.pg.Cyberspace()
	ctx := context.Background()
	requestID := fmt.Sprintf("cs-req-%d", time.Now().UnixNano())
	taskID, done, acquired, err := store.BeginTaskRequest(ctx, requestID, "test-hash")
	if err != nil || done || !acquired || taskID != 0 {
		t.Fatalf("first begin: task=%d done=%v acquired=%v err=%v", taskID, done, acquired, err)
	}
	_, _, _, err = store.BeginTaskRequest(ctx, requestID, "test-hash")
	if err != db.ErrCyberspaceRequestInProgress {
		t.Fatalf("concurrent begin err = %v, want in-progress", err)
	}
	recoveredTask, err := m.CreateTaskWithOptions("crash recovery", "goal", db.TaskCreateOptions{
		SuppressScopeBootstrap: true, CyberspaceRequestID: requestID,
	})
	if err != nil {
		t.Fatal(err)
	}
	recoveredID := parseTaskIDForTest(recoveredTask.ID)
	defer func() { _ = m.pg.DeleteTask(recoveredID) }()
	if err := store.FailTaskRequest(ctx, requestID, "simulated crash before completion"); err != nil {
		t.Fatal(err)
	}
	found, err := m.pg.GetTaskByCyberspaceRequest(requestID)
	if err != nil || found == nil || found.ID != recoveredID {
		t.Fatalf("durable request recovery task=%+v err=%v", found, err)
	}
	if err := store.CompleteTaskRequest(ctx, requestID, recoveredID); err != nil {
		t.Fatal(err)
	}
	got, done, acquired, err := store.BeginTaskRequest(ctx, requestID, "test-hash")
	if err != nil || !done || acquired || got != recoveredID {
		t.Fatalf("completed begin: task=%d done=%v acquired=%v err=%v", got, done, acquired, err)
	}
}

func TestCyberspacePortOnlyRowIsInvalidInPreviewAndCommit(t *testing.T) {
	m, err := NewManager(testDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := &Server{m: m}
	ctx := context.Background()
	batchID, err := m.pg.Cyberspace().CreateBatch(ctx, &db.CyberspaceBatch{Query: "port-only", Providers: []string{"fofa"}})
	if err != nil {
		t.Fatal(err)
	}
	r := cyberspace.Result{Provider: "fofa", Port: 6379, Protocol: "redis"}
	r.Finalize("fofa")
	if err := m.pg.Cyberspace().CompleteBatch(ctx, batchID, nil, []cyberspace.Result{r}, ""); err != nil {
		t.Fatal(err)
	}
	preview, err := s.importCyberspaceRows(ctx, cyberspaceImportRequest{BatchID: batchID, RowKeys: []string{r.RowKey}, Preview: true})
	if err != nil || preview.Errors != 1 || preview.Created != 0 || len(preview.Rows) != 1 || preview.Rows[0].Status != "invalid" {
		t.Fatalf("port-only preview=%+v err=%v", preview, err)
	}
	commit, err := s.importCyberspaceRows(ctx, cyberspaceImportRequest{BatchID: batchID, RowKeys: []string{r.RowKey}})
	if err != nil || commit.Errors != 1 || commit.Created != 0 || commit.Existing != 0 || commit.Retryable {
		t.Fatalf("port-only commit=%+v err=%v; permanent row error must not be retryable", commit, err)
	}
}

func TestCyberspaceFailedTaskRequestAllowsCorrectedRetry(t *testing.T) {
	m, err := NewManager(testDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	store := m.pg.Cyberspace()
	ctx := context.Background()
	requestID := fmt.Sprintf("cs-retry-%d", time.Now().UnixNano())
	if _, acquired, err := store.BeginTaskRequestWithPayload(ctx, requestID, "old-hash", []byte(`{"goal":"old"}`)); err != nil || !acquired {
		t.Fatalf("first begin acquired=%v err=%v", acquired, err)
	}
	if err := store.FailTaskRequest(ctx, requestID, "validation failed"); err != nil {
		t.Fatal(err)
	}
	state, acquired, err := store.BeginTaskRequestWithPayload(ctx, requestID, "new-hash", []byte(`{"goal":"corrected"}`))
	if err != nil || !acquired || state.RequestHash != "new-hash" || string(state.Payload) != `{"goal":"corrected"}` {
		t.Fatalf("corrected retry state=%+v acquired=%v err=%v", state, acquired, err)
	}
}

func TestCyberspaceBootstrapRecoveryForRunningTaskWithoutGoals(t *testing.T) {
	m, err := NewManager(testDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := New(context.Background(), m, testDir(t), testDir(t), testDir(t))
	defer s.Close()
	created, err := m.CreateTaskWithOptions("bootstrap crash window", "strict goal", db.TaskCreateOptions{
		SuppressScopeBootstrap: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	taskID := parseTaskIDForTest(created.ID)
	defer func() {
		s.engine.StopTask(created.ID)
		_ = m.pg.DeleteTask(taskID)
	}()
	// Simulate admission committing running before startTaskEngine persists
	// the first decomposed goal.
	if _, err := m.pg.Exec(`UPDATE tasks SET status='running' WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	// status 归属 lifecycleMu（reconcileConcurrency 会在后台经 lifecycleSnapshot 读取）。
	created.lifecycleMu.Lock()
	created.Status = "running"
	created.BootstrapDecomposeDone = false
	created.lifecycleMu.Unlock()
	s.restoreCyberspaceBootstrap(created)
	if !created.BootstrapDecomposeDone {
		t.Fatal("bootstrap recovery must synchronously persist initial goal and marker")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		persisted, err := m.pg.GetTask(taskID)
		if err == nil && persisted != nil && persisted.BootstrapDecomposeDone {
			goals, goalErr := created.Store.ListByKind(db.KindGoal, 1)
			if goalErr == nil && len(goals) > 0 {
				return
			}
		}
		select {
		case <-time.After(100 * time.Millisecond):
		case <-s.ctx.Done():
			t.Fatal("server context closed")
		}
	}
	t.Fatal("running task without goals did not recover bootstrap decomposition")
}

func TestCyberspaceTaskRequestAdvisoryLockMutualExclusion(t *testing.T) {
	m, err := NewManager(testDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	ctx := context.Background()
	store := m.pg.Cyberspace()
	requestID := fmt.Sprintf("cs-lock-%d", time.Now().UnixNano())
	unlock, err := store.LockTaskRequest(ctx, requestID)
	if err != nil {
		t.Fatal(err)
	}
	var blocked bool
	if err := m.pg.QueryRow(`SELECT pg_try_advisory_lock(hashtextextended('cyberspace-task-request:' || $1, 0))`, requestID).Scan(&blocked); err != nil {
		t.Fatal(err)
	}
	if blocked {
		_, _ = m.pg.Exec(`SELECT pg_advisory_unlock(hashtextextended('cyberspace-task-request:' || $1, 0))`, requestID)
		t.Fatal("second connection acquired request lock while held")
	}
	unlock()
	unlock2, err := store.LockTaskRequest(ctx, requestID)
	if err != nil {
		t.Fatal(err)
	}
	unlock2()
}

func TestCyberspaceBoundFailedRequestCannotRewritePayload(t *testing.T) {
	m, err := NewManager(testDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	ctx := context.Background()
	store := m.pg.Cyberspace()
	requestID := fmt.Sprintf("cs-bound-failed-%d", time.Now().UnixNano())
	original := []byte(`{"batch_id":1,"scope":"original"}`)
	state, acquired, err := store.BeginTaskRequestWithPayload(ctx, requestID, "original-hash", original)
	if err != nil || !acquired {
		t.Fatalf("begin acquired=%v err=%v", acquired, err)
	}
	task, err := m.CreateTaskWithOptions("bound failed recovery", "goal", db.TaskCreateOptions{
		SuppressScopeBootstrap: true, CyberspaceRequestID: requestID,
	})
	if err != nil {
		t.Fatal(err)
	}
	taskID := parseTaskIDForTest(task.ID)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	// Simulate the narrow create-error path: task row committed, request row
	// failed and its task_id not backfilled.
	if _, err := m.pg.Exec(`UPDATE cyberspace_task_requests SET status='failed' WHERE request_id=$1`, requestID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.BeginTaskRequestWithPayload(ctx, requestID, "changed-hash", []byte(`{"batch_id":2,"scope":"changed"}`)); !errors.Is(err, db.ErrCyberspaceRequestHash) {
		t.Fatalf("changed hash on durably bound task err=%v, want ErrCyberspaceRequestHash", err)
	}
	recovered, acquired, err := store.BeginTaskRequestWithPayload(ctx, requestID, "original-hash", original)
	var gotPayload, wantPayload any
	_ = json.Unmarshal(recovered.Payload, &gotPayload)
	_ = json.Unmarshal(original, &wantPayload)
	if err != nil || !acquired || !reflect.DeepEqual(gotPayload, wantPayload) {
		t.Fatalf("bound recovery acquired=%v state=%+v err=%v", acquired, recovered, err)
	}
	if err := store.SaveTaskRequestImportOwned(ctx, requestID, "wrong-token", taskID, cyberspaceImportResult{}, true); !errors.Is(err, db.ErrCyberspaceRequestInProgress) {
		t.Fatalf("wrong lease token import err=%v", err)
	}
	if err := store.FinishTaskRequestStartOwned(ctx, requestID, "wrong-token", taskID); !errors.Is(err, db.ErrCyberspaceRequestInProgress) {
		t.Fatalf("wrong lease token start err=%v", err)
	}
	state, err = store.GetTaskRequest(ctx, requestID)
	_ = json.Unmarshal(state.Payload, &gotPayload)
	if err != nil || state.ImportDone || state.StartDone || !reflect.DeepEqual(gotPayload, wantPayload) {
		t.Fatalf("failed ownership writes changed state: %+v err=%v", state, err)
	}
}

func TestCyberspaceRecoverTaskCompletionAndDuplicateReceipt(t *testing.T) {
	m, err := NewManager(testDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := New(context.Background(), m, testDir(t), testDir(t), testDir(t))
	defer s.Close()
	ctx := context.Background()
	store := m.pg.Cyberspace()
	batchID, keys := seedCyberspaceBatchForTest(t, m, "recover.example.net", "203.0.113.86")
	requestID := fmt.Sprintf("cs-recover-%d", time.Now().UnixNano())
	reqBody := cyberspaceCreateTaskRequest{
		RequestID: requestID, BatchID: batchID, RowKeys: keys, Name: "recover paused", StartPaused: true,
	}
	rawReq, _ := json.Marshal(reqBody)
	if _, acquired, err := store.BeginTaskRequestWithPayload(ctx, requestID, hashCyberspaceTaskRequest(reqBody), rawReq); err != nil || !acquired {
		t.Fatalf("begin acquired=%v err=%v", acquired, err)
	}
	created, err := m.CreateTaskWithOptions("recover after commit", "goal", db.TaskCreateOptions{
		SuppressScopeBootstrap: true, CompanyIDsForDisplay: true, CyberspaceRequestID: requestID,
	})
	if err != nil {
		t.Fatal(err)
	}
	taskID := parseTaskIDForTest(created.ID)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	if err := store.SaveTaskRequestImport(ctx, requestID, taskID, cyberspaceImportResult{Rows: []cyberspaceImportRow{}}, false); err != nil {
		t.Fatal(err)
	}

	call := func() *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{
			"request_id": requestID, "batch_id": batchID, "row_keys": keys,
			"name": "recover paused", "start_paused": true,
		})
		req := httptest.NewRequest(http.MethodPost, "/api/cyberspace/tasks", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		s.createCyberspaceTask(rec, req)
		return rec
	}
	first := call()
	if first.Code != http.StatusOK {
		t.Fatalf("recovery status=%d body=%s", first.Code, first.Body.String())
	}
	var firstResp struct {
		TaskID  int64                  `json:"task_id"`
		Import  cyberspaceImportResult `json:"import"`
		Recover bool                   `json:"recovered"`
	}
	if err := json.Unmarshal(first.Body.Bytes(), &firstResp); err != nil {
		t.Fatal(err)
	}
	if firstResp.TaskID != taskID || !firstResp.Recover || firstResp.Import.Attached == 0 {
		t.Fatalf("recovery response=%+v body=%s", firstResp, first.Body.String())
	}
	persisted, err := m.pg.GetTask(taskID)
	if err != nil || persisted == nil || !persisted.Paused {
		t.Fatalf("recovered task not paused: %+v err=%v", persisted, err)
	}
	second := call()
	if second.Code != http.StatusOK {
		t.Fatalf("duplicate status=%d body=%s", second.Code, second.Body.String())
	}
	var secondResp struct {
		TaskID int64                  `json:"task_id"`
		Import cyberspaceImportResult `json:"import"`
	}
	if err := json.Unmarshal(second.Body.Bytes(), &secondResp); err != nil || secondResp.TaskID != taskID || secondResp.Import.Attached == 0 {
		t.Fatalf("duplicate response=%+v err=%v body=%s", secondResp, err, second.Body.String())
	}
	var links int
	if err := m.pg.QueryRow(`SELECT count(*) FROM task_asset_links WHERE task_id=$1`, taskID).Scan(&links); err != nil || links != 1 {
		t.Fatalf("task asset links=%d err=%v, want 1", links, err)
	}
	state, err := store.GetTaskRequest(ctx, requestID)
	if err != nil || state.Status != "done" || !state.ImportDone || !state.StartDone {
		t.Fatalf("request state=%+v err=%v", state, err)
	}
}

func TestCyberspaceAutomaticBootstrapCASDoesNotClearConcurrentPause(t *testing.T) {
	m, err := NewManager(testDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	task, err := m.CreateTaskWithOptions("pause cas", "goal", db.TaskCreateOptions{SuppressScopeBootstrap: true})
	if err != nil {
		t.Fatal(err)
	}
	taskID := parseTaskIDForTest(task.ID)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	err = m.applyTaskAdmissionIfNotPaused(task.ID, "created", "running", false, "bootstrap", false)
	if err == nil {
		t.Fatal("automatic bootstrap CAS succeeded after concurrent pause")
	}
	persisted, getErr := m.pg.GetTask(taskID)
	if getErr != nil || persisted == nil || !persisted.Paused || persisted.Status != "created" {
		t.Fatalf("concurrent pause was overwritten: %+v err=%v", persisted, getErr)
	}
}

func TestCyberspaceStartCompletionDoesNotRevivePausedOrTerminalTask(t *testing.T) {
	m, err := NewManager(testDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := New(context.Background(), m, testDir(t), testDir(t), testDir(t))
	defer s.Close()
	for _, status := range []string{"paused", "done"} {
		task, err := m.CreateTaskWithOptions("terminal guard "+status, "goal", db.TaskCreateOptions{SuppressScopeBootstrap: true})
		if err != nil {
			t.Fatal(err)
		}
		taskID := parseTaskIDForTest(task.ID)
		defer func() { _ = m.pg.DeleteTask(taskID) }()
		if _, err := m.pg.Exec(`UPDATE tasks SET status=$2, paused=$3 WHERE id=$1`, taskID, status, status == "paused"); err != nil {
			t.Fatal(err)
		}
		task.Status = status
		task.Paused = status == "paused"
		if err := s.finishCyberspaceTaskStart(task, taskID, false, false); err != nil {
			t.Fatalf("%s start compensation: %v", status, err)
		}
		persisted, err := m.pg.GetTask(taskID)
		if err != nil || persisted == nil || persisted.Status != status || persisted.Paused != (status == "paused") {
			t.Fatalf("%s task was revived: %+v err=%v", status, persisted, err)
		}
	}
}

func TestCyberspaceTaskFactNotDuplicatedAfterReceiptRetry(t *testing.T) {
	m, err := NewManager(testDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := New(context.Background(), m, testDir(t), testDir(t), testDir(t))
	defer s.Close()
	ctx := context.Background()
	store := m.pg.Cyberspace()
	task, err := m.CreateTaskWithOptions("fact idempotency", "goal", db.TaskCreateOptions{SuppressScopeBootstrap: true})
	if err != nil {
		t.Fatal(err)
	}
	taskID := parseTaskIDForTest(task.ID)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	batchID, keys := seedCyberspaceBatchForTest(t, m, "fact.example.net", "203.0.113.89")
	requestID := fmt.Sprintf("cs-fact-%d", time.Now().UnixNano())
	state, acquired, err := store.BeginTaskRequestWithPayload(ctx, requestID, "hash", []byte(`{}`))
	if err != nil || !acquired {
		t.Fatalf("begin acquired=%v err=%v", acquired, err)
	}
	base := cyberspaceImportRequest{BatchID: batchID, RowKeys: keys, TaskID: taskID, RequestID: requestID, RequestToken: state.LeaseToken}
	if _, err := s.importCyberspaceRows(ctx, base); err != nil {
		t.Fatal(err)
	}
	// Simulate the receipt save failing after the fact committed: fact_done is
	// already true, so the retry must not append another fact.
	retry := base
	retry.FactDone = true
	if _, err := s.importCyberspaceRows(ctx, retry); err != nil {
		t.Fatal(err)
	}
	var facts int
	if err := m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes
 WHERE exploration_id=$1 AND kind='fact' AND origin='cyberspace'`, task.ExpID).Scan(&facts); err != nil {
		t.Fatal(err)
	}
	if facts != 1 {
		t.Fatalf("cyberspace task facts=%d, want 1", facts)
	}
	state, err = store.GetTaskRequest(ctx, requestID)
	if err != nil || !state.FactDone {
		t.Fatalf("fact_done not persisted: %+v err=%v", state, err)
	}
}

func TestCyberspaceImportErrorClassification(t *testing.T) {
	if cyberspaceImportRetryable(db.ErrCompanyNotFound) {
		t.Fatal("deleted company must not make task import retry forever")
	}
	if cyberspaceImportRetryable(db.ErrTaskAssetTaskNotFound) {
		t.Fatal("deleted task must not make task import retry forever")
	}
	if !cyberspaceImportRetryable(errors.New("database is closed")) {
		t.Fatal("storage outage must remain retryable")
	}
	for _, permanent := range []error{db.ErrCompanyNotFound, db.ErrTaskAssetTaskNotFound, db.ErrTaskAssetInvalid} {
		result := cyberspaceImportResult{}
		complete := !result.Retryable && !cyberspaceImportRetryable(permanent)
		if !complete {
			t.Fatalf("permanent import error %v must still complete the request", permanent)
		}
	}
}

func TestCyberspaceMonitorPartialCoverageKeepsBaseline(t *testing.T) {
	m, err := NewManager(testDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := New(context.Background(), m, testDir(t), testDir(t), testDir(t))
	defer s.Close()
	ctx := context.Background()
	store := m.pg.Cyberspace()
	oldBatch, oldKeys := seedCyberspaceBatchForTest(t, m, "baseline.example.net", "203.0.113.83")
	_ = oldKeys
	favID, err := store.CreateFavorite(ctx, &db.CyberspaceFavorite{
		Name: "coverage", Query: "q", Providers: []string{"fofa", "hunter"}, PageSize: 20, IntervalMinutes: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.DeleteFavorite(ctx, favID) }()
	if err := store.FinishFavoriteRun(ctx, favID, oldBatch, true, nil, "", 60); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting("cyberspace_provider_configs_v1", `{"fofa":{"config":{"enabled":true,"api_key":"fixture"}},"hunter":{"config":{"enabled":true,"api_key":"fixture"}}}`); err != nil {
		t.Fatal(err)
	}
	oldRunner := cyberspaceSearchRunner
	cyberspaceSearchRunner = func(_ context.Context, _ cyberspace.SearchRequest, _ []cyberspace.ProviderSelection) cyberspace.SearchAllResponse {
		return cyberspace.SearchAllResponse{Providers: []cyberspace.Status{{Provider: "fofa", OK: true}, {Provider: "hunter", OK: false, Error: "fixture failure"}}}
	}
	t.Cleanup(func() { cyberspaceSearchRunner = oldRunner })
	token, ok, err := store.ClaimFavoriteToken(ctx, favID, false, time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim ok=%v err=%v", ok, err)
	}
	s.runCyberspaceFavorite(favID, "manual_monitor", token)
	fav, err := store.GetFavorite(ctx, favID)
	if err != nil || fav.BaselineBatchID == nil || *fav.BaselineBatchID != oldBatch || fav.LastError == "" || fav.Running {
		t.Fatalf("partial coverage changed baseline: %+v err=%v", fav, err)
	}
}

func seedCyberspaceBatchForTest(t *testing.T, m *Manager, host, ip string) (int64, []string) {
	t.Helper()
	ctx := context.Background()
	store := m.pg.Cyberspace()
	batchID, err := store.CreateBatch(ctx, &db.CyberspaceBatch{Query: `domain="example.com"`, Providers: []string{"fofa"}, Page: 1, PageSize: 20})
	if err != nil {
		t.Fatal(err)
	}
	r := cyberspace.Result{Provider: "fofa", Host: host, Domain: host, IP: ip, Port: 443, Protocol: "https", Title: "fixture"}
	r.Finalize("fofa")
	if err := store.CompleteBatch(ctx, batchID, []cyberspace.Status{{Provider: "fofa", OK: true, Count: 1}}, []cyberspace.Result{r}, ""); err != nil {
		t.Fatal(err)
	}
	return batchID, []string{r.RowKey}
}

func parseTaskIDForTest(id string) int64 {
	var n int64
	_, _ = fmt.Sscan(id, &n)
	return n
}
