package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/just805/pangu/cyberspace"
)

// CyberspaceStore persists search snapshots and monitor state. Provider
// credentials stay in settings and are never stored in these tables.
type CyberspaceStore struct{ db *DB }

func (d *DB) Cyberspace() *CyberspaceStore { return &CyberspaceStore{db: d} }

type CyberspaceBatch struct {
	ID             int64               `json:"id"`
	FavoriteID     *int64              `json:"favorite_id,omitempty"`
	Kind           string              `json:"kind"`
	Query          string              `json:"query"`
	Providers      []string            `json:"providers"`
	Page           int                 `json:"page"`
	PageSize       int                 `json:"page_size"`
	Status         string              `json:"status"`
	ProviderStatus []cyberspace.Status `json:"provider_status"`
	ResultCount    int                 `json:"result_count"`
	Error          string              `json:"error,omitempty"`
	Actor          string              `json:"actor,omitempty"`
	IsBaseline     bool                `json:"is_baseline"`
	StartedAt      time.Time           `json:"started_at"`
	CompletedAt    *time.Time          `json:"completed_at,omitempty"`
	CreatedAt      time.Time           `json:"created_at"`
}

type CyberspaceFavorite struct {
	ID              int64           `json:"id"`
	Name            string          `json:"name"`
	Query           string          `json:"query"`
	Providers       []string        `json:"providers"`
	PageSize        int             `json:"page_size"`
	MonitorEnabled  bool            `json:"monitor_enabled"`
	IntervalMinutes int             `json:"interval_minutes"`
	LastBatchID     *int64          `json:"last_batch_id,omitempty"`
	BaselineBatchID *int64          `json:"baseline_batch_id,omitempty"`
	LastRunAt       *time.Time      `json:"last_run_at,omitempty"`
	NextRunAt       *time.Time      `json:"next_run_at,omitempty"`
	Running         bool            `json:"running"`
	LastError       string          `json:"last_error,omitempty"`
	LastDiff        json.RawMessage `json:"last_diff,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

type CyberspaceChange struct {
	ID              int64           `json:"id"`
	FavoriteID      int64           `json:"favorite_id"`
	BatchID         int64           `json:"batch_id"`
	PreviousBatchID *int64          `json:"previous_batch_id,omitempty"`
	Diff            json.RawMessage `json:"diff"`
	AddedCount      int             `json:"added_count"`
	RemovedCount    int             `json:"removed_count"`
	ChangedCount    int             `json:"changed_count"`
	Notified        bool            `json:"notified"`
	CreatedAt       time.Time       `json:"created_at"`
}

type CyberspaceTaskRequest struct {
	RequestID    string          `json:"request_id"`
	TaskID       int64           `json:"task_id"`
	Status       string          `json:"status"`
	RequestHash  string          `json:"request_hash"`
	Payload      json.RawMessage `json:"payload,omitempty"`
	ImportResult json.RawMessage `json:"import_result,omitempty"`
	ImportDone   bool            `json:"import_done"`
	StartDone    bool            `json:"start_done"`
	FactDone     bool            `json:"fact_done"`
	LeaseToken   string          `json:"-"`
}

var (
	ErrCyberspaceRequestInProgress = errors.New("相同 request_id 的任务正在创建中")
	ErrCyberspaceRequestHash       = errors.New("request_id 已用于不同的任务参数，请生成新的 request_id")
	ErrCyberspaceFavoriteRunning   = errors.New("收藏正在运行，请结束后再修改查询口径")
)

func (s *CyberspaceStore) CreateBatch(ctx context.Context, b *CyberspaceBatch) (int64, error) {
	if b.Page <= 0 {
		b.Page = 1
	}
	if b.PageSize <= 0 {
		b.PageSize = cyberspace.DefaultPageSize
	}
	if b.Kind == "" {
		b.Kind = "search"
	}
	providers := b.Providers
	if providers == nil {
		providers = []string{}
	}
	var id int64
	err := s.db.QueryRowContext(ctx, `
INSERT INTO cyberspace_batches(favorite_id,kind,query,providers,page,page_size,status,actor,is_baseline,started_at)
VALUES ($1,$2,$3,$4::text[],$5,$6,'running',$7,$8,now()) RETURNING id`,
		b.FavoriteID, b.Kind, b.Query, marshalStringArray(providers), b.Page, b.PageSize, b.Actor, b.IsBaseline).Scan(&id)
	return id, err
}

func (s *CyberspaceStore) CompleteBatch(ctx context.Context, id int64, statuses []cyberspace.Status, results []cyberspace.Result, errText string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rawStatuses, _ := json.Marshal(statuses)
	status := "done"
	success, failed := 0, 0
	for _, st := range statuses {
		if st.OK {
			success++
		} else {
			failed++
		}
	}
	switch {
	case failed > 0 && success == 0:
		status = "failed"
	case failed > 0:
		status = "partial"
	}
	if errText != "" && success == 0 {
		status = "failed"
	}
	now := time.Now()
	if _, err := tx.ExecContext(ctx, `
UPDATE cyberspace_batches SET status=$2,provider_status=$3,result_count=$4,error=$5,completed_at=$6
WHERE id=$1`, id, status, rawStatuses, len(results), truncateText(errText, 2000), now); err != nil {
		return err
	}
	for _, r := range results {
		raw := r.Raw
		r.Raw = nil
		data, err := json.Marshal(r)
		if err != nil {
			continue
		}
		var rawJSON any
		if raw != nil {
			rawJSON = raw
		}
		_, err = tx.ExecContext(ctx, `
INSERT INTO cyberspace_results(batch_id,row_key,identity,provider,provider_id,data,raw,host,ip,port,protocol,url,title,status_code)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
ON CONFLICT (batch_id,row_key) DO UPDATE SET data=EXCLUDED.data,raw=EXCLUDED.raw,title=EXCLUDED.title`,
			id, r.RowKey, r.Identity, r.Provider, r.ProviderID, data, rawJSON,
			r.Host, r.IP, r.Port, r.Protocol, r.URL, truncateText(r.Title, 1000), r.StatusCode)
		if err != nil {
			return fmt.Errorf("保存测绘结果 %s: %w", r.RowKey, err)
		}
	}
	return tx.Commit()
}

func (s *CyberspaceStore) GetBatch(ctx context.Context, id int64) (*CyberspaceBatch, error) {
	var b CyberspaceBatch
	var statuses []byte
	var completed sql.NullTime
	var favorite sql.NullInt64
	var providers string
	err := s.db.QueryRowContext(ctx, `
SELECT id,favorite_id,kind,query,providers,page,page_size,status,provider_status,result_count,error,actor,is_baseline,started_at,completed_at,created_at
FROM cyberspace_batches WHERE id=$1`, id).Scan(
		&b.ID, &favorite, &b.Kind, &b.Query, &providers, &b.Page, &b.PageSize, &b.Status,
		&statuses, &b.ResultCount, &b.Error, &b.Actor, &b.IsBaseline, &b.StartedAt, &completed, &b.CreatedAt)
	if err != nil {
		return nil, err
	}
	b.Providers = scanStringArray(providers)
	if favorite.Valid {
		b.FavoriteID = &favorite.Int64
	}
	if completed.Valid {
		b.CompletedAt = &completed.Time
	}
	_ = json.Unmarshal(statuses, &b.ProviderStatus)
	return &b, nil
}

func (s *CyberspaceStore) ListBatches(ctx context.Context, favoriteID int64, limit, offset int) ([]*CyberspaceBatch, int, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	where := ""
	args := []any{}
	if favoriteID > 0 {
		where = " WHERE favorite_id=$1"
		args = append(args, favoriteID)
	}
	total := 0
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM cyberspace_batches`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, limit, offset)
	query := `SELECT id,favorite_id,kind,query,providers,page,page_size,status,provider_status,result_count,error,actor,is_baseline,started_at,completed_at,created_at
FROM cyberspace_batches` + where + ` ORDER BY id DESC LIMIT $` + fmt.Sprint(len(args)-1) + ` OFFSET $` + fmt.Sprint(len(args))
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []*CyberspaceBatch
	for rows.Next() {
		var b CyberspaceBatch
		var statuses []byte
		var completed sql.NullTime
		var favorite sql.NullInt64
		var providers string
		if err := rows.Scan(&b.ID, &favorite, &b.Kind, &b.Query, &providers, &b.Page, &b.PageSize, &b.Status,
			&statuses, &b.ResultCount, &b.Error, &b.Actor, &b.IsBaseline, &b.StartedAt, &completed, &b.CreatedAt); err != nil {
			return nil, 0, err
		}
		b.Providers = scanStringArray(providers)
		if favorite.Valid {
			b.FavoriteID = &favorite.Int64
		}
		if completed.Valid {
			b.CompletedAt = &completed.Time
		}
		_ = json.Unmarshal(statuses, &b.ProviderStatus)
		out = append(out, &b)
	}
	return out, total, rows.Err()
}

func (s *CyberspaceStore) ListResults(ctx context.Context, batchID int64) ([]cyberspace.Result, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT data,raw FROM cyberspace_results WHERE batch_id=$1 ORDER BY id`, batchID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []cyberspace.Result{}
	for rows.Next() {
		var data, raw []byte
		if err := rows.Scan(&data, &raw); err != nil {
			return nil, err
		}
		var r cyberspace.Result
		if err := json.Unmarshal(data, &r); err != nil {
			continue
		}
		if len(raw) > 0 && string(raw) != "null" {
			_ = json.Unmarshal(raw, &r.Raw)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *CyberspaceStore) GetResultsByKeys(ctx context.Context, batchID int64, keys []string) ([]cyberspace.Result, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT data,raw FROM cyberspace_results WHERE batch_id=$1 AND row_key=ANY($2::text[]) ORDER BY id`, batchID, keys)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []cyberspace.Result{}
	for rows.Next() {
		var data, raw []byte
		if err := rows.Scan(&data, &raw); err != nil {
			return nil, err
		}
		var r cyberspace.Result
		if json.Unmarshal(data, &r) != nil {
			continue
		}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &r.Raw)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func scanStringArray(raw string) []string {
	if strings.TrimSpace(raw) == "" || raw == "{}" {
		return []string{}
	}
	var out []string
	// pgx may return []byte; database/sql gives the Postgres text notation.
	// JSON-looking arrays are accepted as a defensive fallback.
	if strings.HasPrefix(strings.TrimSpace(raw), "[") {
		if json.Unmarshal([]byte(raw), &out) == nil {
			return out
		}
	}
	body := strings.TrimPrefix(strings.TrimSuffix(raw, "}"), "{")
	for _, part := range strings.Split(body, ",") {
		part = strings.TrimSpace(part)
		part = strings.Trim(part, `"`)
		part = strings.ReplaceAll(part, `\"`, `"`)
		part = strings.ReplaceAll(part, `\\`, `\`)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func scanFavorite(row interface{ Scan(...any) error }) (*CyberspaceFavorite, error) {
	var f CyberspaceFavorite
	var lastBatch, baseline sql.NullInt64
	var lastRun, nextRun sql.NullTime
	var lastDiff []byte
	var providers string
	err := row.Scan(&f.ID, &f.Name, &f.Query, &providers, &f.PageSize, &f.MonitorEnabled,
		&f.IntervalMinutes, &lastBatch, &baseline, &lastRun, &nextRun, &f.Running,
		&f.LastError, &lastDiff, &f.CreatedAt, &f.UpdatedAt)
	if err != nil {
		return nil, err
	}
	f.Providers = scanStringArray(providers)
	if lastBatch.Valid {
		f.LastBatchID = &lastBatch.Int64
	}
	if baseline.Valid {
		f.BaselineBatchID = &baseline.Int64
	}
	if lastRun.Valid {
		f.LastRunAt = &lastRun.Time
	}
	if nextRun.Valid {
		f.NextRunAt = &nextRun.Time
	}
	if len(lastDiff) > 0 {
		f.LastDiff = json.RawMessage(lastDiff)
	}
	return &f, nil
}

const favoriteCols = `id,name,query,providers,page_size,monitor_enabled,interval_minutes,last_batch_id,baseline_batch_id,last_run_at,next_run_at,running,last_error,last_diff,created_at,updated_at`

func (s *CyberspaceStore) ListFavorites(ctx context.Context) ([]*CyberspaceFavorite, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+favoriteCols+` FROM cyberspace_favorites ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*CyberspaceFavorite
	for rows.Next() {
		f, err := scanFavorite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *CyberspaceStore) GetFavorite(ctx context.Context, id int64) (*CyberspaceFavorite, error) {
	return scanFavorite(s.db.QueryRowContext(ctx, `SELECT `+favoriteCols+` FROM cyberspace_favorites WHERE id=$1`, id))
}

func (s *CyberspaceStore) CreateFavorite(ctx context.Context, f *CyberspaceFavorite) (int64, error) {
	if f.PageSize <= 0 {
		f.PageSize = cyberspace.DefaultPageSize
	}
	if f.IntervalMinutes < 60 {
		f.IntervalMinutes = 1440
	}
	var next any
	if f.MonitorEnabled {
		next = time.Now().Add(time.Duration(f.IntervalMinutes) * time.Minute)
	}
	var id int64
	err := s.db.QueryRowContext(ctx, `
INSERT INTO cyberspace_favorites(name,query,providers,page_size,monitor_enabled,interval_minutes,next_run_at)
VALUES ($1,$2,$3::text[],$4,$5,$6,$7) RETURNING id`,
		f.Name, f.Query, marshalStringArray(f.Providers), f.PageSize, f.MonitorEnabled, f.IntervalMinutes, next).Scan(&id)
	return id, err
}

func (s *CyberspaceStore) UpdateFavorite(ctx context.Context, f *CyberspaceFavorite) error {
	if f.IntervalMinutes < 60 {
		return fmt.Errorf("监控间隔不能小于 60 分钟")
	}
	current, err := s.GetFavorite(ctx, f.ID)
	if err != nil {
		return err
	}
	resetBaseline := current.Query != f.Query || current.PageSize != f.PageSize ||
		strings.Join(current.Providers, "\x00") != strings.Join(f.Providers, "\x00")
	if current.Running && resetBaseline {
		return ErrCyberspaceFavoriteRunning
	}
	var next any
	if f.MonitorEnabled {
		next = time.Now().Add(time.Duration(f.IntervalMinutes) * time.Minute)
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE cyberspace_favorites SET name=$2,query=$3,providers=$4::text[],page_size=$5,
 monitor_enabled=$6,interval_minutes=$7,next_run_at=CASE WHEN $6 THEN $8::timestamptz ELSE NULL END,
 baseline_batch_id=CASE WHEN $9 THEN NULL ELSE baseline_batch_id END,
 last_diff=CASE WHEN $9 THEN '{}'::jsonb ELSE last_diff END,
 last_error=CASE WHEN $9 THEN '' ELSE last_error END
WHERE id=$1 AND (NOT $9 OR NOT running)`, f.ID, f.Name, f.Query, marshalStringArray(f.Providers), f.PageSize, f.MonitorEnabled, f.IntervalMinutes, next, resetBaseline)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		// The row either disappeared or was claimed between the pre-read and
		// this statement. Distinguish the two for the API response.
		if _, getErr := s.GetFavorite(ctx, f.ID); getErr == nil {
			return ErrCyberspaceFavoriteRunning
		}
		return sql.ErrNoRows
	}
	return nil
}

func (s *CyberspaceStore) DeleteFavorite(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM cyberspace_favorites WHERE id=$1`, id)
	return err
}

// ClaimFavorite atomically acquires a monitor run. An expired lease is
// recoverable after process crash.
func (s *CyberspaceStore) ClaimFavorite(ctx context.Context, id int64, dueOnly bool, lease time.Duration) (bool, error) {
	_, ok, err := s.ClaimFavoriteToken(ctx, id, dueOnly, lease)
	return ok, err
}

func (s *CyberspaceStore) ClaimFavoriteToken(ctx context.Context, id int64, dueOnly bool, lease time.Duration) (string, bool, error) {
	if lease <= 0 {
		lease = 15 * time.Minute
	}
	condition := `(NOT running OR lease_until < now())`
	if dueOnly {
		condition += ` AND monitor_enabled AND next_run_at IS NOT NULL AND next_run_at <= now()`
	}
	token := fmt.Sprintf("%d-%d", time.Now().UnixNano(), id)
	var got string
	err := s.db.QueryRowContext(ctx, `
UPDATE cyberspace_favorites SET running=true,lease_until=$2,run_token=$3
WHERE id=$1 AND `+condition+` RETURNING run_token`, id, time.Now().Add(lease), token).Scan(&got)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return got, true, nil
}

func (s *CyberspaceStore) ListDueFavorites(ctx context.Context, limit int) ([]int64, error) {
	if limit <= 0 || limit > 20 {
		limit = 10
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id FROM cyberspace_favorites
WHERE monitor_enabled AND next_run_at IS NOT NULL AND next_run_at <= now()
  AND (NOT running OR lease_until < now())
ORDER BY next_run_at LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}

func (s *CyberspaceStore) FinishFavoriteRun(ctx context.Context, id, batchID int64, advanceBaseline bool, diff *cyberspace.Diff, errText string, intervalMinutes int) error {
	_, err := s.finishFavoriteRun(ctx, id, "", batchID, advanceBaseline, diff, errText, intervalMinutes, false)
	return err
}

// FinishFavoriteRunIfOwned is the fenced variant used by scheduler runs. A
// stale worker whose lease was stolen cannot overwrite the new owner's state.
func (s *CyberspaceStore) FinishFavoriteRunIfOwned(ctx context.Context, id int64, token string, batchID int64, advanceBaseline bool, diff *cyberspace.Diff, errText string, intervalMinutes int) (bool, error) {
	return s.finishFavoriteRun(ctx, id, token, batchID, advanceBaseline, diff, errText, intervalMinutes, true)
}

func (s *CyberspaceStore) finishFavoriteRun(ctx context.Context, id int64, token string, batchID int64, advanceBaseline bool, diff *cyberspace.Diff, errText string, intervalMinutes int, ownedOnly bool) (bool, error) {
	next := time.Now().Add(time.Duration(intervalMinutes) * time.Minute)
	if errText != "" {
		next = time.Now().Add(15 * time.Minute)
	}
	var diffJSON []byte
	if diff != nil {
		diffJSON, _ = json.Marshal(diff)
	} else {
		diffJSON = []byte("{}")
	}
	query := `
UPDATE cyberspace_favorites SET running=false,lease_until=NULL,last_run_at=now(),next_run_at=$2,
 last_batch_id=CASE WHEN $3>0 THEN $3 ELSE last_batch_id END,
 baseline_batch_id=CASE WHEN $4 THEN $3 ELSE baseline_batch_id END,last_error=$5,
 last_diff=CASE WHEN $6 THEN $7::jsonb ELSE last_diff END
WHERE id=$1`
	if ownedOnly {
		query += ` AND running AND run_token=$8`
	}
	args := []any{id, next, batchID, advanceBaseline, truncateText(errText, 2000), errText == "", diffJSON}
	if ownedOnly {
		args = append(args, token)
	}
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *CyberspaceStore) SaveChange(ctx context.Context, favoriteID, batchID int64, previous *int64, diff cyberspace.Diff) (int64, error) {
	raw, _ := json.Marshal(diff)
	var id int64
	err := s.db.QueryRowContext(ctx, `
INSERT INTO cyberspace_changes(favorite_id,batch_id,previous_batch_id,diff,added_count,removed_count,changed_count)
VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`, favoriteID, batchID, previous, raw,
		len(diff.Added), len(diff.Removed), len(diff.Changed)).Scan(&id)
	return id, err
}

func (s *CyberspaceStore) ListChanges(ctx context.Context, favoriteID int64, limit int) ([]*CyberspaceChange, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id,favorite_id,batch_id,previous_batch_id,diff,added_count,removed_count,changed_count,notified,created_at
FROM cyberspace_changes WHERE favorite_id=$1 ORDER BY id DESC LIMIT $2`, favoriteID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*CyberspaceChange
	for rows.Next() {
		var c CyberspaceChange
		var prev sql.NullInt64
		if err := rows.Scan(&c.ID, &c.FavoriteID, &c.BatchID, &prev, &c.Diff, &c.AddedCount,
			&c.RemovedCount, &c.ChangedCount, &c.Notified, &c.CreatedAt); err != nil {
			return nil, err
		}
		if prev.Valid {
			c.PreviousBatchID = &prev.Int64
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

func (s *CyberspaceStore) MarkChangeNotified(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE cyberspace_changes SET notified=true WHERE id=$1`, id)
	return err
}

func (s *CyberspaceStore) UpsertAssetSource(ctx context.Context, assetID int64, provider, identity string, batchID int64, rowKey, query, pageURL, title string, raw map[string]any) error {
	var rawArg any
	if raw != nil {
		rawArg = raw
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO cyberspace_asset_sources(asset_id,provider,identity,batch_id,row_key,query,url,title,raw,last_seen)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,now())
ON CONFLICT (provider,identity) DO UPDATE SET asset_id=COALESCE(EXCLUDED.asset_id,cyberspace_asset_sources.asset_id),
 batch_id=EXCLUDED.batch_id,row_key=EXCLUDED.row_key,query=EXCLUDED.query,url=EXCLUDED.url,
 title=EXCLUDED.title,raw=EXCLUDED.raw,last_seen=now()`,
		assetID, provider, identity, batchID, rowKey, query, pageURL, truncateText(title, 1000), rawArg)
	return err
}

// BeginTaskRequest provides idempotent task creation. done returns an existing
// task; in-progress requests are rejected rather than duplicated.
func (s *CyberspaceStore) BeginTaskRequest(ctx context.Context, requestID, requestHash string) (taskID int64, done bool, acquired bool, err error) {
	state, acquired, err := s.BeginTaskRequestWithPayload(ctx, requestID, requestHash, nil)
	if err != nil {
		return 0, false, false, err
	}
	return state.TaskID, state.Status == "done" && state.StartDone && state.ImportDone, acquired, nil
}

// BeginTaskRequestWithPayload acquires a creation/recovery lease. A failed
// request may be retried with corrected parameters under the SAME request_id;
// a done request with different parameters is still rejected. For an expired
// creating row the saved payload is returned so recovery can finish the exact
// operation that was originally admitted.
func (s *CyberspaceStore) BeginTaskRequestWithPayload(ctx context.Context, requestID, requestHash string, payload []byte) (*CyberspaceTaskRequest, bool, error) {
	requestID = strings.TrimSpace(requestID)
	if requestID == "" || len(requestID) > 128 {
		return nil, false, fmt.Errorf("request_id 无效")
	}
	if len(payload) == 0 {
		payload = []byte("{}")
	}
	leaseToken := newCyberspaceRequestToken()
	res, err := s.db.ExecContext(ctx, `
INSERT INTO cyberspace_task_requests(request_id,status,request_hash,request_payload,lease_until,lease_token)
VALUES ($1,'creating',$2,$3::jsonb,now()+interval '10 minutes',$4) ON CONFLICT DO NOTHING`, requestID, requestHash, payload, leaseToken)
	if err != nil {
		return nil, false, err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return &CyberspaceTaskRequest{RequestID: requestID, Status: "creating", RequestHash: requestHash, Payload: payload, LeaseToken: leaseToken}, true, nil
	}
	state, err := s.GetTaskRequest(ctx, requestID)
	if err != nil {
		return nil, false, err
	}
	var durableTask bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM tasks WHERE cyberspace_request_id=$1 AND deleted_at IS NULL)`, requestID).Scan(&durableTask); err != nil {
		return nil, false, err
	}
	complete := state.Status == "done" && state.TaskID > 0 && state.ImportDone && state.StartDone
	hashMutable := state.Status == "failed" && state.TaskID == 0 && !durableTask
	// A failed request row can coexist with a committed task after a create
	// error raced with recovery. The original payload remains authoritative;
	// only an unbound failed creation may change its hash/options.
	if !hashMutable && state.RequestHash != "" && requestHash != "" && state.RequestHash != requestHash {
		return nil, false, ErrCyberspaceRequestHash
	}
	if complete {
		return state, false, nil
	}
	// Failed creation never committed a task: allow the operator to correct
	// goal/company/options and retry under the same id. Expired creating rows
	// are recoverable after a crash; the server checks tasks.cyberspace_request_id
	// before another insert to close the task-commit/request-update window.
	res, err = s.db.ExecContext(ctx, `
UPDATE cyberspace_task_requests
SET status='creating',error='',lease_until=now()+interval '10 minutes',lease_token=$4,
    request_hash=CASE WHEN status='failed' AND task_id IS NULL THEN $2 ELSE request_hash END,
    request_payload=CASE WHEN status='failed' AND task_id IS NULL THEN $3::jsonb ELSE request_payload END,
    import_done=CASE WHEN status='failed' AND task_id IS NULL THEN false ELSE import_done END,
    start_done=CASE WHEN status='failed' AND task_id IS NULL THEN false ELSE start_done END,
    import_result=CASE WHEN status='failed' AND task_id IS NULL THEN NULL ELSE import_result END
WHERE request_id=$1 AND (
    (status='failed' AND task_id IS NULL AND NOT EXISTS (
        SELECT 1 FROM tasks WHERE tasks.cyberspace_request_id=$1 AND deleted_at IS NULL)) OR
    (EXISTS (
        SELECT 1 FROM tasks WHERE tasks.cyberspace_request_id=$1 AND deleted_at IS NULL)
        AND (NOT import_done OR NOT start_done)) OR
    (status='creating' AND lease_until < now())
)`, requestID, requestHash, payload, leaseToken)
	if err != nil {
		return nil, false, err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		if hashMutable {
			state.RequestHash, state.Payload = requestHash, payload
			state.ImportDone, state.StartDone = false, false
			state.ImportResult = nil
		}
		state.Status = "creating"
		state.LeaseToken = leaseToken
		return state, true, nil
	}
	return state, false, ErrCyberspaceRequestInProgress
}

// LockTaskRequest serializes creation and crash recovery for one request ID
// across server processes. It uses a dedicated connection because session-level
// advisory locks are connection-scoped. The lock is released explicitly or by
// PostgreSQL when the process/connection dies, so a restarted server can recover
// immediately without waiting for the row lease to expire.
func (s *CyberspaceStore) LockTaskRequest(ctx context.Context, requestID string) (func(), error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock(hashtextextended('cyberspace-task-request:' || $1, 0))`, requestID); err != nil {
		_ = conn.Close()
		return nil, err
	}
	released := false
	return func() {
		if released {
			return
		}
		released = true
		releaseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.ExecContext(releaseCtx, `SELECT pg_advisory_unlock(hashtextextended('cyberspace-task-request:' || $1, 0))`, requestID)
		_ = conn.Close()
	}, nil
}

func (s *CyberspaceStore) GetTaskRequest(ctx context.Context, requestID string) (*CyberspaceTaskRequest, error) {
	var state CyberspaceTaskRequest
	var payload, importResult []byte
	err := s.db.QueryRowContext(ctx, `
SELECT request_id,COALESCE(task_id,0),status,request_hash,request_payload,
       COALESCE(import_result,'null'::jsonb),import_done,start_done,lease_token,fact_done
FROM cyberspace_task_requests WHERE request_id=$1`, requestID).Scan(
		&state.RequestID, &state.TaskID, &state.Status, &state.RequestHash,
		&payload, &importResult, &state.ImportDone, &state.StartDone, &state.LeaseToken, &state.FactDone)
	if err != nil {
		return nil, err
	}
	state.Payload = append([]byte(nil), payload...)
	state.ImportResult = append([]byte(nil), importResult...)
	return &state, nil
}

func (s *CyberspaceStore) SaveTaskRequestImport(ctx context.Context, requestID string, taskID int64, result any, done bool) error {
	return s.SaveTaskRequestImportOwned(ctx, requestID, "", taskID, result, done)
}

func (s *CyberspaceStore) SaveTaskRequestImportOwned(ctx context.Context, requestID, token string, taskID int64, result any, done bool) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	query := `
UPDATE cyberspace_task_requests SET task_id=$2,import_result=$3::jsonb,import_done=$4,
 status=CASE WHEN start_done AND $4 THEN 'done' ELSE status END,
 lease_until=CASE WHEN start_done AND $4 THEN NULL ELSE lease_until END
WHERE request_id=$1`
	args := []any{requestID, taskID, raw, done}
	if token != "" {
		query += ` AND lease_token=$5 AND (status='creating' OR status='done')`
		args = append(args, token)
	}
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	if token != "" {
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrCyberspaceRequestInProgress
		}
	}
	return nil
}

func (s *CyberspaceStore) MarkTaskRequestFactDone(ctx context.Context, requestID, token string) error {
	if requestID == "" {
		return nil // standalone HTTP/Agent imports have no request row
	}
	if token == "" {
		return ErrCyberspaceRequestInProgress
	}
	res, err := s.db.ExecContext(ctx, `UPDATE cyberspace_task_requests SET fact_done=true
WHERE request_id=$1 AND lease_token=$2`, requestID, token)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrCyberspaceRequestInProgress
	}
	return nil
}

func (s *CyberspaceStore) FinishTaskRequestStart(ctx context.Context, requestID string, taskID int64) error {
	return s.FinishTaskRequestStartOwned(ctx, requestID, "", taskID)
}

func (s *CyberspaceStore) FinishTaskRequestStartOwned(ctx context.Context, requestID, token string, taskID int64) error {
	query := `
UPDATE cyberspace_task_requests SET task_id=$2,start_done=true,
 status=CASE WHEN import_done THEN 'done' ELSE status END,
 lease_until=CASE WHEN import_done THEN NULL ELSE lease_until END
WHERE request_id=$1`
	args := []any{requestID, taskID}
	if token != "" {
		query += ` AND lease_token=$3 AND (status='creating' OR status='done')`
		args = append(args, token)
	}
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	if token != "" {
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrCyberspaceRequestInProgress
		}
	}
	return nil
}

func newCyberspaceRequestToken() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(raw[:])
}

// RecoverTaskRequest links a task found after a crash to the idempotency row.
func (s *CyberspaceStore) RecoverTaskRequest(ctx context.Context, requestID string, taskID int64) error {
	return s.CompleteTaskRequest(ctx, requestID, taskID)
}

func (s *CyberspaceStore) CompleteTaskRequest(ctx context.Context, requestID string, taskID int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE cyberspace_task_requests
 SET task_id=$2,status='done',error='',lease_until=NULL,import_done=true,start_done=true
 WHERE request_id=$1`, requestID, taskID)
	return err
}

func (s *CyberspaceStore) FailTaskRequest(ctx context.Context, requestID, errText string) error {
	// Never erase a task binding: a create error can race with a committed
	// row and its recovery path. Only a genuinely unbound request is retryable
	// with corrected parameters.
	_, err := s.db.ExecContext(ctx, `UPDATE cyberspace_task_requests SET status='failed',error=$2
 WHERE request_id=$1 AND task_id IS NULL`, requestID, truncateText(errText, 2000))
	return err
}

func truncateText(s string, max int) string {
	if max <= 0 || len([]rune(s)) <= max {
		return s
	}
	return string([]rune(s)[:max])
}
