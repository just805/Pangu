package db

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// ═══ 保持项清除清单（P0） ═══
//
// 红队评估中在目标上临时落地的持久化机制必须登记、清除、复核。本 Store 只负责
// 记录与状态机；**不执行任何删除**——清除动作由 Agent 在授权范围内执行并过审批。
//
// 状态机：
//
//	pending ──cleaned(附清除证据)──▶ cleaned ──verified(附只读复核证据)──▶ verified
//	   │                                │
//	   └──waived(人工+原因)──▶ waived    └──(复核发现仍存在)──▶ pending

const (
	PersistencePending  = "pending"
	PersistenceCleaned  = "cleaned"
	PersistenceVerified = "verified"
	PersistenceWaived   = "waived"
)

var persistenceKinds = map[string]bool{
	"account": true, "scheduled_task": true, "service": true, "autorun": true,
	"ssh_key": true, "webshell": true, "db_object": true, "acl": true,
	"wmi_subscription": true, "other": true,
}

var persistenceRisks = map[string]bool{"low": true, "medium": true, "high": true}

// PersistenceItem 是一条保持项记录。
type PersistenceItem struct {
	ID              int64     `json:"id"`
	TaskID          int64     `json:"task_id"`
	ExplorationID   *int64    `json:"exploration_id,omitempty"`
	IntentID        *int64    `json:"intent_id,omitempty"`
	AssetID         *int64    `json:"asset_id,omitempty"`
	Kind            string    `json:"kind"`
	Name            string    `json:"name"`
	Location        string    `json:"location"`
	Technique       string    `json:"technique"`
	Status          string    `json:"status"`
	Risk            string    `json:"risk"`
	CreatedEvidence string    `json:"created_evidence"`
	CleanupCommand  string    `json:"cleanup_command"`
	CleanupEvidence string    `json:"cleanup_evidence"`
	VerifyEvidence  string    `json:"verify_evidence"`
	WaiverReason    string    `json:"waiver_reason"`
	Note            string    `json:"note"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// PersistenceSummary 是报告/列表用的汇总。
type PersistenceSummary struct {
	Total      int `json:"total"`
	Pending    int `json:"pending"`
	Cleaned    int `json:"cleaned"`
	Verified   int `json:"verified"`
	Waived     int `json:"waived"`
	Unresolved int `json:"unresolved"` // pending + cleaned = 收尾门关注的数量
}

// PersistenceInput 是登记参数。
type PersistenceInput struct {
	Kind            string `json:"kind"`
	Location        string `json:"location"`
	Name            string `json:"name"`
	Technique       string `json:"technique"`
	Risk            string `json:"risk"`
	CreatedEvidence string `json:"created_evidence"`
	CleanupCommand  string `json:"cleanup_command"`
	Note            string `json:"note"`
	AssetID         int64  `json:"asset_id"`
	IntentID        int64  `json:"intent_id"`
}

// PersistenceStore 读写 persistence_items。
type PersistenceStore struct{ db *DB }

func (d *DB) Persistence() *PersistenceStore { return &PersistenceStore{db: d} }

// Persistence 返回与当前探索图同一数据库的保持项存储。
func (s *ExplorationStore) Persistence() *PersistenceStore { return &PersistenceStore{db: s.db} }

const persistenceCols = `id, task_id, exploration_id, intent_id, asset_id, kind, name, location,
technique, status, risk, created_evidence, cleanup_command, cleanup_evidence, verify_evidence,
waiver_reason, note, created_at, updated_at`

func scanPersistence(sc interface{ Scan(...any) error }) (*PersistenceItem, error) {
	var p PersistenceItem
	if err := sc.Scan(&p.ID, &p.TaskID, &p.ExplorationID, &p.IntentID, &p.AssetID, &p.Kind, &p.Name,
		&p.Location, &p.Technique, &p.Status, &p.Risk, &p.CreatedEvidence, &p.CleanupCommand,
		&p.CleanupEvidence, &p.VerifyEvidence, &p.WaiverReason, &p.Note, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return nil, err
	}
	return &p, nil
}

// Register 登记一条保持项。工具层校验之外的兜底：类型/证据/资产归属。
func (s *PersistenceStore) Register(ctx context.Context, taskID, explorationID int64, in PersistenceInput) (int64, error) {
	kind := strings.TrimSpace(in.Kind)
	if !persistenceKinds[kind] {
		return 0, fmt.Errorf("未知保持项类型 %q（可用：account/scheduled_task/service/autorun/ssh_key/webshell/db_object/acl/wmi_subscription/other）", kind)
	}
	loc := strings.TrimSpace(in.Location)
	if loc == "" {
		return 0, fmt.Errorf("location 必填：写清落在哪台主机/哪个路径/服务名/注册表键/账号")
	}
	ev := strings.TrimSpace(in.CreatedEvidence)
	if ev == "" {
		return 0, fmt.Errorf("created_evidence 必填：附创建证据（流量ID/附件ID/sha256/命令输出摘要），否则无法复核")
	}
	risk := strings.TrimSpace(in.Risk)
	if risk == "" {
		risk = "medium"
	}
	if !persistenceRisks[risk] {
		return 0, fmt.Errorf("risk 只能是 low|medium|high，收到 %q", risk)
	}
	if in.AssetID > 0 {
		var ok bool
		if err := s.db.QueryRowContext(ctx,
			`SELECT EXISTS(SELECT 1 FROM assets WHERE id=$1 AND $2 = ANY(task_ids))`, in.AssetID, taskID).Scan(&ok); err != nil {
			return 0, err
		}
		if !ok {
			return 0, fmt.Errorf("asset %d 不属于本任务授权范围，拒绝登记保持项", in.AssetID)
		}
	}
	var expArg, intentArg, assetArg any
	if explorationID > 0 {
		expArg = explorationID
	}
	if in.IntentID > 0 {
		intentArg = in.IntentID
	}
	if in.AssetID > 0 {
		assetArg = in.AssetID
	}
	var id int64
	err := s.db.QueryRowContext(ctx, `
INSERT INTO persistence_items(task_id, exploration_id, intent_id, asset_id, kind, name, location,
    technique, status, risk, created_evidence, cleanup_command, note)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pending',$9,$10,$11,$12) RETURNING id`,
		taskID, expArg, intentArg, assetArg, kind, strings.TrimSpace(in.Name), loc,
		strings.TrimSpace(in.Technique), risk, ev, strings.TrimSpace(in.CleanupCommand), strings.TrimSpace(in.Note)).Scan(&id)
	return id, err
}

// persistenceTransitionAllowed 限制状态机迁移，拒绝乱跳。
func persistenceTransitionAllowed(from, to string) bool {
	switch from {
	case PersistencePending:
		return to == PersistenceCleaned || to == PersistenceWaived
	case PersistenceCleaned:
		return to == PersistenceVerified || to == PersistenceWaived || to == PersistencePending
	default: // verified / waived 为终态
		return false
	}
}

// UpdateStatus 推进/回退一条保持项状态，并按目标状态要求证据或豁免原因。
func (s *PersistenceStore) UpdateStatus(ctx context.Context, taskID, id int64, status, evidence, waiverReason string) error {
	status = strings.TrimSpace(status)
	var cur string
	if err := s.db.QueryRowContext(ctx,
		`SELECT status FROM persistence_items WHERE id=$1 AND task_id=$2`, id, taskID).Scan(&cur); err != nil {
		return fmt.Errorf("保持项不存在或不属于本任务: %w", err)
	}
	if cur == status {
		return fmt.Errorf("保持项已是 %s 状态", cur)
	}
	if !persistenceTransitionAllowed(cur, status) {
		return fmt.Errorf("非法状态迁移 %s→%s", cur, status)
	}
	ev := strings.TrimSpace(evidence)
	switch status {
	case PersistenceCleaned:
		if ev == "" {
			return fmt.Errorf("cleaned 需提交清除证据（命令/输出/复核片段）")
		}
		_, err := s.db.ExecContext(ctx,
			`UPDATE persistence_items SET status=$1, cleanup_evidence=$2, updated_at=now() WHERE id=$3 AND task_id=$4`,
			status, ev, id, taskID)
		return err
	case PersistenceVerified:
		if ev == "" {
			return fmt.Errorf("verified 需提交只读复核证据（证明该项已不存在）")
		}
		_, err := s.db.ExecContext(ctx,
			`UPDATE persistence_items SET status=$1, verify_evidence=$2, updated_at=now() WHERE id=$3 AND task_id=$4`,
			status, ev, id, taskID)
		return err
	case PersistenceWaived:
		reason := strings.TrimSpace(waiverReason)
		if reason == "" {
			return fmt.Errorf("waived 需填写豁免原因（人工确认留痕）")
		}
		_, err := s.db.ExecContext(ctx,
			`UPDATE persistence_items SET status=$1, waiver_reason=$2, updated_at=now() WHERE id=$3 AND task_id=$4`,
			status, reason, id, taskID)
		return err
	case PersistencePending:
		_, err := s.db.ExecContext(ctx,
			`UPDATE persistence_items SET status='pending', verify_evidence='', updated_at=now() WHERE id=$1 AND task_id=$2`,
			id, taskID)
		return err
	default:
		return fmt.Errorf("未知状态 %q", status)
	}
}

// List 返回某任务的保持项；status 为空表示全部。
func (s *PersistenceStore) List(ctx context.Context, taskID int64, status string) ([]PersistenceItem, error) {
	args := []any{taskID}
	q := `SELECT ` + persistenceCols + ` FROM persistence_items WHERE task_id=$1`
	if strings.TrimSpace(status) != "" {
		q += ` AND status=$2`
		args = append(args, strings.TrimSpace(status))
	}
	q += ` ORDER BY id`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PersistenceItem{}
	for rows.Next() {
		p, err := scanPersistence(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// CountUnresolved 返回未清除/未验证（pending + cleaned）的数量，供收尾门禁使用。
func (s *PersistenceStore) CountUnresolved(ctx context.Context, taskID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT count(*) FROM persistence_items WHERE task_id=$1 AND status IN ('pending','cleaned')`, taskID).Scan(&n)
	return n, err
}

// UnresolvedByTask 批量返回「task_id → 未清除/未验证项数」，供任务列表一次取全。
func (s *PersistenceStore) UnresolvedByTask(ctx context.Context) (map[int64]int, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT task_id, count(*) FROM persistence_items WHERE status IN ('pending','cleaned') GROUP BY task_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var taskID int64
		var n int
		if err := rows.Scan(&taskID, &n); err != nil {
			return nil, err
		}
		out[taskID] = n
	}
	return out, rows.Err()
}

// Summary 汇总某任务的保持项状态。
func (s *PersistenceStore) Summary(ctx context.Context, taskID int64) (PersistenceSummary, error) {
	var sum PersistenceSummary
	rows, err := s.db.QueryContext(ctx,
		`SELECT status, count(*) FROM persistence_items WHERE task_id=$1 GROUP BY status`, taskID)
	if err != nil {
		return sum, err
	}
	defer rows.Close()
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return sum, err
		}
		sum.Total += n
		switch st {
		case PersistencePending:
			sum.Pending += n
		case PersistenceCleaned:
			sum.Cleaned += n
		case PersistenceVerified:
			sum.Verified += n
		case PersistenceWaived:
			sum.Waived += n
		}
	}
	sum.Unresolved = sum.Pending + sum.Cleaned
	return sum, rows.Err()
}
