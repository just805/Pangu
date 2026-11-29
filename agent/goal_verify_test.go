package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/just805/pangu/db"
)

func TestMaxRecordCount(t *testing.T) {
	cases := []struct {
		text string
		want int
	}{
		{"匿名读取 12 条用户数据", 12},
		{"共 1,234 行记录", 1234},
		{"exported 25 rows", 25},
		{"未统计数量", 0},
	}
	for _, c := range cases {
		if got := maxRecordCount(c.text); got != c.want {
			t.Errorf("maxRecordCount(%q)=%d, want %d", c.text, got, c.want)
		}
	}
}

func TestObjectMentioned(t *testing.T) {
	text := "GET https://app.example.com/api/v1/users?id=2 返回 200"
	if !objectMentioned(text, "/api/v1/users") {
		t.Fatal("应能识别 URL 路径")
	}
	if !objectMentioned(text, "https://app.example.com/api/v1/users") {
		t.Fatal("应能识别完整 URL")
	}
	if objectMentioned(text, "/api/v1/orders") {
		t.Fatal("不同对象不应误判为已提及")
	}
}

func TestGoalVerificationOfEmptyIsNil(t *testing.T) {
	n := &db.Node{Payload: json.RawMessage(`{"text":"x"}`)}
	if goalVerificationOf(n) != nil {
		t.Fatal("无 verification 字段应返回 nil")
	}
	empty := &db.Node{Payload: json.RawMessage(`{"text":"x","verification":{}}`)}
	if goalVerificationOf(empty) != nil {
		t.Fatal("空 verification 应返回 nil（不启用核对）")
	}
}

func TestVerificationEvidenceError(t *testing.T) {
	goal := &db.Node{Payload: json.RawMessage(`{"text":"读数据","verification":{"min_records":10,"min_identities":2,"object":"/api/users"}}`)}
	weak := &db.Node{Payload: json.RawMessage(`{"summary":"读到 3 条","detail":"GET /api/users 返回数据"}`)}
	if msg := verificationEvidenceError(goal, weak); msg == "" {
		t.Fatal("数据量/身份不足时应拒绝")
	}
	strong := &db.Node{Payload: json.RawMessage(`{"summary":"匿名读取","detail":"GET /api/users 共 12 条；用户 A 与 用户 B 身份对照"}`)}
	if msg := verificationEvidenceError(goal, strong); msg != "" {
		t.Fatalf("达标证据不应被拒绝，得到：%s", msg)
	}
}

// 端到端：带 verification 的目标在证据不达标时保持 open，达标后才 met。
func TestProveGoalVerificationGate(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil || dsn == "" {
		t.Skip("requires PANGU_PG_DSN")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := context.Background()

	task, err := d.CreateTask("prove_goal verification gate", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := d.Exploration(task.ExplorationID)

	goalID, err := ts.AddNode(db.KindGoal, map[string]any{
		"text":         "匿名读取 ≥10 条含敏感字段的用户数据",
		"verification": map[string]any{"min_records": 10, "min_identities": 2, "object": "/api/users"},
	}, 0, "open", "goals", nil)
	if err != nil {
		t.Fatal(err)
	}
	weakID, err := ts.AddNode(db.KindFact, map[string]any{"summary": "读到 3 条", "detail": "GET /api/users 仅 3 条"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	strongID, err := ts.AddNode(db.KindFact, map[string]any{"summary": "匿名读取", "detail": "GET /api/users 共 12 条；用户 A 与 用户 B 身份对照"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	tset := &ToolSet{ts: ts, worker: "planner"}
	prove := func(evidence int64) {
		_, _ = tset.proveGoal().Call(ctx, json.RawMessage(fmt.Sprintf(
			`{"goal_id":%d,"evidence_id":%d,"reason":"test"}`, goalID, evidence)), nil)
	}

	prove(weakID)
	if n, _ := ts.GetNode(goalID); n == nil || n.State != "open" {
		t.Fatalf("不达标证据不应把目标标 met，state=%v", n)
	}

	prove(strongID)
	if n, _ := ts.GetNode(goalID); n == nil || n.State != "met" {
		t.Fatalf("达标证据应把目标标 met，state=%v", n)
	}
}
