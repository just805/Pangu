package db

import "testing"

// 老化（N9）：同等/更高优先级仍按 priority DESC 排序，不能被 id 顺序反超。
// 先建低优意图（id 更小）、再建高优意图，确保高优排前面，证明 priority 仍主导。
func TestFrontierPriorityDominatesID(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "frontier 优先级")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	if _, err := es.AddIntent(map[string]any{"summary": "低优"}, 3, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	high, err := es.AddIntent(map[string]any{"summary": "高优"}, 8, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	nodes, err := es.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 {
		t.Fatalf("frontier 条数 = %d，应为 2", len(nodes))
	}
	if nodes[0].ID != high {
		t.Fatalf("首条应是高优意图 %d，得到 %d（priority 未主导）", high, nodes[0].ID)
	}
}

// 老化：久等的低优意图应追平并反超新派高优意图，避免被无限期饿死。
// 旧意图 priority=1 但等了 120 分钟 → 加成封顶 +10，有效优先级 11 > 新意图 10。
func TestFrontierAgingBeatsNewHigherPriority(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "frontier 老化")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	old, err := es.AddIntent(map[string]any{"summary": "久等低优"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	// 把旧意图的创建时间推到 120 分钟前（老化步长 10 分钟，120 分钟足以到加成上限）。
	if _, err := d.Exec(`UPDATE exploration_nodes SET created_at = NOW() - INTERVAL '120 minutes' WHERE id=$1`, old); err != nil {
		t.Fatal(err)
	}
	fresh, err := es.AddIntent(map[string]any{"summary": "新派高优"}, 10, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	nodes, err := es.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 {
		t.Fatalf("frontier 条数 = %d，应为 2", len(nodes))
	}
	if nodes[0].ID != old {
		t.Fatalf("久等意图 %d 应被老化抬到首位，实际首位 %d（新意图 %d）", old, nodes[0].ID, fresh)
	}
}
