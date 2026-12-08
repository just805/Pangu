package agent

import (
	"testing"

	"github.com/just805/pangu/db"
)

// N10：kill_work 主动终止的意图（state=stopped, stop_reason=killed）不进
// recent_done_intents（不是探索结论），但必须出现在 killed_intents_total /
// recent_killed_intents 里，否则「止损复盘」无据可查。
func TestGraphOverviewSurfacesKilledIntents(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask("killed-window", "kill 窗口复盘", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)

	doneID, err := store.AddIntent(map[string]any{"summary": "已完成的方向"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentState(doneID, "done"); err != nil {
		t.Fatal(err)
	}

	// 被 kill_work 终止：应进 killed 窗口。
	killedID, err := store.AddIntent(map[string]any{"summary": "被止损的方向"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentState(killedID, "stopped"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentStopReason(killedID, db.IntentStopKilled); err != nil {
		t.Fatal(err)
	}

	// 任务完成/服务停止导致的 stopped 不是止损，不应计入 killed。
	taskDoneID, err := store.AddIntent(map[string]any{"summary": "任务完成被取消"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentState(taskDoneID, "stopped"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentStopReason(taskDoneID, db.IntentStopTaskDone); err != nil {
		t.Fatal(err)
	}

	tools := NewToolSet(store, "planner")
	overview := tools.graphOverviewData()

	if got := overview["killed_intents_total"]; got != 1 {
		t.Fatalf("killed_intents_total 应为 1, got %#v", got)
	}
	killed, ok := overview["recent_killed_intents"].([]map[string]any)
	if !ok || len(killed) != 1 {
		t.Fatalf("recent_killed_intents 应只有 1 条, got %#v", overview["recent_killed_intents"])
	}
	if killed[0]["id"] != killedID {
		t.Fatalf("recent_killed_intents[0].id 应为 %d, got %#v", killedID, killed[0]["id"])
	}
	if killed[0]["stop_reason"] != db.IntentStopKilled {
		t.Fatalf("killed 意图应带 stop_reason=killed, got %#v", killed[0]["stop_reason"])
	}

	// killed / task_done 的 stopped 都不能混进 recent_done_intents。
	done, _ := overview["recent_done_intents"].([]map[string]any)
	for _, it := range done {
		if it["id"] == killedID || it["id"] == taskDoneID {
			t.Fatalf("stopped 意图不应进 recent_done_intents: %#v", it)
		}
	}
}
