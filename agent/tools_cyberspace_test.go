package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/just805/pangu/cyberspace"
)

func toolNames(tools []actool.CoreTool) map[string]bool {
	out := map[string]bool{}
	for _, tool := range tools {
		out[tool.Name()] = true
	}
	return out
}

type fakeCyberspaceAccess struct {
	searchTaskID int64
	importTaskID int64
	importBatch  int64
	importKeys   []string
}

func (f *fakeCyberspaceAccess) SearchForAgent(_ context.Context, taskID int64, _ cyberspace.SearchRequest, _ []string) (map[string]any, error) {
	f.searchTaskID = taskID
	return map[string]any{"batch_id": 42, "results": []any{}}, nil
}

func (f *fakeCyberspaceAccess) ImportForAgent(_ context.Context, taskID, batchID int64, keys []string) (map[string]any, error) {
	f.importTaskID = taskID
	f.importBatch = batchID
	f.importKeys = append([]string(nil), keys...)
	return map[string]any{"created": 1, "scope_changed": false}, nil
}

func TestCyberspaceToolsRegisteredInAllCatalogs(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	for name, tools := range map[string]map[string]bool{
		"planner": toolNames(ts.PlannerTools()),
		"worker":  toolNames(ts.WorkerTools()),
		"main":    toolNames(ts.MainAgentTools()),
	} {
		for _, want := range []string{"search_cyberspace", "import_cyberspace_assets"} {
			if !tools[want] {
				t.Fatalf("%s missing %s", name, want)
			}
		}
	}
	seeds := BuiltinToolSeeds()
	found := map[string]bool{}
	for _, seed := range seeds {
		if seed.Key == "search_cyberspace" || seed.Key == "import_cyberspace_assets" {
			found[seed.Key] = true
			if len(seed.Agents) == 0 {
				t.Fatalf("%s has no default agents", seed.Key)
			}
		}
	}
	if !found["search_cyberspace"] || !found["import_cyberspace_assets"] {
		t.Fatalf("toolcatalog seeds missing: %+v", found)
	}
}

func TestCyberspaceImportIgnoresModelTaskIDAndNeverScopes(t *testing.T) {
	old := getCyberspaceAccess()
	fake := &fakeCyberspaceAccess{}
	SetCyberspaceAccess(fake)
	t.Cleanup(func() { SetCyberspaceAccess(old) })
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(77)
	res, err := ts.importCyberspaceAssets().Call(context.Background(), json.RawMessage(`{"batch_id":42,"row_keys":["k1"],"task_id":999,"add_to_scope":true}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("call failed: %v %+v", err, res)
	}
	if fake.importTaskID != 77 || fake.importBatch != 42 || len(fake.importKeys) != 1 {
		t.Fatalf("authoritative context not used: %+v", fake)
	}
	text := resultText(res)
	if !strings.Contains(text, `"scope_changed":false`) || !strings.Contains(text, "未修改 task_scope") {
		t.Fatalf("missing scope guarantee: %s", text)
	}
}

func TestCyberspaceSearchReadOnlyAndUnavailable(t *testing.T) {
	old := getCyberspaceAccess()
	fake := &fakeCyberspaceAccess{}
	SetCyberspaceAccess(fake)
	ts := NewToolSet(nil, "planner")
	search := ts.searchCyberspace()
	if !search.IsReadOnly(json.RawMessage(`{}`)) || !search.IsConcurrencySafe(json.RawMessage(`{}`)) {
		t.Fatal("search must be read-only and concurrent-safe")
	}
	res, _ := search.Call(context.Background(), json.RawMessage(`{"query":"domain=\"example.com\""}`), nil)
	if res.IsError || fake.searchTaskID != 0 {
		t.Fatalf("search failed: %+v task=%d", res, fake.searchTaskID)
	}
	SetCyberspaceAccess(nil)
	t.Cleanup(func() { SetCyberspaceAccess(old) })
	res, _ = ts.searchCyberspace().Call(context.Background(), json.RawMessage(`{"query":"x"}`), nil)
	if !res.IsError || !strings.Contains(resultText(res), "未启用") {
		t.Fatalf("expected unavailable error: %+v", res)
	}
}
