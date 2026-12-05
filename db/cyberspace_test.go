package db

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/just805/pangu/cyberspace"
)

func TestCyberspaceBatchFavoriteAndLeaseLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	ctx := context.Background()
	store := d.Cyberspace()
	favID, err := store.CreateFavorite(ctx, &CyberspaceFavorite{
		Name: "lifecycle", Query: `domain="example.com"`, Providers: []string{"fofa"},
		PageSize: 20, MonitorEnabled: true, IntervalMinutes: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.DeleteFavorite(ctx, favID) }()
	fav, err := store.GetFavorite(ctx, favID)
	if err != nil {
		t.Fatal(err)
	}
	fav.Name = "lifecycle-updated"
	fav.MonitorEnabled = false
	if err := store.UpdateFavorite(ctx, fav); err != nil {
		t.Fatalf("update favorite with null next_run_at: %v", err)
	}
	fav.MonitorEnabled = true
	if err := store.UpdateFavorite(ctx, fav); err != nil {
		t.Fatalf("update favorite with next_run_at: %v", err)
	}
	claimed, err := store.ClaimFavorite(ctx, favID, false, 0)
	if err != nil || !claimed {
		t.Fatalf("claim = %v err=%v", claimed, err)
	}
	claimed, err = store.ClaimFavorite(ctx, favID, false, 0)
	if err != nil || claimed {
		t.Fatalf("second claim = %v err=%v", claimed, err)
	}
	batchID, err := store.CreateBatch(ctx, &CyberspaceBatch{Query: "q", Providers: []string{"fofa"}, Page: 1, PageSize: 20})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteBatch(ctx, batchID, []cyberspace.Status{{Provider: "fofa", OK: true}}, nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := store.FinishFavoriteRun(ctx, favID, batchID, true, nil, "", 60); err != nil {
		t.Fatal(err)
	}
	fav, err = store.GetFavorite(ctx, favID)
	if err != nil || fav.Running || fav.BaselineBatchID == nil || *fav.BaselineBatchID != batchID || fav.NextRunAt == nil {
		t.Fatalf("favorite after finish = %+v err=%v", fav, err)
	}
	fav.Query = `domain="changed.example"`
	fav.MonitorEnabled = false
	if err := store.UpdateFavorite(ctx, fav); err != nil {
		t.Fatal(err)
	}
	fav, err = store.GetFavorite(ctx, favID)
	if err != nil || fav.BaselineBatchID != nil || len(fav.LastDiff) == 0 || string(fav.LastDiff) == "null" {
		t.Fatalf("query change must reset baseline and diff: %+v err=%v", fav, err)
	}
	batches, total, err := store.ListBatches(ctx, favID, 10, 0)
	if err != nil || total != 0 {
		// batch is not linked to favorite unless FavoriteID was set; this call
		// primarily validates filtering SQL, so only require no error.
		t.Fatalf("list favorite batches: %d %v", total, err)
	}
	_ = batches
}

func TestCyberspaceFavoriteFencedFinishAndTaskRequestHash(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	ctx := context.Background()
	store := d.Cyberspace()
	favID, err := store.CreateFavorite(ctx, &CyberspaceFavorite{Name: "fence", Query: "q", Providers: []string{"fofa"}, IntervalMinutes: 60})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.DeleteFavorite(ctx, favID) }()
	token, ok, err := store.ClaimFavoriteToken(ctx, favID, false, 0)
	if err != nil || !ok || token == "" {
		t.Fatalf("claim token=%q ok=%v err=%v", token, ok, err)
	}
	if updated, err := store.FinishFavoriteRunIfOwned(ctx, favID, "wrong-token", 0, false, nil, "stale", 60); err != nil || updated {
		t.Fatalf("stale finish updated=%v err=%v", updated, err)
	}
	if updated, err := store.FinishFavoriteRunIfOwned(ctx, favID, token, 0, false, nil, "done", 60); err != nil || !updated {
		t.Fatalf("owner finish updated=%v err=%v", updated, err)
	}
	requestID := "hash-" + fmt.Sprint(time.Now().UnixNano())
	_, _, acquired, err := store.BeginTaskRequest(ctx, requestID, "hash-a")
	if err != nil || !acquired {
		t.Fatalf("begin acquired=%v err=%v", acquired, err)
	}
	_, _, _, err = store.BeginTaskRequest(ctx, requestID, "hash-b")
	if err == nil || !strings.Contains(err.Error(), "不同") {
		t.Fatalf("different request hash err=%v", err)
	}
}

func TestCyberspaceResultsRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	ctx := context.Background()
	store := d.Cyberspace()
	batchID, err := store.CreateBatch(ctx, &CyberspaceBatch{Query: "roundtrip", Providers: []string{"fofa"}})
	if err != nil {
		t.Fatal(err)
	}
	r := cyberspace.Result{Provider: "fofa", Host: "roundtrip.example.com", IP: "203.0.113.9", Port: 443, Title: "标题", Raw: map[string]any{"hidden": "value"}}
	r.Finalize("fofa")
	if err := store.CompleteBatch(ctx, batchID, nil, []cyberspace.Result{r}, ""); err != nil {
		t.Fatal(err)
	}
	rows, err := store.GetResultsByKeys(ctx, batchID, []string{r.RowKey})
	if err != nil || len(rows) != 1 || rows[0].Title != "标题" || rows[0].Raw["hidden"] != "value" {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
}
