package db

import "testing"

// 资产租约：同一资产同时只允许一条 running 意图在打，避免两个 worker 重复覆盖同一目标。
func TestClaimIntentWithAssetLease(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "资产租约")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "lease.example"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE id=$1`, assetID)
	otherAsset, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "lease-other.example"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE id=$1`, otherAsset)

	a, err := es.AddIntent(map[string]any{"summary": "打 lease.example 的接口 A"}, 5, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	b, err := es.AddIntent(map[string]any{"summary": "打 lease.example 的接口 B"}, 4, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	c, err := es.AddIntent(map[string]any{"summary": "打另一个资产"}, 3, []int64{otherAsset}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	free, err := es.AddIntent(map[string]any{"summary": "无锚点的通用意图"}, 2, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	if ok, err := es.ClaimIntentWithAssetLease(a, "work#1"); err != nil || !ok {
		t.Fatalf("首条应能领取：ok=%v err=%v", ok, err)
	}
	// 同资产 → 被租约挡住，保持 open。
	if ok, err := es.ClaimIntentWithAssetLease(b, "work#2"); err != nil || ok {
		t.Fatalf("同资产的第二条不应被领取：ok=%v err=%v", ok, err)
	}
	// 不同资产 → 正常领取。
	if ok, err := es.ClaimIntentWithAssetLease(c, "work#3"); err != nil || !ok {
		t.Fatalf("不同资产应能领取：ok=%v err=%v", ok, err)
	}
	// 无锚点 → 不受租约限制。
	if ok, err := es.ClaimIntentWithAssetLease(free, "work#4"); err != nil || !ok {
		t.Fatalf("无锚点意图应能领取：ok=%v err=%v", ok, err)
	}

	// A 结束后，B 应可领取。
	if err := es.SetIntentState(a, "done"); err != nil {
		t.Fatal(err)
	}
	if ok, err := es.ClaimIntentWithAssetLease(b, "work#5"); err != nil || !ok {
		t.Fatalf("资产释放后应能领取：ok=%v err=%v", ok, err)
	}
}
