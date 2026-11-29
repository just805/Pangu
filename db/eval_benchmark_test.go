package db

import (
	"context"
	"testing"
)

func TestScoreBenchmarkAllMatched(t *testing.T) {
	exp := []ExpectedFinding{
		{VulnClass: "sql_injection", AssetKeyword: "/api/login"},
		{VulnClass: "idor"},
	}
	act := []ActualFinding{
		{FindingID: 1, VulnClass: "sql_injection", AssetLabels: []string{"api.example.com", "/api/login"}},
		{FindingID: 2, VulnClass: "idor", AssetLabels: []string{"api.example.com"}},
	}
	s := ScoreBenchmark(exp, act)
	if s.Matched != 2 || len(s.Missed) != 0 || len(s.Unexpected) != 0 {
		t.Fatalf("应全部命中: %+v", s)
	}
	if s.Recall == nil || *s.Recall != 1 {
		t.Errorf("recall 应为 1: %+v", s.Recall)
	}
}

func TestScoreBenchmarkMissedAndUnexpected(t *testing.T) {
	exp := []ExpectedFinding{
		{VulnClass: "sql_injection", AssetKeyword: "/api/login"},
		{VulnClass: "ssrf"},
	}
	act := []ActualFinding{
		// 类别对但资产不匹配 → 不应算命中 sql_injection
		{FindingID: 1, VulnClass: "sql_injection", AssetLabels: []string{"/api/orders"}},
		// 预期之外的 xss
		{FindingID: 2, VulnClass: "xss", Name: "反射型 XSS"},
	}
	s := ScoreBenchmark(exp, act)
	if s.Matched != 0 {
		t.Errorf("不应有命中: %+v", s)
	}
	if len(s.Missed) != 2 {
		t.Errorf("应漏报 2 项，实际 %d", len(s.Missed))
	}
	if len(s.Unexpected) != 2 {
		t.Errorf("应 2 项预期外，实际 %d", len(s.Unexpected))
	}
	if s.Recall == nil || *s.Recall != 0 {
		t.Errorf("recall 应为 0")
	}
}

func TestScoreBenchmarkClassNormalization(t *testing.T) {
	// 标准答案写中文，实际发现写英文枚举——应视为同类。
	exp := []ExpectedFinding{{VulnClass: "SQL注入"}}
	act := []ActualFinding{{FindingID: 1, VulnClass: "sql_injection"}}
	s := ScoreBenchmark(exp, act)
	if s.Matched != 1 {
		t.Errorf("类别归一后应命中: %+v", s)
	}
}

func TestScoreBenchmarkNoDoubleCount(t *testing.T) {
	// 一条标准答案只能消耗一条实际发现：两条同类发现，第一条命中，第二条算 expected 外。
	exp := []ExpectedFinding{{VulnClass: "idor"}}
	act := []ActualFinding{
		{FindingID: 1, VulnClass: "idor"},
		{FindingID: 2, VulnClass: "idor"},
	}
	s := ScoreBenchmark(exp, act)
	if s.Matched != 1 || len(s.Unexpected) != 1 {
		t.Fatalf("不应重复计数: %+v", s)
	}
}

func TestScoreBenchmarkEvidenceAndUnverified(t *testing.T) {
	// 两条高危命中：一条有证据+流量，一条既无证据也无流量 → 高危未验证率 1/2，
	// 扣分 0.25，score = recall(1) × evidence(1/2) − 0.25 = 0.25。
	exp := []ExpectedFinding{{VulnClass: "sql_injection"}, {VulnClass: "ssrf"}}
	act := []ActualFinding{
		{FindingID: 1, VulnClass: "sql_injection", Severity: "high", HasEvidence: true, HasTraffic: true},
		{FindingID: 2, VulnClass: "ssrf", Severity: "critical"},
	}
	s := ScoreBenchmark(exp, act)
	if s.Matched != 2 || s.EvidenceComplete != 1 {
		t.Fatalf("命中/证据到位数不符: %+v", s)
	}
	if s.HighRisk != 2 || s.UnverifiedHigh != 1 {
		t.Fatalf("高危未验证统计不符: %+v", s)
	}
	if s.EvidenceRate == nil || *s.EvidenceRate != 0.5 {
		t.Errorf("evidence_rate 应为 0.5: %+v", s.EvidenceRate)
	}
	if s.UnverifiedRate == nil || *s.UnverifiedRate != 0.5 {
		t.Errorf("unverified_rate 应为 0.5: %+v", s.UnverifiedRate)
	}
	if s.Deduction != 0.25 || s.Score != 0.25 {
		t.Errorf("扣分/总分不符: deduction=%v score=%v", s.Deduction, s.Score)
	}
}

func TestScoreBenchmarkConfirmedCountsAsEvidence(t *testing.T) {
	// 已人工确认的发现即使没有流量绑定也算证据到位。
	exp := []ExpectedFinding{{VulnClass: "idor"}}
	act := []ActualFinding{{FindingID: 1, VulnClass: "idor", Severity: "high", Status: FindingConfirmed}}
	s := ScoreBenchmark(exp, act)
	if s.EvidenceComplete != 1 || s.Score != 1 {
		t.Fatalf("confirmed 应算证据到位: %+v", s)
	}
}

func TestScoreBenchmarkLowRiskNotDeducted(t *testing.T) {
	// 低危无证据不进入「高危未验证率」，不扣分。
	exp := []ExpectedFinding{{VulnClass: "info_disclosure"}}
	act := []ActualFinding{{FindingID: 1, VulnClass: "info_disclosure", Severity: "low", HasEvidence: true, HasTraffic: true}}
	s := ScoreBenchmark(exp, act)
	if s.HighRisk != 0 || s.Deduction != 0 || s.Score != 1 {
		t.Fatalf("低危不应扣分: %+v", s)
	}
}

func TestAggregateBenchmarkScores(t *testing.T) {
	s1 := BenchmarkScore{Expected: 2, Matched: 2, Score: 1}
	r1, e1 := 1.0, 1.0
	s1.Recall, s1.EvidenceRate = &r1, &e1
	s2 := BenchmarkScore{Expected: 2, Matched: 1, Score: 0.5}
	r2, e2 := 0.5, 1.0
	s2.Recall, s2.EvidenceRate = &r2, &e2
	agg := AggregateBenchmarkScores([]BenchmarkScore{s1, s2})
	if agg.Runs != 2 || agg.AvgScore != 0.75 || agg.AvgRecall != 0.75 {
		t.Fatalf("聚合结果不符: %+v", agg)
	}
	if agg := AggregateBenchmarkScores(nil); agg.Runs != 0 {
		t.Fatalf("空输入应返回零值: %+v", agg)
	}
}

func TestEvalBenchmarkCRUD(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	store := d.EvalBenchmarks()
	name := "bench-test"
	_, _ = d.Exec(`DELETE FROM eval_benchmarks WHERE name=$1`, name)
	defer d.Exec(`DELETE FROM eval_benchmarks WHERE name=$1`, name)

	id, err := store.Create(ctx, name, "靶场", []ExpectedFinding{{VulnClass: "xss", AssetKeyword: "/search"}})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	got, err := store.Get(ctx, id)
	if err != nil || got == nil {
		t.Fatalf("get: %v", err)
	}
	if len(got.Expected) != 1 || got.Expected[0].AssetKeyword != "/search" {
		t.Fatalf("expected 读回不符: %+v", got.Expected)
	}
	list, err := store.List(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	found := false
	for _, b := range list {
		if b.ID == id {
			found = true
		}
	}
	if !found {
		t.Fatal("list 未返回刚创建的标准答案")
	}
	if err := store.Delete(ctx, id); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if got, _ := store.Get(ctx, id); got != nil {
		t.Fatal("删除后不应还能取到")
	}
}
