package cyberspace

import "testing"

func TestCompareAddedRemovedChanged(t *testing.T) {
	base := []Result{
		{Identity: "a", Host: "a.example.com", Title: "old", StatusCode: 200},
		{Identity: "b", Host: "b.example.com", Title: "gone"},
	}
	after := []Result{
		{Identity: "a", Host: "a.example.com", Title: "new", StatusCode: 200},
		{Identity: "c", Host: "c.example.com", Title: "added"},
	}
	d := Compare(base, after)
	if len(d.Added) != 1 || d.Added[0].Identity != "c" {
		t.Fatalf("added = %+v", d.Added)
	}
	if len(d.Removed) != 1 || d.Removed[0].Identity != "b" {
		t.Fatalf("removed = %+v", d.Removed)
	}
	if len(d.Changed) != 1 || d.Changed[0].Identity != "a" || len(d.Changed[0].Fields) != 1 || d.Changed[0].Fields[0].Field != "title" {
		t.Fatalf("changed = %+v", d.Changed)
	}
}

func TestCompareNoChanges(t *testing.T) {
	before := []Result{{Identity: "a", Title: "same", Technologies: []string{"nginx"}}}
	after := []Result{{Identity: "a", Title: "same", Technologies: []string{"nginx"}}}
	d := Compare(before, after)
	if len(d.Added)+len(d.Removed)+len(d.Changed) != 0 {
		t.Fatalf("unexpected diff: %+v", d)
	}
}

func TestResultFinalizeStableAcrossProviders(t *testing.T) {
	a := Result{Host: "A.Example.com", Port: 443, Protocol: "https"}
	a.Finalize(ProviderFOFA)
	b := Result{Host: "a.example.com", Port: 443, Protocol: "https"}
	b.Finalize(ProviderHunter)
	if a.Identity != b.Identity {
		t.Fatalf("identity differs: %s vs %s", a.Identity, b.Identity)
	}
	if a.RowKey == b.RowKey {
		t.Fatal("row key should include provider for per-source selection")
	}
	if a.URL != "https://a.example.com" {
		t.Fatalf("url = %q", a.URL)
	}
}

func TestSearchRequestLimits(t *testing.T) {
	r := SearchRequest{Query: " x ", Page: -1, PageSize: 1000}.Normalized()
	if r.Query != "x" || r.Page != 1 || r.PageSize != MaxPageSize {
		t.Fatalf("normalized = %+v", r)
	}
	if err := (SearchRequest{}).Validate(); err == nil {
		t.Fatal("empty query should fail")
	}
}
