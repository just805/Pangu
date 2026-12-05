package cyberspace

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestShodanSearchAcrossVendorPagesIsContinuous(t *testing.T) {
	var pages []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		pages = append(pages, page)
		_, _ = fmt.Fprintf(w, `{"total":230,"matches":[`)
		for i := 0; i < 100; i++ {
			idx := (page-1)*100 + i
			if i > 0 {
				_, _ = w.Write([]byte(","))
			}
			_, _ = fmt.Fprintf(w, `{"ip_str":"192.0.2.%d","port":%d,"transport":"tcp"}`, idx%250+1, 10000+idx)
		}
		_, _ = w.Write([]byte(`]}`))
	}))
	defer srv.Close()
	client, err := New(ProviderShodan, Config{Enabled: true, APIKey: "secret", APIBase: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Search(context.Background(), SearchRequest{Query: "x", Page: 4, PageSize: 30})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Results) != 30 {
		t.Fatalf("got %d results, want 30 across vendor pages; pages=%v", len(resp.Results), pages)
	}
	if fmt.Sprint(pages) != "[1 2]" {
		t.Fatalf("requested vendor pages=%v, want [1 2]", pages)
	}
	if resp.Results[0].Port != 10090 || resp.Results[29].Port != 10119 {
		t.Fatalf("window is not continuous: first=%d last=%d", resp.Results[0].Port, resp.Results[29].Port)
	}
}
