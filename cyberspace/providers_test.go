package cyberspace

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type providerFixture struct {
	name      string
	response  string
	assertReq func(t *testing.T, r *http.Request, body map[string]any)
	wantHost  string
	wantIP    string
	wantPort  int
	wantTitle string
	wantTotal int64
}

func TestAllProvidersParseFixtures(t *testing.T) {
	cases := []providerFixture{
		{
			name:     ProviderFOFA,
			response: `{"error":false,"size":1,"page":1,"results":[["https://api.example.com:8443","203.0.113.10","8443","https","Example API","nginx","api.example.com","10001","200","1234","China","Beijing","Beijing","2026-12-01 10:00:00"]]}`,
			assertReq: func(t *testing.T, r *http.Request, _ map[string]any) {
				if r.URL.Path != "/api/v1/search/all" || r.URL.Query().Get("key") != "secret" {
					t.Fatalf("fofa request = %s", r.URL.String())
				}
				q, _ := base64.StdEncoding.DecodeString(r.URL.Query().Get("qbase64"))
				if string(q) != `domain="example.com"` {
					t.Fatalf("qbase64 = %q", q)
				}
				if r.URL.Query().Get("fields") == "" {
					t.Fatal("fields missing")
				}
			},
			wantHost: "api.example.com", wantIP: "203.0.113.10", wantPort: 8443, wantTitle: "Example API", wantTotal: 1,
		},
		{
			name:     ProviderHunter,
			response: `{"code":200,"message":"ok","data":{"total":1,"rest_quota":"100","arr":[{"domain":"hunter.example.com","ip":"203.0.113.20","port":443,"protocol":"https","web_title":"Hunter Title","component":[{"name":"nginx"}],"status_code":200,"country":"China"}]}}`,
			assertReq: func(t *testing.T, r *http.Request, _ map[string]any) {
				if r.URL.Path != "/openApi/search" || r.URL.Query().Get("api-key") != "secret" {
					t.Fatalf("hunter request = %s", r.URL.String())
				}
				q, _ := base64.StdEncoding.DecodeString(r.URL.Query().Get("search"))
				if string(q) != `domain="example.com"` {
					t.Fatalf("search = %q", q)
				}
			},
			wantHost: "hunter.example.com", wantIP: "203.0.113.20", wantPort: 443, wantTitle: "Hunter Title", wantTotal: 1,
		},
		{
			name:     ProviderQuake,
			response: `{"code":0,"message":"ok","meta":{"total":1},"data":[{"ip":"203.0.113.30","port":443,"domain":"quake.example.com","transport":"tcp","service":{"name":"https","http":{"title":"Quake Title","status_code":200}},"location":{"country_cn":"中国"}}]}`,
			assertReq: func(t *testing.T, r *http.Request, body map[string]any) {
				if r.URL.Path != "/api/v3/search/quake_service" || r.Header.Get("X-QuakeToken") != "secret" {
					t.Fatalf("quake request = %s headers=%v", r.URL.String(), r.Header)
				}
				if body["query"] != `domain="example.com"` || body["start"] != float64(0) || body["size"] != float64(20) {
					t.Fatalf("quake body = %#v", body)
				}
			},
			wantHost: "quake.example.com", wantIP: "203.0.113.30", wantPort: 443, wantTitle: "Quake Title", wantTotal: 1,
		},
		{
			name:     ProviderZoomEye,
			response: `{"code":60000,"message":"ok","total":1,"data":[{"ip":"203.0.113.40","port":443,"hostname":"zoom.example.com","title":"Zoom Title","app":["nginx"]}]}`,
			assertReq: func(t *testing.T, r *http.Request, body map[string]any) {
				if r.URL.Path != "/v2/search" || r.Header.Get("API-KEY") != "secret" {
					t.Fatalf("zoomeye request = %s", r.URL.String())
				}
				q, _ := base64.StdEncoding.DecodeString(body["qbase64"].(string))
				if string(q) != `domain="example.com"` || body["pagesize"] != float64(20) {
					t.Fatalf("zoomeye body = %#v", body)
				}
			},
			wantHost: "zoom.example.com", wantIP: "203.0.113.40", wantPort: 443, wantTitle: "Zoom Title", wantTotal: 1,
		},
		{
			name:     ProviderShodan,
			response: `{"total":1,"matches":[{"ip_str":"203.0.113.50","port":443,"hostnames":["shodan.example.com"],"transport":"tcp","product":"nginx","http":{"title":"Shodan Title","status":200}}]}`,
			assertReq: func(t *testing.T, r *http.Request, _ map[string]any) {
				if r.URL.Path != "/shodan/host/search" || r.URL.Query().Get("key") != "secret" || r.URL.Query().Get("query") != `domain="example.com"` {
					t.Fatalf("shodan request = %s", r.URL.String())
				}
			},
			wantHost: "shodan.example.com", wantIP: "203.0.113.50", wantPort: 443, wantTitle: "Shodan Title", wantTotal: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var server *httptest.Server
			server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body map[string]any
				if r.Body != nil && r.ContentLength != 0 {
					_ = json.NewDecoder(r.Body).Decode(&body)
				}
				tc.assertReq(t, r, body)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.response))
			}))
			defer server.Close()
			client, err := New(tc.name, Config{Enabled: true, APIKey: "secret", APIBase: server.URL})
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Search(context.Background(), SearchRequest{Query: `domain="example.com"`, Page: 1, PageSize: 20})
			if err != nil {
				t.Fatal(err)
			}
			if resp.Total != tc.wantTotal || len(resp.Results) != 1 {
				t.Fatalf("resp = %+v", resp)
			}
			r := resp.Results[0]
			if r.Host != tc.wantHost || r.IP != tc.wantIP || r.Port != tc.wantPort || r.Title != tc.wantTitle {
				t.Fatalf("normalized = %+v", r)
			}
			if r.RowKey == "" || r.Identity == "" || r.Raw == nil {
				t.Fatalf("missing keys/raw: %+v", r)
			}
		})
	}
}

func TestProviderErrorsDoNotLeakKeys(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"bad credential secret-value"}`))
	}))
	defer server.Close()
	client, _ := New(ProviderFOFA, Config{APIKey: "secret-value", APIBase: server.URL})
	_, err := client.Search(context.Background(), SearchRequest{Query: "x"})
	if err == nil {
		t.Fatal("expected auth error")
	}
	pe, ok := err.(*ProviderError)
	if !ok || pe.Kind != "auth" || pe.Provider != ProviderFOFA {
		t.Fatalf("error = %#v", err)
	}
	if strings.Contains(err.Error(), "key=secret-value") || strings.Contains(err.Error(), "secret-value") {
		t.Fatalf("leaked provider secret: %v", err)
	}
}

func TestRunnerIsolatesProviderFailure(t *testing.T) {
	// Invalid API bases fail independently; one selection has no key and another
	// is syntactically invalid, so no real network is attempted.
	runner := &Runner{}
	resp := runner.SearchAll(context.Background(), SearchRequest{Query: "x"}, []ProviderSelection{
		{Name: ProviderFOFA, Config: Config{APIKey: ""}},
		{Name: ProviderQuake, Config: Config{APIKey: "x", APIBase: "://bad"}},
	})
	if len(resp.Providers) != 2 {
		t.Fatalf("statuses = %+v", resp.Providers)
	}
	for _, st := range resp.Providers {
		if st.OK || st.Error == "" {
			t.Fatalf("expected structured failure: %+v", st)
		}
	}
}
