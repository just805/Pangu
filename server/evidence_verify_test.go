package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/just805/pangu/db"
	"github.com/just805/pangu/traffic"
)

// seedReplayExchange 往录制索引里塞一条 GET 交换：URL 指向 httptest 目标，
// 响应正文用原始证据内容。req_head 带 Host，贴近真实录制形态。
func seedReplayExchange(t *testing.T, s *Server, id, rawURL string, status int, respBody []byte) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,1,?,'GET',?,?,?,'text/plain',0,?,?)`, id, u.Hostname(), path, rawURL, status, len(respBody), path); err != nil {
		t.Fatal(err)
	}
	reqHead := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", path, u.Host)
	respHead := fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\n", status, http.StatusText(status))
	if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,?,?,?,?)`, id, reqHead, respHead, []byte{}, respBody); err != nil {
		t.Fatal(err)
	}
}

// evidenceVerifyFixture 建一个 critical 发现 + 一条 baseline 绑定 + 指向
// httptest 的录制请求，返回任务 id 与调用入口。
func evidenceVerifyFixture(t *testing.T, rawURL string, baselineStatus int, respBody []byte) (*Server, int64, int64, func(string, string, string) *httptest.ResponseRecorder) {
	t.Helper()
	s, f, req := trafficEvidenceServer(t)
	if _, err := s.m.pg.Exec(`UPDATE findings SET severity='critical' WHERE id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.SetSetting(settingEvidenceReplay, "false") })
	seedReplayExchange(t, s, "replay-1", rawURL, baselineStatus, respBody)
	w := req("POST", fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID), `{"traffic_refs":[{"traffic_id":"replay-1","role":"baseline"}]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("bind baseline: %d %s", w.Code, w.Body)
	}
	var taskID int64
	if err := s.m.pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, f.FindingID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	return s, taskID, f.FindingID, req
}

type evidenceVerifyResp struct {
	Items   []evidenceVerifyItem `json:"items"`
	Summary map[string]int       `json:"summary"`
}

func runEvidenceVerify(t *testing.T, req func(string, string, string) *httptest.ResponseRecorder, taskID int64) evidenceVerifyResp {
	t.Helper()
	w := req("POST", fmt.Sprintf("/api/tasks/%d/evidence/verify", taskID), `{}`)
	if w.Code != http.StatusOK {
		t.Fatalf("verify: %d %s", w.Code, w.Body)
	}
	var out evidenceVerifyResp
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestEvidenceVerifyRequiresSwitch(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("开关关闭时不应发出任何请求")
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()
	s, taskID, _, req := evidenceVerifyFixture(t, target.URL, 200, []byte("hello"))
	_ = s.m.pg.SetSetting(settingEvidenceReplay, "false")
	w := req("POST", fmt.Sprintf("/api/tasks/%d/evidence/verify", taskID), `{}`)
	if w.Code != http.StatusConflict {
		t.Fatalf("want 409, got %d %s", w.Code, w.Body)
	}
}

func TestEvidenceVerifyJudgesReplay(t *testing.T) {
	cases := []struct {
		name       string
		baseline   []byte
		replay     []byte
		replayCode int
		want       string
	}{
		{name: "逐字节一致", baseline: []byte(strings.Repeat("secret", 20)), replay: []byte(strings.Repeat("secret", 20)), replayCode: 200, want: "reproduced"},
		{name: "目标已拒绝", baseline: []byte(strings.Repeat("secret", 20)), replay: []byte("not found"), replayCode: 404, want: "fixed"},
		{name: "无法确认", baseline: []byte(strings.Repeat("a", 100)), replay: []byte(strings.Repeat("a", 75)), replayCode: 200, want: "inconclusive"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.replay
			code := tc.replayCode
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(code)
				_, _ = w.Write(body)
			}))
			defer target.Close()
			s, taskID, findingID, req := evidenceVerifyFixture(t, target.URL, 200, tc.baseline)
			if err := s.m.pg.SetSetting(settingEvidenceReplay, "true"); err != nil {
				t.Fatal(err)
			}
			out := runEvidenceVerify(t, req, taskID)
			if len(out.Items) != 1 {
				t.Fatalf("items: %+v", out.Items)
			}
			item := out.Items[0]
			if item.Verdict != tc.want {
				t.Fatalf("verdict=%s reason=%s, want %s", item.Verdict, item.Reason, tc.want)
			}
			if item.RetestID == 0 {
				t.Fatal("应写入复测记录")
			}
			// 自动复核不得改 findings.status。
			var status string
			if err := s.m.pg.QueryRow(`SELECT status FROM findings WHERE id=$1`, findingID).Scan(&status); err != nil {
				t.Fatal(err)
			}
			if status != "pending" {
				t.Fatalf("findings.status 被改成了 %s", status)
			}
			retests, err := s.m.pg.ListFindingRetests(findingID)
			if err != nil {
				t.Fatal(err)
			}
			if len(retests) != 1 || retests[0].Verdict != tc.want || retests[0].Status != "completed" {
				t.Fatalf("retests: %+v", retests)
			}
		})
	}
}

func TestEvidenceVerifySkipsOutOfScopeTarget(t *testing.T) {
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()
	s, taskID, _, req := evidenceVerifyFixture(t, target.URL, 200, []byte("ok"))
	// 给任务挂一个不覆盖 127.0.0.1 的 scope，重放必须先被范围守卫拦下。
	var companyID int64
	if err := s.m.pg.QueryRow(`INSERT INTO companies(name,nkey) VALUES('复核范围测试','evidence-verify-scope') RETURNING id`).Scan(&companyID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM companies WHERE id=$1`, companyID) })
	if _, err := s.m.pg.Exec(`INSERT INTO company_scope(company_id,kind,domain,raw) VALUES($1,'domain','example.com','example.com')`, companyID); err != nil {
		t.Fatal(err)
	}
	task := s.m.ResolveTask(fmt.Sprint(taskID))
	if task == nil {
		t.Fatal("task not found")
	}
	task.CompanyIDs = []int64{companyID}
	if err := s.m.pg.SetSetting(settingEvidenceReplay, "true"); err != nil {
		t.Fatal(err)
	}
	out := runEvidenceVerify(t, req, taskID)
	if len(out.Items) != 1 || out.Items[0].Verdict != "skipped" {
		t.Fatalf("items: %+v", out.Items)
	}
	if hits.Load() != 0 {
		t.Fatalf("范围外目标收到了 %d 次请求", hits.Load())
	}
}

func TestJudgeReplayEvidence(t *testing.T) {
	base := db.TrafficEvidenceSnapshot{Status: 200, RespLen: 100}
	if v, _ := judgeReplayEvidence(base, &traffic.ReplayResult{Status: 200, Body: make([]byte, 100)}); v != "reproduced" {
		t.Fatalf("same length: %s", v)
	}
	if v, _ := judgeReplayEvidence(base, &traffic.ReplayResult{Status: 200, Body: make([]byte, 20)}); v != "fixed" {
		t.Fatalf("shrunk: %s", v)
	}
	if v, _ := judgeReplayEvidence(base, &traffic.ReplayResult{Status: 500, Body: make([]byte, 100)}); v != "fixed" {
		t.Fatalf("server error: %s", v)
	}
	if v, _ := judgeReplayEvidence(base, &traffic.ReplayResult{Status: 200, Body: make([]byte, 75)}); v != "inconclusive" {
		t.Fatalf("ambiguous: %s", v)
	}
}
