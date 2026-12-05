package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/just805/pangu/db"
)

func TestFindingPocZipContainsEvidenceTrafficAndScopedArtifacts(t *testing.T) {
	s, recorded, req := trafficEvidenceServer(t)
	ctx := t.Context()
	longEvidence := "# 复现步骤\n" + strings.Repeat("curl -k https://poc.invalid/?a=1\n", 3) +
		`{"response":"` + strings.Repeat("完整POC输出-", 20) + `","lines":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]}`
	report := "# 详细报告\n\n完整报告正文，不应截断。\n" + strings.Repeat("report-line\n", 20)
	if _, err := s.m.pg.Exec(`UPDATE findings SET evidence=$2, report=$3 WHERE id=$1`, recorded.FindingID, longEvidence, report); err != nil {
		t.Fatal(err)
	}
	f, err := s.m.pg.GetFinding(recorded.FindingID)
	if err != nil || f == nil || f.TaskID == nil {
		t.Fatalf("reload finding: %+v err=%v", f, err)
	}
	taskID := *f.TaskID

	seedServerEvidenceFlow(t, s, "poc-export", []byte("\x00\xffpoc-response-body"))
	if _, err := s.m.traffic.DB().Exec(`UPDATE exchanges SET url=? WHERE id=?`,
		"https://user:pass@evidence.local/poc?access_token=url-secret&q=1", "poc-export"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.traffic.DB().Exec(`UPDATE exchange_bodies SET req_head=?, resp_head=? WHERE id=?`,
		"POST /poc?access_token=request-secret HTTP/1.1\r\naUtHoRiZaTiOn: Bearer super-secret-token\r\ncOoKiE: session=super-secret-cookie\r\nX-Api-Key: super-secret-api-key\r\n\r\n",
		"HTTP/1.1 200 OK\r\nSeT-CoOkIe: session=super-secret-set-cookie\r\n\r\n", "poc-export"); err != nil {
		t.Fatal(err)
	}
	w := req("POST", fmt.Sprintf("/api/exploration/findings/%d/traffic", f.ID), `{"traffic_refs":[{"traffic_id":"poc-export","role":"proof"}]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("bind traffic: %d %s", w.Code, w.Body.String())
	}

	writeArtifactFile(t, s.m.dir, taskID, "101-exploit.py", "print('poc-script')\n")
	insertPocArtifact(t, s, taskID, f.ID, "exploit.py", "tasks/"+fmt.Sprint(taskID)+"/artifacts/101-exploit.py", "script")
	writeArtifactFile(t, s.m.dir, taskID, "102-task-only.txt", "must-not-leak-task-level")
	insertPocArtifact(t, s, taskID, 0, "task-only.txt", "tasks/"+fmt.Sprint(taskID)+"/artifacts/102-task-only.txt", "data")
	other, err := s.evidenceStore().Record(ctx, db.RecordFindingInput{TaskID: taskID, ExplorationID: taskExpIDForTest(t, s, taskID), Summary: "other finding", Severity: "low"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	writeArtifactFile(t, s.m.dir, taskID, "103-other.txt", "must-not-leak-other-finding")
	insertPocArtifact(t, s, taskID, other.FindingID, "other.txt", "tasks/"+fmt.Sprint(taskID)+"/artifacts/103-other.txt", "data")
	insertPocArtifact(t, s, taskID, f.ID, "missing.sh", "tasks/"+fmt.Sprint(taskID)+"/artifacts/999-missing.sh", "script")
	insertPocArtifact(t, s, taskID, f.ID, "../../outside.sh", "../outside-secret.sh", "script")
	otherTaskID := taskID + 9000
	writeArtifactFile(t, s.m.dir, otherTaskID, "cross-task.py", "must-not-read-other-task")
	insertPocArtifact(t, s, taskID, f.ID, "cross-task.py", "tasks/"+fmt.Sprint(otherTaskID)+"/artifacts/cross-task.py", "script")

	w = req("GET", fmt.Sprintf("/api/exploration/findings/export?format=poc-zip&scope=selected&ids=%d&redact_headers=1", f.ID), "")
	if w.Code != http.StatusOK {
		t.Fatalf("poc export: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Header().Get("Content-Disposition"), fmt.Sprintf("pangu-finding-%d-poc-", f.ID)) {
		t.Fatalf("unexpected disposition: %q", w.Header().Get("Content-Disposition"))
	}
	entries := readZipTestEntries(t, w.Body.Bytes())
	if got := string(entries["evidence.txt"]); got != longEvidence {
		t.Fatalf("evidence changed: len=%d want=%d", len(got), len(longEvidence))
	}
	if got := string(entries["report.md"]); got != report {
		t.Fatalf("report changed: len=%d want=%d", len(got), len(report))
	}
	if _, ok := entries["finding.md"]; !ok {
		t.Fatal("finding.md missing")
	}
	var manifest findingPocManifest
	if err := json.Unmarshal(entries["manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.FindingID != f.ID || !manifest.EvidencePresent || !manifest.ReportPresent || manifest.TrafficCount != 1 || !manifest.RedactHeaders {
		t.Fatalf("manifest summary wrong: %+v", manifest)
	}
	if len(manifest.Artifacts) != 4 {
		t.Fatalf("artifact manifest len=%d, want 4: %+v", len(manifest.Artifacts), manifest.Artifacts)
	}
	statuses := map[string]findingPocArtifactManifest{}
	for _, a := range manifest.Artifacts {
		statuses[a.Name] = a
	}
	included := statuses["exploit.py"]
	if included.Status != "included" || included.Path == "" || included.ActualSHA256 == "" {
		t.Fatalf("script not included correctly: %+v", included)
	}
	if got := string(entries[included.Path]); got != "print('poc-script')\n" {
		t.Fatalf("script content=%q", got)
	}
	if missing := statuses["missing.sh"]; missing.Status != "skipped" || missing.ReasonCode != "missing_or_unreadable" {
		t.Fatalf("missing manifest=%+v", missing)
	}
	if unsafe := statuses["../../outside.sh"]; unsafe.Status != "skipped" || unsafe.ReasonCode != "unsafe_storage_path" {
		t.Fatalf("unsafe manifest=%+v", unsafe)
	}
	if crossTask := statuses["cross-task.py"]; crossTask.Status != "skipped" || crossTask.ReasonCode != "unsafe_storage_path" {
		t.Fatalf("cross-task manifest=%+v", crossTask)
	}
	for name := range entries {
		if strings.Contains(name, "task-only") || strings.Contains(name, "other.txt") || strings.Contains(name, "outside-secret") {
			t.Fatalf("out-of-scope artifact leaked: %s", name)
		}
		if strings.HasPrefix(name, "/") || strings.Contains(name, "..") {
			t.Fatalf("unsafe zip path: %s", name)
		}
	}
	var requestHTTP, responseHTTP, bindingManifest, markdown string
	for name, raw := range entries {
		if strings.Contains(name, "/request.http") {
			requestHTTP = string(raw)
		}
		if strings.Contains(name, "/response.http") {
			responseHTTP = string(raw)
		}
		if strings.Contains(name, "/manifest.json") && strings.HasPrefix(name, "evidence/") {
			bindingManifest = string(raw)
		}
		if name == "finding.md" {
			markdown = string(raw)
		}
	}
	for label, content := range map[string]string{"request": requestHTTP, "response": responseHTTP, "binding": bindingManifest, "markdown": markdown} {
		for _, secret := range []string{"super-secret-token", "super-secret-cookie", "super-secret-api-key", "super-secret-set-cookie", "url-secret", "request-secret", "user:pass"} {
			if strings.Contains(content, secret) {
				t.Fatalf("%s leaked %q: %s", label, secret, content)
			}
		}
	}
	if !strings.Contains(requestHTTP, "[REDACTED]") || !strings.Contains(responseHTTP, "[REDACTED]") {
		t.Fatalf("request/response redaction missing: req=%q resp=%q", requestHTTP, responseHTTP)
	}
	if !strings.Contains(bindingManifest, "access_token=%5BREDACTED%5D") && !strings.Contains(bindingManifest, "access_token=[REDACTED]") {
		t.Fatalf("binding URL query was not redacted: %s", bindingManifest)
	}
	if (!strings.Contains(markdown, "[REDACTED]") && !strings.Contains(markdown, "%5BREDACTED%5D")) || !strings.Contains(requestHTTP, "access_token") {
		t.Fatalf("markdown/request redaction markers missing: markdown=%s request=%s", markdown, requestHTTP)
	}
}

func TestFindingPocZipAuthAndReadOnlyAPIKey(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	path := fmt.Sprintf("/api/exploration/findings/export?format=poc-zip&scope=selected&ids=%d", f.FindingID)
	anonymous := httptest.NewRequest(http.MethodGet, path, nil)
	anonymousRec := httptest.NewRecorder()
	s.Handler().ServeHTTP(anonymousRec, anonymous)
	if anonymousRec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous status=%d body=%s", anonymousRec.Code, anonymousRec.Body.String())
	}
	key, raw, err := s.m.pg.CreateAPIKey(t.Context(), "poc-export-read", db.APIKeyScopeRead, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteAPIKey(t.Context(), key.ID) })
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("X-API-Key", raw)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("read-only API key status=%d body=%s", rec.Code, rec.Body.String())
	}
	entries := readZipTestEntries(t, rec.Body.Bytes())
	if _, ok := entries["evidence.txt"]; !ok {
		t.Fatal("read-only export omitted evidence.txt")
	}
}

func TestFindingPocZipRejectsBatchAndMissingFinding(t *testing.T) {
	_, f, req := trafficEvidenceServer(t)
	for _, path := range []string{
		"/api/exploration/findings/export?format=poc-zip&scope=all",
		"/api/exploration/findings/export?format=poc-zip&scope=filtered",
		fmt.Sprintf("/api/exploration/findings/export?format=poc-zip&scope=selected&ids=%d,%d", f.FindingID, f.FindingID+1),
	} {
		if w := req("GET", path, ""); w.Code != http.StatusBadRequest {
			t.Fatalf("%s status=%d body=%s", path, w.Code, w.Body.String())
		}
	}
	path := fmt.Sprintf("/api/exploration/findings/export?format=poc-zip&scope=selected&ids=%d", f.FindingID+999999)
	if w := req("GET", path, ""); w.Code != http.StatusNotFound {
		t.Fatalf("missing finding status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestFindingPocArtifactLimitsAndSafeNames(t *testing.T) {
	s, recorded, _ := trafficEvidenceServer(t)
	f, err := s.m.pg.GetFinding(recorded.FindingID)
	if err != nil || f == nil || f.TaskID == nil {
		t.Fatalf("reload finding: %+v err=%v", f, err)
	}
	taskID := *f.TaskID
	for i, name := range []string{"one.py", "two.py", "three.py"} {
		content := strings.Repeat(string(rune('a'+i)), 5+i*2) // 5, 7, 9 bytes
		storage := fmt.Sprintf("tasks/%d/artifacts/%d-%s", taskID, 1000+i, name)
		writeArtifactFile(t, s.m.dir, taskID, fmt.Sprintf("%d-%s", 1000+i, name), content)
		insertPocArtifact(t, s, taskID, f.ID, name, storage, "script")
	}

	run := func(limits pocExportLimits) findingPocManifest {
		t.Helper()
		stage := t.TempDir()
		var out bytes.Buffer
		if err := s.writeFindingPocZip(&out, f, stage, time.Now(), false, limits); err != nil {
			t.Fatal(err)
		}
		entries := readZipTestEntries(t, out.Bytes())
		var manifest findingPocManifest
		if err := json.Unmarshal(entries["manifest.json"], &manifest); err != nil {
			t.Fatal(err)
		}
		return manifest
	}

	count := run(pocExportLimits{MaxArtifacts: 1, MaxFileBytes: 100, MaxTotalBytes: 100})
	if count.Artifacts[0].Status != "included" || count.Artifacts[1].ReasonCode != "count_limit" || count.Artifacts[2].ReasonCode != "count_limit" {
		t.Fatalf("count limits: %+v", count.Artifacts)
	}
	fileLimit := run(pocExportLimits{MaxArtifacts: 10, MaxFileBytes: 6, MaxTotalBytes: 100})
	if fileLimit.Artifacts[0].Status != "included" || fileLimit.Artifacts[1].ReasonCode != "file_size_limit" || fileLimit.Artifacts[2].ReasonCode != "file_size_limit" {
		t.Fatalf("file limits: %+v", fileLimit.Artifacts)
	}
	exactLimit := run(pocExportLimits{MaxArtifacts: 10, MaxFileBytes: 7, MaxTotalBytes: 100})
	if exactLimit.Artifacts[0].Status != "included" || exactLimit.Artifacts[1].Status != "included" || exactLimit.Artifacts[2].ReasonCode != "file_size_limit" {
		t.Fatalf("exact file-size boundary: %+v", exactLimit.Artifacts)
	}
	total := run(pocExportLimits{MaxArtifacts: 10, MaxFileBytes: 100, MaxTotalBytes: 12})
	if total.Artifacts[0].Status != "included" || total.Artifacts[1].Status != "included" || total.Artifacts[2].ReasonCode != "total_size_limit" {
		t.Fatalf("total limits: %+v", total.Artifacts)
	}
	for _, a := range total.Artifacts {
		if a.Status == "included" && a.ActualSHA256 == "" {
			t.Fatalf("included artifact lacks actual hash: %+v", a)
		}
	}

	for input, wantBase := range map[string]string{
		`../../etc/passwd`:    "passwd",
		`C:\Windows\evil.ps1`: "evil.ps1",
		"CON":                 "_CON",
		"bad\x00name.sh":      "bad_name.sh",
		"..":                  "artifact",
	} {
		got := sanitizePocZipArtifactName(input)
		if got != wantBase || strings.Contains(got, "..") || strings.ContainsAny(got, `/\`) {
			t.Fatalf("safe name %q => %q, want %q", input, got, wantBase)
		}
	}

	dataDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dataDir, "tasks", "1", "artifacts"), 0o700); err != nil {
		t.Fatal(err)
	}
	valid := filepath.Join(dataDir, "tasks", "1", "artifacts", "ok.py")
	if err := os.WriteFile(valid, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := safePocArtifactSource(dataDir, "1", "tasks/1/artifacts/ok.py"); err != nil {
		t.Fatalf("valid storage rejected: %v", err)
	}
	for _, bad := range []string{"../outside.py", filepath.Join(dataDir, "absolute.py"), `\\server\share\evil.py`, "C:/Windows/evil.py", "tasks/2/artifacts/other-task.py", "evidence/snapshot-body.bin"} {
		if _, err := safePocArtifactSource(dataDir, "1", bad); err == nil {
			t.Fatalf("unsafe storage accepted: %q", bad)
		}
	}
	if _, err := safePocArtifactSource(dataDir, "1", "tasks/1/artifacts/missing.py"); !errorsIsPocMissing(err) {
		t.Fatalf("missing storage error=%v, want missing classification", err)
	}
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "outside-secret.py")
	if err := os.WriteFile(outsideFile, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dataDir, "tasks", "1", "artifacts", "link.py")
	if err := os.Symlink(outsideFile, linkPath); err == nil {
		if _, err := safePocArtifactSource(dataDir, "1", "tasks/1/artifacts/link.py"); err == nil {
			t.Fatal("symlink escaping data directory accepted")
		}
	} else {
		t.Logf("symlink test skipped on this Windows environment: %v", err)
	}

	rawURL := "https://user:pass@example.invalid/poc?token=secret&q=CVE-TEST"
	if got := sanitizePocSourceURL(rawURL, true); strings.Contains(got, "pass") || strings.Contains(got, "secret") || !strings.Contains(got, "q=CVE-TEST") {
		t.Fatalf("source URL not safely redacted: %s", got)
	}
	if got := sanitizePocSourceURL(rawURL, false); got != rawURL {
		t.Fatalf("default source URL behavior changed: %s", got)
	}
	for _, opaque := range []string{
		"https:user:pass@host/p?access_token=opaque-secret",
		"https:///path?access_token=missing-host-secret",
	} {
		if got := sanitizePocSourceURL(opaque, true); got != "[REDACTED_URL]" || strings.Contains(got, "secret") {
			t.Fatalf("opaque URL not fail-closed: %q => %q", opaque, got)
		}
	}
	for _, fragmentURL := range []string{
		"https://example.invalid/poc#access_token=fragment-secret&q=1",
		"https://example.invalid/poc#/callback?access_token=route-secret&q=1",
	} {
		got := sanitizePocSourceURL(fragmentURL, true)
		if strings.Contains(got, "fragment-secret") || strings.Contains(got, "route-secret") || strings.Contains(got, "#") {
			t.Fatalf("fragment not removed: %s", got)
		}
	}
	for _, param := range []string{"session", "jwt", "client_secret"} {
		got := sanitizePocSourceURL("https://example.invalid/?"+param+"=extra-secret", true)
		if strings.Contains(got, "extra-secret") {
			t.Fatalf("%s not redacted: %s", param, got)
		}
	}
	multiSpace := "POST  /p?access_token=spaces-secret HTTP/1.1\r\nproxy-authorization: Bearer proxy-secret\r\n"
	redactedHead := redactTrafficHead(multiSpace)
	for _, secret := range []string{"spaces-secret", "proxy-secret"} {
		if strings.Contains(redactedHead, secret) {
			t.Fatalf("request head leaked %q: %s", secret, redactedHead)
		}
	}
	if !strings.Contains(redactedHead, "POST ") || !strings.Contains(redactedHead, "HTTP/1.1") || !strings.Contains(redactedHead, "proxy-authorization: [REDACTED]") {
		t.Fatalf("multi-space request line or proxy header malformed: %q", redactedHead)
	}

	// A linked artifacts root must not become the trusted base even when its
	// resolved target is another valid task directory.
	linkRoot := filepath.Join(dataDir, "tasks", "1", "linked-artifacts")
	if err := os.Symlink(filepath.Join(dataDir, "tasks", "2", "artifacts"), linkRoot); err == nil {
		linkedStorage := "tasks/1/linked-artifacts/ok.py"
		if _, err := safePocArtifactSource(dataDir, "1", linkedStorage); err == nil {
			t.Fatal("symlinked artifacts root accepted")
		}
	}

	// Ordinary nested directories are allowed, but an intermediate link is not.
	nestedDir := filepath.Join(dataDir, "tasks", "1", "artifacts", "sub", "ordinary")
	if err := os.MkdirAll(nestedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	nestedFile := filepath.Join(nestedDir, "nested.py")
	if err := os.WriteFile(nestedFile, []byte("nested"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := safePocArtifactSource(dataDir, "1", "tasks/1/artifacts/sub/ordinary/nested.py"); err != nil {
		t.Fatalf("ordinary nested artifact rejected: %v", err)
	}
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	nestedLink := filepath.Join(dataDir, "tasks", "1", "artifacts", "sub", "linked")
	if err := os.Symlink(outsideDir, nestedLink); err == nil {
		outsideNested := filepath.Join(outsideDir, "nested-secret.py")
		if err := os.WriteFile(outsideNested, []byte("outside"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := safePocArtifactSource(dataDir, "1", "tasks/1/artifacts/sub/linked/nested-secret.py"); err == nil {
			t.Fatal("intermediate symlink in nested artifact path accepted")
		}
	}
}

func errorsIsPocMissing(err error) bool {
	return errors.Is(err, errPocArtifactMissing)
}

func taskExpIDForTest(t *testing.T, s *Server, taskID int64) int64 {
	t.Helper()
	task, err := s.m.pg.GetTask(taskID)
	if err != nil || task == nil {
		t.Fatalf("get task %d: %v", taskID, err)
	}
	return task.ExplorationID
}

func writeArtifactFile(t *testing.T, dataDir string, taskID int64, name, content string) {
	t.Helper()
	dir := filepath.Join(dataDir, "tasks", fmt.Sprint(taskID), "artifacts")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func insertPocArtifact(t *testing.T, s *Server, taskID, findingID int64, name, storage, kind string) {
	t.Helper()
	a := &db.TaskArtifact{
		TaskID: fmt.Sprint(taskID), FindingID: findingID, Name: name, Kind: kind,
		Mime: "text/plain", SizeBytes: 1, Storage: storage,
	}
	if err := s.m.pg.InsertTaskArtifact(t.Context(), a); err != nil {
		t.Fatal(err)
	}
}

func readZipTestEntries(t *testing.T, raw []byte) map[string][]byte {
	t.Helper()
	archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, entry := range archive.File {
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		closeErr := r.Close()
		if err != nil || closeErr != nil {
			t.Fatalf("read %s: %v close=%v", entry.Name, err, closeErr)
		}
		out[entry.Name] = data
	}
	return out
}
