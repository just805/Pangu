package server

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/just805/pangu/db"
)

const (
	defaultPocArtifactMaxCount = 100
	defaultPocArtifactMaxFile  = int64(100 << 20)
	defaultPocArtifactMaxTotal = int64(500 << 20)
)

type pocExportLimits struct {
	MaxArtifacts  int   `json:"max_artifacts"`
	MaxFileBytes  int64 `json:"max_file_bytes"`
	MaxTotalBytes int64 `json:"max_total_bytes"`
}

var errPocArtifactMissing = errors.New("poc artifact missing")

func defaultPocExportLimits() pocExportLimits {
	return pocExportLimits{
		MaxArtifacts:  defaultPocArtifactMaxCount,
		MaxFileBytes:  defaultPocArtifactMaxFile,
		MaxTotalBytes: defaultPocArtifactMaxTotal,
	}
}

type findingPocManifest struct {
	SchemaVersion   int                          `json:"schema_version"`
	FindingID       int64                        `json:"finding_id"`
	GeneratedAt     time.Time                    `json:"generated_at"`
	RedactHeaders   bool                         `json:"redact_headers"`
	MarkdownFile    string                       `json:"markdown_file"`
	EvidenceFile    string                       `json:"evidence_file"`
	EvidenceBytes   int                          `json:"evidence_bytes"`
	EvidencePresent bool                         `json:"evidence_present"`
	ReportFile      string                       `json:"report_file"`
	ReportBytes     int                          `json:"report_bytes"`
	ReportPresent   bool                         `json:"report_present"`
	TrafficCount    int                          `json:"traffic_count"`
	Limits          pocExportLimits              `json:"limits"`
	Artifacts       []findingPocArtifactManifest `json:"artifacts"`
	Notes           []string                     `json:"notes,omitempty"`
}

type findingPocArtifactManifest struct {
	ID                int64  `json:"id"`
	Name              string `json:"name"`
	Kind              string `json:"kind,omitempty"`
	MIME              string `json:"mime,omitempty"`
	StoredSize        int64  `json:"stored_size_bytes,omitempty"`
	SHA256            string `json:"sha256,omitempty"`
	Note              string `json:"note,omitempty"`
	SourceURL         string `json:"source_url,omitempty"`
	SourceURLRedacted bool   `json:"source_url_redacted,omitempty"`
	SourceKind        string `json:"source_kind,omitempty"` // task_artifact | referenced_python | referenced_requirements
	Reference         string `json:"reference,omitempty"`
	Status            string `json:"status"` // included | skipped
	Path              string `json:"path,omitempty"`
	ActualBytes       int64  `json:"actual_size_bytes,omitempty"`
	ActualSHA256      string `json:"actual_sha256,omitempty"`
	ReasonCode        string `json:"reason_code,omitempty"`
	Reason            string `json:"reason,omitempty"`
}

// writeFindingPocZip writes the complete single-finding package. The existing
// Markdown/traffic layout is reused; raw evidence/report and artifacts make the
// PoC independently usable without opening the platform.
func (s *Server) writeFindingPocZip(out io.Writer, f *db.DBFinding, stage string, now time.Time, redact bool, limits pocExportLimits) error {
	if f == nil {
		return errors.New("finding is required")
	}
	if limits.MaxArtifacts <= 0 {
		limits.MaxArtifacts = defaultPocArtifactMaxCount
	}
	if limits.MaxFileBytes <= 0 {
		limits.MaxFileBytes = defaultPocArtifactMaxFile
	}
	if limits.MaxTotalBytes <= 0 {
		limits.MaxTotalBytes = defaultPocArtifactMaxTotal
	}
	zw := zip.NewWriter(out)
	manifest := findingPocManifest{
		SchemaVersion:   1,
		FindingID:       f.ID,
		GeneratedAt:     now,
		RedactHeaders:   redact,
		MarkdownFile:    "finding.md",
		EvidenceFile:    "evidence.txt",
		EvidenceBytes:   len(f.Evidence),
		EvidencePresent: strings.TrimSpace(f.Evidence) != "",
		ReportFile:      "report.md",
		ReportBytes:     len(f.Report),
		ReportPresent:   strings.TrimSpace(f.Report) != "",
		TrafficCount:    len(f.TrafficBindings),
		Limits:          limits,
		Artifacts:       []findingPocArtifactManifest{},
	}
	if f.TaskID == nil || *f.TaskID <= 0 {
		manifest.Notes = append(manifest.Notes, "finding 无关联任务，未收集任务附件；evidence、report 与已保留流量仍完整导出。")
	}
	retests, _ := s.m.pg.ListFindingRetests(f.ID)
	if err := writeFindingZipEntry(zw, f, manifest.MarkdownFile, stage, now, redact, map[int64][]*db.FindingRetest{f.ID: retests}); err != nil {
		_ = zw.Close()
		return err
	}
	if err := writePocZipText(zw, manifest.EvidenceFile, f.Evidence); err != nil {
		_ = zw.Close()
		return err
	}
	if err := writePocZipText(zw, manifest.ReportFile, f.Report); err != nil {
		_ = zw.Close()
		return err
	}
	artifacts, err := s.collectFindingPocArtifacts(f, stage, zw, redact, limits)
	if err != nil {
		_ = zw.Close()
		return err
	}
	var totalArtifactBytes int64
	for _, a := range artifacts {
		if a.Status == "included" {
			totalArtifactBytes += a.ActualBytes
		}
	}
	artifacts, _, err = s.collectReferencedPythonScripts(f, stage, zw, artifacts, totalArtifactBytes, limits)
	if err != nil {
		_ = zw.Close()
		return err
	}
	manifest.Artifacts = artifacts
	if len(f.TrafficBindings) == 0 {
		manifest.Notes = append(manifest.Notes, "该 finding 没有已绑定的 HTTP 流量证据。")
	}
	mw, err := zw.Create("manifest.json")
	if err != nil {
		_ = zw.Close()
		return err
	}
	enc := json.NewEncoder(mw)
	enc.SetIndent("", "  ")
	if err := enc.Encode(manifest); err != nil {
		_ = zw.Close()
		return err
	}
	return zw.Close()
}

func writePocZipText(zw *zip.Writer, name, content string) error {
	w, err := zw.Create(name)
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, content)
	return err
}

func (s *Server) collectFindingPocArtifacts(f *db.DBFinding, stage string, zw *zip.Writer, redact bool, limits pocExportLimits) ([]findingPocArtifactManifest, error) {
	entries := []findingPocArtifactManifest{}
	if f.TaskID == nil || *f.TaskID <= 0 {
		return entries, nil
	}
	taskID := fmt.Sprintf("%d", *f.TaskID)
	list, err := s.m.pg.ListTaskArtifacts(taskID)
	if err != nil {
		return nil, fmt.Errorf("读取任务附件清单失败: %w", err)
	}
	var total int64
	eligibleIndex := 0
	for _, a := range list {
		if a.FindingID != f.ID {
			continue // 最小归属边界：不带任务级或其它 finding 的材料。
		}
		eligibleIndex++
		entry := findingPocArtifactManifest{
			ID: a.ID, Name: a.Name, Kind: a.Kind, MIME: a.Mime, SourceKind: "task_artifact",
			StoredSize: a.SizeBytes, SHA256: a.SHA256, Note: a.Note,
			SourceURL: sanitizePocSourceURL(a.SourceURL, redact), SourceURLRedacted: redact, Status: "skipped",
		}
		if eligibleIndex > limits.MaxArtifacts {
			entry.ReasonCode = "count_limit"
			entry.Reason = fmt.Sprintf("超过单次最多 %d 个关联附件的限制", limits.MaxArtifacts)
			entries = append(entries, entry)
			continue
		}
		if total >= limits.MaxTotalBytes {
			entry.ReasonCode = "total_size_limit"
			entry.Reason = fmt.Sprintf("附件总大小已达到 %d 字节上限", limits.MaxTotalBytes)
			entries = append(entries, entry)
			continue
		}
		source, err := safePocArtifactSource(s.m.dir, taskID, a.Storage)
		if err != nil {
			if errors.Is(err, errPocArtifactMissing) {
				entry.ReasonCode = "missing_or_unreadable"
			} else {
				entry.ReasonCode = "unsafe_storage_path"
			}
			entry.Reason = err.Error()
			entries = append(entries, entry)
			continue
		}
		src, err := os.Open(source)
		if err != nil {
			entry.ReasonCode = "missing_or_unreadable"
			entry.Reason = "附件文件不存在或不可读"
			entries = append(entries, entry)
			continue
		}
		info, statErr := src.Stat()
		if statErr != nil || !info.Mode().IsRegular() {
			_ = src.Close()
			entry.ReasonCode = "not_regular_file"
			entry.Reason = "附件不是普通文件或状态不可读"
			entries = append(entries, entry)
			continue
		}
		tmp, err := os.CreateTemp(stage, "poc-artifact-*")
		if err != nil {
			_ = src.Close()
			return nil, fmt.Errorf("创建附件导出临时文件失败: %w", err)
		}
		tmpName := tmp.Name()
		hasher := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(src, limits.MaxFileBytes+1))
		_ = src.Close()
		_ = tmp.Close()
		if copyErr != nil {
			_ = os.Remove(tmpName)
			entry.ReasonCode = "read_error"
			entry.Reason = "附件读取失败，未写入不完整内容"
			entries = append(entries, entry)
			continue
		}
		if n > limits.MaxFileBytes {
			_ = os.Remove(tmpName)
			entry.ReasonCode = "file_size_limit"
			entry.Reason = fmt.Sprintf("实际大小超过单文件 %d 字节上限", limits.MaxFileBytes)
			entries = append(entries, entry)
			continue
		}
		if total+n > limits.MaxTotalBytes {
			_ = os.Remove(tmpName)
			entry.ReasonCode = "total_size_limit"
			entry.Reason = fmt.Sprintf("加入该文件将超过附件总计 %d 字节上限", limits.MaxTotalBytes)
			entries = append(entries, entry)
			continue
		}
		safeName := sanitizePocZipArtifactName(a.Name)
		zipName := fmt.Sprintf("artifacts/%d-%s", a.ID, safeName)
		if err := copyTempFileToZip(zw, zipName, tmpName); err != nil {
			_ = os.Remove(tmpName)
			return nil, err
		}
		_ = os.Remove(tmpName)
		total += n
		entry.Status = "included"
		entry.Path = zipName
		entry.ActualBytes = n
		entry.ActualSHA256 = hex.EncodeToString(hasher.Sum(nil))
		entries = append(entries, entry)
	}
	return entries, nil
}

func copyTempFileToZip(zw *zip.Writer, zipName, tmpName string) error {
	f, err := os.Open(tmpName)
	if err != nil {
		return err
	}
	defer f.Close()
	w, err := zw.Create(zipName)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, f)
	return err
}

// safePocArtifactSource resolves storage relative to dataDir and requires it
// to stay inside the current task's artifacts directory. Both lexical and
// evaluated-real paths are checked so DB tampering and symlink escapes cannot
// expose another task's files. The returned path is never exposed in errors.
func safePocArtifactSource(dataDir, taskID, storage string) (string, error) {
	storage = strings.TrimSpace(storage)
	if storage == "" || filepath.IsAbs(storage) || hasWindowsVolumeOrUNC(storage) {
		return "", errors.New("附件存储路径无效或为绝对路径")
	}
	dataAbs, err := filepath.Abs(dataDir)
	if err != nil {
		return "", errors.New("数据目录不可解析")
	}
	artifactRoot := filepath.Join(dataAbs, "tasks", taskID, "artifacts")
	clean := filepath.Clean(storage)
	candidate := filepath.Join(dataAbs, clean)
	rel, err := filepath.Rel(artifactRoot, candidate)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", errors.New("附件不属于当前任务的 artifacts 目录")
	}
	// Never resolve the root itself: if tasks/<id>/artifacts is a link to
	// another task or outside the data directory, using its resolved form as
	// the comparison base would authenticate the drift as the expected root.
	if err := checkPocArtifactRoots(dataAbs, taskID); err != nil {
		return "", err
	}
	dirChain := []string{artifactRoot}
	if relDir, relErr := filepath.Rel(artifactRoot, filepath.Dir(candidate)); relErr == nil && relDir != "." {
		current := artifactRoot
		for _, part := range strings.Split(filepath.ToSlash(relDir), "/") {
			if part == "" || part == "." {
				continue
			}
			current = filepath.Join(current, part)
			dirChain = append(dirChain, current)
		}
	}
	for _, dir := range dirChain {
		info, statErr := os.Lstat(dir)
		if statErr != nil {
			if os.IsNotExist(statErr) {
				return "", fmt.Errorf("%w: 当前任务附件目录不可读", errPocArtifactMissing)
			}
			return "", errors.New("当前任务附件目录不可读")
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("附件目录包含符号链接或 junction，已拒绝导出")
		}
		if !info.IsDir() {
			return "", errors.New("附件路径的父级不是目录")
		}
	}
	info, err := os.Lstat(candidate)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("%w: 文件不存在或不可读", errPocArtifactMissing)
		}
		return "", errors.New("附件文件不可读")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("附件文件是符号链接，已拒绝导出")
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("附件不是普通文件")
	}
	return candidate, nil
}

var pocSensitiveURLParams = map[string]bool{
	"token": true, "access_token": true, "refresh_token": true,
	"api_key": true, "apikey": true, "key": true, "secret": true,
	"client_secret": true, "password": true, "passwd": true,
	"auth": true, "authorization": true, "cookie": true,
	"session": true, "sessionid": true, "jwt": true,
}

func redactPocURLValues(u *url.URL) {
	u.User = nil // userinfo 整体移除，避免用户名/密码形式的凭据残留。
	// Fragments commonly contain SPA routes and nested query strings whose
	// parameter boundaries are not URL-standard. Remove the whole fragment
	// rather than guessing which part may carry credentials.
	u.Fragment = ""
	u.RawFragment = ""
	if u.RawQuery == "" {
		return
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		u.RawQuery = "[REDACTED]"
		return
	}
	for key := range query {
		if pocSensitiveURLParams[strings.ToLower(key)] {
			query.Set(key, "[REDACTED]")
		}
	}
	u.RawQuery = query.Encode()
}

func checkPocArtifactRoots(dataDir, taskID string) error {
	for _, dir := range []string{filepath.Join(dataDir, "tasks"), filepath.Join(dataDir, "tasks", taskID)} {
		info, err := os.Lstat(dir)
		if err != nil {
			if os.IsNotExist(err) {
				return fmt.Errorf("%w: 当前任务目录不可读", errPocArtifactMissing)
			}
			return errors.New("当前任务目录不可读")
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("任务根目录是链接或非目录，已拒绝导出")
		}
	}
	return nil
}

func sanitizePocSourceURL(raw string, redact bool) string {
	raw = strings.TrimSpace(raw)
	if !redact || raw == "" {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || (u.IsAbs() && u.Host == "") || (u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https") {
		return "[REDACTED_URL]"
	}
	redactPocURLValues(u)
	return u.String()
}

func hasWindowsVolumeOrUNC(p string) bool {
	if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//") {
		return true
	}
	return len(p) >= 2 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':'
}

func sanitizePocZipArtifactName(name string) string {
	name = strings.ReplaceAll(name, `\`, "/")
	name = path.Base(name)
	name = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || strings.ContainsRune(`<>:"|?*`, r) {
			return '_'
		}
		return r
	}, name)
	name = strings.TrimSpace(strings.Trim(name, "."))
	if name == "" || name == "/" || name == "." || name == ".." {
		name = "artifact"
	}
	// Windows reserves these basenames regardless of extension.
	base := name
	if dot := strings.LastIndexByte(base, '.'); dot >= 0 {
		base = base[:dot]
	}
	switch strings.ToUpper(base) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		name = "_" + name
	}
	if utf8.RuneCountInString(name) > 100 {
		runes := []rune(name)
		ext := path.Ext(name)
		if ext != "" && utf8.RuneCountInString(ext) < 20 {
			name = string(runes[:100-utf8.RuneCountInString(ext)]) + ext
		} else {
			name = string(runes[:100])
		}
	}
	return name
}

func (s *Server) buildFindingPocZip(zipPath string, f *db.DBFinding, stage string, now time.Time, redact bool, limits pocExportLimits) error {
	file, err := os.OpenFile(zipPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	writeErr := s.writeFindingPocZip(file, f, stage, now, redact, limits)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	archive, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer archive.Close()
	for _, entry := range archive.File {
		r, err := entry.Open()
		if err != nil {
			return err
		}
		_, readErr := io.Copy(io.Discard, r)
		if err := errors.Join(readErr, r.Close()); err != nil {
			return err
		}
	}
	return nil
}
