package server

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/just805/pangu/db"
)

var (
	// Match path-like tokens ending in .py. Quotes/backticks may contain spaces;
	// the final token extraction below keeps only the path portion after a
	// command such as "python /tmp/exploit.py".
	pocPythonPathRE = regexp.MustCompile(`(?i)(?:[^\s"'` + "`" + `<>()（）【】\[\]，,；;]{1,500}?\.py)`)
	pocQuotedPathRE = regexp.MustCompile(`(?s)(?:"([^"\r\n]{1,800})"|` + "`([^`\r\n]{1,800})`" + `|'([^'\r\n]{1,800})')`)
)

type pocScriptReference struct {
	Reference string
	Remote    bool
}

type pocResolvedScript struct {
	Path      string
	RelPath   string
	Reference string
}

// collectReferencedPythonScripts adds only Python files explicitly named in
// evidence/report. It deliberately does not scan intent directories for all
// .py files. A bare filename is resolved only when it has exactly one match.
func (s *Server) collectReferencedPythonScripts(
	f *db.DBFinding,
	stage string,
	zw *zip.Writer,
	entries []findingPocArtifactManifest,
	usedBytes int64,
	limits pocExportLimits,
) ([]findingPocArtifactManifest, int64, error) {
	if f.TaskID == nil || *f.TaskID <= 0 {
		return entries, usedBytes, nil
	}
	taskID := fmt.Sprintf("%d", *f.TaskID)
	root := filepath.Join(s.m.dir, "tasks", taskID)
	refs := extractPocPythonReferences(f.Evidence + "\n" + f.Report)
	knownHashes := map[string]bool{}
	existingZipPaths := map[string]bool{}
	for _, a := range entries {
		if a.Status == "included" {
			if a.ActualSHA256 != "" {
				knownHashes[a.ActualSHA256] = true
			}
			if a.Path != "" {
				existingZipPaths[a.Path] = true
			}
		}
	}
	handledRequirements := map[string]bool{}
	processed := 0
	for _, ref := range refs {
		if processed >= limits.MaxArtifacts {
			entries = append(entries, skippedPocScriptEntry(ref, "count_limit",
				fmt.Sprintf("引用文件数量超过单次 %d 个上限", limits.MaxArtifacts)))
			continue
		}
		processed++
		if ref.Remote {
			entries = append(entries, skippedPocScriptEntry(ref, "remote_reference", "远程脚本不自动下载；请使用已登记附件或本地任务路径"))
			continue
		}
		resolved, reason := resolvePocPythonReference(s.m.dir, taskID, root, ref.Reference)
		if reason != "" {
			entries = append(entries, skippedPocScriptEntry(ref, reason, pocReferenceReason(reason)))
			continue
		}
		scriptEntry, n, hash, tmpName, err := stagePocTaskFile(resolved.Path, stage, limits.MaxFileBytes)
		if err != nil {
			entries = append(entries, skippedPocScriptEntry(ref, scriptReasonCode(err), err.Error()))
			continue
		}
		if n < 0 {
			entries = append(entries, skippedPocScriptEntry(ref, "file_size_limit",
				fmt.Sprintf("实际大小超过单文件 %d 字节上限", limits.MaxFileBytes)))
			continue
		}
		if usedBytes+n > limits.MaxTotalBytes {
			_ = os.Remove(tmpName)
			entries = append(entries, skippedPocScriptEntry(ref, "total_size_limit",
				fmt.Sprintf("加入该文件将超过附件总计 %d 字节上限", limits.MaxTotalBytes)))
			continue
		}
		zipName, zipErr := pocScriptZipPath(root, resolved.Path)
		if zipErr != nil {
			_ = os.Remove(tmpName)
			entries = append(entries, skippedPocScriptEntry(ref, "unsafe_task_path", zipErr.Error()))
			continue
		}
		duplicate := knownHashes[hash] || existingZipPaths[zipName]
		if duplicate {
			_ = os.Remove(tmpName)
			scriptEntry.Status = "skipped"
			scriptEntry.ReasonCode = "duplicate_content"
			scriptEntry.Reason = "相同脚本或目标路径已入包，未重复写入"
			scriptEntry.ActualBytes = n
			scriptEntry.ActualSHA256 = hash
			scriptEntry.SourceKind = "referenced_python"
			scriptEntry.Reference = ref.Reference
			scriptEntry.Path = zipName
			entries = append(entries, scriptEntry)
		} else {
			if err := copyTempFileToZip(zw, zipName, tmpName); err != nil {
				_ = os.Remove(tmpName)
				return nil, usedBytes, err
			}
			_ = os.Remove(tmpName)
			usedBytes += n
			knownHashes[hash] = true
			existingZipPaths[zipName] = true
			scriptEntry.Status = "included"
			scriptEntry.Path = zipName
			scriptEntry.ActualBytes = n
			scriptEntry.ActualSHA256 = hash
			scriptEntry.SourceKind = "referenced_python"
			scriptEntry.Reference = ref.Reference
			entries = append(entries, scriptEntry)
		}

		// requirements.txt is considered even when the script itself was already
		// present as a task artifact. Dedup by ZIP path, never by content: equal
		// requirement files in different directories must both remain available.
		reqDir := filepath.Dir(resolved.Path)
		if handledRequirements[reqDir] {
			continue
		}
		handledRequirements[reqDir] = true
		reqPath := filepath.Join(reqDir, "requirements.txt")
		reqRel := filepath.Join(filepath.Dir(resolved.RelPath), "requirements.txt")
		reqRef := filepath.ToSlash(reqRel)
		if err := checkPocTaskPath(root, reqPath); err != nil {
			continue
		}
		if info, statErr := os.Stat(reqPath); statErr != nil || !info.Mode().IsRegular() {
			continue
		}
		reqZip, pathErr := pocScriptZipPath(root, reqPath)
		if pathErr != nil || existingZipPaths[reqZip] {
			continue
		}
		reqEntry, rn, reqHash, reqTmp, reqErr := stagePocTaskFile(reqPath, stage, limits.MaxFileBytes)
		if reqErr != nil || rn < 0 {
			if reqTmp != "" {
				_ = os.Remove(reqTmp)
			}
			reqEntry = skippedPocScriptEntry(pocScriptReference{Reference: reqRef}, "requirements_unreadable", "requirements.txt 不存在、不可读或超过单文件限制")
			entries = append(entries, reqEntry)
			continue
		}
		if usedBytes+rn > limits.MaxTotalBytes {
			_ = os.Remove(reqTmp)
			reqEntry = skippedPocScriptEntry(pocScriptReference{Reference: reqRef}, "total_size_limit", "requirements.txt 超过剩余总大小限额")
			entries = append(entries, reqEntry)
			continue
		}
		if err := copyTempFileToZip(zw, reqZip, reqTmp); err != nil {
			_ = os.Remove(reqTmp)
			return nil, usedBytes, err
		}
		_ = os.Remove(reqTmp)
		usedBytes += rn
		existingZipPaths[reqZip] = true
		reqEntry.Status = "included"
		reqEntry.Path = reqZip
		reqEntry.ActualBytes = rn
		reqEntry.ActualSHA256 = reqHash
		reqEntry.SourceKind = "referenced_requirements"
		reqEntry.Reference = reqRef
		entries = append(entries, reqEntry)
	}
	return entries, usedBytes, nil
}

func skippedPocScriptEntry(ref pocScriptReference, code, reason string) findingPocArtifactManifest {
	return findingPocArtifactManifest{
		Name:   filepath.Base(strings.ReplaceAll(ref.Reference, "\\", "/")),
		Status: "skipped", SourceKind: "referenced_python", Reference: ref.Reference,
		ReasonCode: code, Reason: reason,
	}
}

func extractPocPythonReferences(text string) []pocScriptReference {
	seen := map[string]bool{}
	out := []pocScriptReference{}
	add := func(raw string) {
		raw = strings.TrimSpace(strings.Trim(raw, " \t\r\n\"'`"))
		raw = strings.TrimRight(raw, ".,;:!)]}）】》")
		if eq := strings.LastIndex(raw, "="); eq >= 0 && eq < len(raw)-1 {
			candidate := strings.TrimSpace(raw[eq+1:])
			if strings.HasSuffix(strings.ToLower(candidate), ".py") {
				raw = candidate
			}
		}
		raw = strings.TrimLeft(raw, ":：")
		if cut := strings.IndexAny(raw, ":："); cut >= 0 && cut < len(raw)-1 && !hasWindowsVolumeOrUNC(raw) && !strings.Contains(raw, "://") {
			candidate := strings.TrimSpace(raw[cut+1:])
			if strings.HasSuffix(strings.ToLower(candidate), ".py") {
				raw = candidate
			}
		}
		raw = strings.Trim(raw, " \t\r\n\"'`")
		if raw == "" || !strings.HasSuffix(strings.ToLower(raw), ".py") || seen[raw] {
			return
		}
		seen[raw] = true
		remote := strings.Contains(raw, "://") || strings.HasPrefix(strings.ToLower(raw), "http:") || strings.HasPrefix(strings.ToLower(raw), "https:")
		out = append(out, pocScriptReference{Reference: raw, Remote: remote})
	}
	for _, match := range pocQuotedPathRE.FindAllStringSubmatch(text, -1) {
		candidate := ""
		for i := 1; i < len(match); i++ {
			if match[i] != "" {
				candidate = match[i]
				break
			}
		}
		if strings.Contains(strings.ToLower(candidate), ".py") {
			// A quoted command may contain flags before the path. Use the last
			// path-like token ending in .py rather than the whole command.
			tokens := pocPythonPathRE.FindAllString(candidate, -1)
			if len(tokens) > 0 {
				add(tokens[len(tokens)-1])
			}
		}
	}
	for _, raw := range pocPythonPathRE.FindAllString(text, -1) {
		add(raw)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Reference < out[j].Reference })
	return out
}

func resolvePocPythonReference(dataDir, taskID, root, ref string) (pocResolvedScript, string) {
	if strings.Contains(ref, "://") {
		return pocResolvedScript{}, "remote_reference"
	}
	normalized := strings.ReplaceAll(ref, "/", string(filepath.Separator))
	normalized = strings.ReplaceAll(normalized, `\`, string(filepath.Separator))
	if strings.HasPrefix(ref, `\\`) || strings.HasPrefix(ref, "//") {
		return pocResolvedScript{}, "outside_task"
	}
	if filepath.IsAbs(normalized) || hasWindowsVolumeOrUNC(ref) {
		clean := filepath.Clean(normalized)
		rel, relErr := filepath.Rel(root, clean)
		if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return pocResolvedScript{}, "outside_task"
		}
		if err := checkPocTaskPath(root, clean); err != nil {
			return pocResolvedScript{}, "unsafe_task_path"
		}
		if info, err := os.Stat(clean); err == nil && info.Mode().IsRegular() {
			return pocResolvedScript{Path: clean, RelPath: rel, Reference: ref}, ""
		}
		return pocResolvedScript{}, "missing_reference"
	}
	candidates := []string{}
	clean := filepath.Clean(normalized)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return pocResolvedScript{}, "outside_task"
	}
	// Evidence sometimes includes tasks/<id>/... relative to the data dir.
	if strings.HasPrefix(clean, filepath.Join("tasks", taskID)+string(filepath.Separator)) {
		candidates = append(candidates, filepath.Join(dataDir, clean))
	}
	candidates = append(candidates, filepath.Join(root, clean))
	for _, candidate := range candidates {
		info, err := os.Stat(candidate)
		if err == nil && info.Mode().IsRegular() {
			rel, err := filepath.Rel(root, candidate)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return pocResolvedScript{}, "outside_task"
			}
			if err := checkPocTaskPath(root, candidate); err != nil {
				return pocResolvedScript{}, "unsafe_task_path"
			}
			return pocResolvedScript{Path: candidate, RelPath: rel, Reference: ref}, ""
		}
	}
	// Bare filename: search only for that exact name, never collect other .py.
	if filepath.Base(clean) == clean {
		var matches []string
		_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if entry.IsDir() {
				if entry.Type()&os.ModeSymlink != 0 {
					return filepath.SkipDir
				}
				return nil
			}
			if entry.Type()&os.ModeSymlink == 0 && entry.Name() == clean {
				matches = append(matches, path)
			}
			return nil
		})
		if len(matches) > 1 {
			return pocResolvedScript{}, "ambiguous_reference"
		}
		if len(matches) == 1 {
			if err := checkPocTaskPath(root, matches[0]); err != nil {
				return pocResolvedScript{}, "unsafe_task_path"
			}
			rel, _ := filepath.Rel(root, matches[0])
			return pocResolvedScript{Path: matches[0], RelPath: rel, Reference: ref}, ""
		}
	}
	if strings.ContainsAny(ref, `/\`) {
		return pocResolvedScript{}, "missing_reference"
	}
	return pocResolvedScript{}, "missing_or_ambiguous"
}

func checkPocTaskPath(root, target string) error {
	dataRoot := filepath.Dir(filepath.Dir(root))
	taskID := filepath.Base(root)
	if err := checkPocArtifactRoots(dataRoot, taskID); err != nil {
		return err
	}
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return errors.New("引用路径超出当前任务目录")
	}
	current := root
	parts := strings.Split(filepath.ToSlash(filepath.Dir(rel)), "/")
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("引用路径包含链接或非目录组件")
		}
	}
	info, err := os.Lstat(target)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("引用文件不是普通文件")
	}
	return nil
}

func pocScriptZipPath(root, target string) (string, error) {
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("脚本路径超出任务目录")
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	for i, part := range parts {
		parts[i] = sanitizePocZipArtifactName(part)
	}
	return pathJoinZip(append([]string{"scripts"}, parts...)...), nil
}

func pathJoinZip(parts ...string) string { return strings.Join(parts, "/") }

func stagePocTaskFile(source, stage string, maxFile int64) (findingPocArtifactManifest, int64, string, string, error) {
	entry := findingPocArtifactManifest{Name: filepath.Base(source), Status: "skipped"}
	src, err := os.Open(source)
	if err != nil {
		return entry, 0, "", "", err
	}
	defer src.Close()
	tmp, err := os.CreateTemp(stage, "poc-script-*")
	if err != nil {
		return entry, 0, "", "", err
	}
	tmpName := tmp.Name()
	hasher := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(src, maxFile+1))
	_ = tmp.Close()
	if copyErr != nil {
		_ = os.Remove(tmpName)
		return entry, 0, "", "", copyErr
	}
	if n > maxFile {
		_ = os.Remove(tmpName)
		return entry, -1, "", "", nil
	}
	return entry, n, hex.EncodeToString(hasher.Sum(nil)), tmpName, nil
}

func scriptReasonCode(err error) string {
	if os.IsNotExist(err) {
		return "missing_reference"
	}
	return "unreadable_reference"
}

func pocReferenceReason(code string) string {
	switch code {
	case "ambiguous_reference":
		return "任务目录中存在多个同名脚本，无法唯一确定；请在 evidence 中写完整相对路径或登记为附件"
	case "outside_task":
		return "引用不是当前任务目录内的相对路径；未读取目录外文件"
	case "missing_reference":
		return "引用的脚本不存在或不可读"
	case "missing_or_ambiguous":
		return "未找到唯一的同名脚本"
	case "unsafe_task_path":
		return "引用路径包含符号链接或其它不安全组件"
	default:
		return code
	}
}
