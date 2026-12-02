package server

// 任务附件样本自动入库。
//
// 用户在“新建任务”对话框里上传的样本（APK/ELF/PE/JAR 等）走的是对话暂存区：
// 文件落在 <data>/drafts/<uuid>/uploads/，前端只把绝对路径拼进任务描述。
// 此前后端不解析这些路径，样本永远不会进入 reverse_samples，v0.1.38 的
// APK 深度静态 triage（dex 字符串、签名块、Manifest）也就不会触发，agent
// 只能自己 Bash 解包，最后以 0 漏洞收尾（2026-12-01 线上实例实测）。
//
// 这里在任务启动前把描述里引用的暂存样本复制进 tasks/<id>/reverse 并登记、
// 后台跑静态分析，让“上传文件建任务”这条常用路径自动接上逆向管线。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/just805/pangu/db"
)

// 描述里的附件路径形如：
//   - /app/data/drafts/ce7da664-.../uploads/dmzfru4cg.apk（54.4 MB）
//
// 只匹配已知样本后缀；允许 Windows 盘符是为了单测能在 Windows 上跑。
var attachmentPathRe = regexp.MustCompile(`(?i)([a-z]:)?(/[^\s"'<>|()（）]+\.(apk|ipa|jar|zip|asar|exe|dll|so|elf|bin|dex|wasm))`)

// 自动导入只读取暂存目录，避免把任务描述变成任意路径读取入口。
const autoImportRoot = "drafts"

// 一次建任务最多自动导入的样本数，防止描述里塞满路径时成批复制大文件。
const autoImportMaxFiles = 8

// attachmentSamplePaths 从任务描述中提取可自动导入的样本路径：
// 必须存在、是普通文件、位于 dataDir/drafts/ 下、大小不超过上传上限。
func attachmentSamplePaths(dataDir, description string) []string {
	if dataDir == "" || description == "" {
		return nil
	}
	root, err := filepath.EvalSymlinks(dataDir)
	if err != nil {
		root = dataDir
	}
	root = filepath.Clean(root)
	seen := make(map[string]bool)
	var out []string
	for _, m := range attachmentPathRe.FindAllStringSubmatch(description, -1) {
		if len(out) >= autoImportMaxFiles {
			break
		}
		raw := m[1] + filepath.FromSlash(m[2])
		p, err := filepath.EvalSymlinks(raw)
		if err != nil {
			continue
		}
		p = filepath.Clean(p)
		if !filepath.IsAbs(p) {
			continue
		}
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
			continue
		}
		rel = filepath.ToSlash(rel)
		if !strings.HasPrefix(rel, autoImportRoot+"/") {
			continue
		}
		st, err := os.Stat(p)
		if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > maxReverseSampleBytes {
			continue
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// importAttachmentSamples 在任务启动前把描述引用的暂存样本登记为逆向样本。
// 失败只记日志：样本导入不能阻断任务创建。
func (s *Server) importAttachmentSamples(t *Task, description string) {
	if t == nil || reverseTaskID(t) <= 0 {
		return
	}
	paths := attachmentSamplePaths(s.m.dir, description)
	if len(paths) == 0 {
		return
	}
	dir := s.reverseSamplesDir(t.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Printf("[reverse] 任务 %s 自动导入样本失败（创建目录）：%v", t.ID, err)
		return
	}
	for _, src := range paths {
		name := sanitizeArtifactName(filepath.Base(src))
		sum, size, final, err := storeSampleCopy(dir, src)
		if err != nil {
			log.Printf("[reverse] 任务 %s 自动导入 %s 失败：%v", t.ID, name, err)
			continue
		}
		sample := &db.ReverseSample{
			TaskID:      reverseTaskID(t),
			Filename:    name,
			SHA256:      sum,
			SizeBytes:   size,
			Status:      "analyzing",
			StoragePath: final,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		inserted, err := s.m.pg.InsertReverseSample(ctx, sample)
		cancel()
		if err != nil {
			log.Printf("[reverse] 任务 %s 登记样本 %s 失败：%v", t.ID, name, err)
			continue
		}
		if !inserted {
			// 同任务同内容已登记（定时任务复用描述等），不重复分析。
			continue
		}
		log.Printf("[reverse] 任务 %s 自动导入附件样本 %s（%d MB），后台静态分析中", t.ID, name, size>>20)
		s.analyzeReverseSampleAsync(t.ID, sample.ID)
	}
}

// storeSampleCopy 把 src 复制进样本目录，以 SHA-256 命名（与上传路径一致）。
// 已存在同内容文件时直接复用，但仍返回其哈希与大小。
func storeSampleCopy(dir, src string) (string, int64, string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", 0, "", err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(dir, ".autorev-*")
	if err != nil {
		return "", 0, "", err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	_ = tmp.Chmod(0o600)
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), in)
	closeErr := tmp.Close()
	if err != nil {
		return "", 0, "", err
	}
	if closeErr != nil {
		return "", 0, "", closeErr
	}
	sum := hex.EncodeToString(h.Sum(nil))
	final := filepath.Join(dir, sum)
	if _, err := os.Stat(final); err == nil {
		return sum, n, final, nil
	}
	if err := os.Rename(tmpName, final); err != nil {
		// 并发导入同一文件时目标可能已被另一协程落盘。
		if _, statErr := os.Stat(final); statErr == nil {
			return sum, n, final, nil
		}
		return "", 0, "", err
	}
	cleanup = false
	return sum, n, final, nil
}
