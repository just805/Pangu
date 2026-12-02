package server

// 任务附件自动入库的路径筛选单测：只接受 data 目录 drafts/ 下、已知后缀、
// 真实存在的普通文件；描述里的其它绝对路径一律忽略。

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAttachmentSamplePaths(t *testing.T) {
	dataDir := t.TempDir()
	uploads := filepath.Join(dataDir, "drafts", "u1", "uploads")
	if err := os.MkdirAll(uploads, 0o755); err != nil {
		t.Fatal(err)
	}
	apk := filepath.Join(uploads, "sample.apk")
	if err := os.WriteFile(apk, []byte("dex"), 0o644); err != nil {
		t.Fatal(err)
	}
	txt := filepath.Join(uploads, "notes.txt")
	if err := os.WriteFile(txt, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	taskFile := filepath.Join(dataDir, "tasks", "1", "old.apk")
	if err := os.MkdirAll(filepath.Dir(taskFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(taskFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	outsideDir := t.TempDir()
	outside := filepath.Join(outsideDir, "evil.apk")
	if err := os.WriteFile(outside, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(uploads, "missing.apk")

	desc := "逆向 APK\n- " + filepath.ToSlash(apk) + "（4 B）\n- " + filepath.ToSlash(apk) + "\n" +
		"- " + filepath.ToSlash(outside) + "\n" +
		"- " + filepath.ToSlash(taskFile) + "\n" +
		"- " + filepath.ToSlash(txt) + "\n" +
		"- " + filepath.ToSlash(missing) + "\n"

	got := attachmentSamplePaths(dataDir, desc)
	if len(got) != 1 || got[0] != apk {
		t.Fatalf("got %v, want [%s]", got, apk)
	}
	if got := attachmentSamplePaths(dataDir, ""); len(got) != 0 {
		t.Fatalf("空描述不应导入：%v", got)
	}
}
