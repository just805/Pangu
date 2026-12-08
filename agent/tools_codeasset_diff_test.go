package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// git ref 校验：拒绝空、前导 -、空格与 shell 元字符，防止选项注入。
func TestValidGitRef(t *testing.T) {
	ok := []string{"main", "HEAD", "v1.2.0", "abc123", "release/1.0", "feature-x", "HEAD~2", "HEAD^"}
	for _, s := range ok {
		if !validGitRef(s) {
			t.Errorf("应接受 ref %q", s)
		}
	}
	bad := []string{"", "-rf", "--output=x", "a b", "a;rm", "a|b", "a&b", "$(x)", "a\nb"}
	for _, s := range bad {
		if validGitRef(s) {
			t.Errorf("应拒绝 ref %q", s)
		}
	}
}

// git diff --name-only 输出解析：去空行、去重、按上限截断。
func TestParseGitDiffNameOnly(t *testing.T) {
	out := []byte("a.go\n\nb/c.go\n a.go \nd.go\n")
	got := parseGitDiffNameOnly(out, 10)
	want := []string{"a.go", "b/c.go", "d.go"}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
	if n := len(parseGitDiffNameOnly([]byte("a\nb\nc\n"), 2)); n != 2 {
		t.Fatalf("上限截断失败，got %d want 2", n)
	}
}

// 扫描基线：gitHead 返回的 commit 应等于 rev-parse HEAD，且通过 ref 校验。
func TestGitHead(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git 不可用")
	}
	dir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-q", "-m", "init")
	want := runGit("rev-parse", "HEAD")

	got, err := gitHead(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if got != want || !validGitRef(got) {
		t.Fatalf("gitHead=%q want=%q valid=%v", got, want, validGitRef(got))
	}
}
func TestGitDiffFiles(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git 不可用")
	}
	dir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-q", "-m", "init")
	base := runGit("rev-parse", "HEAD")

	if err := os.WriteFile(filepath.Join(dir, "b.go"), []byte("package b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-q", "-m", "second")

	files, err := gitDiffFiles(context.Background(), dir, base, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0] != "b.go" {
		t.Fatalf("变更文件应为 [b.go]，实际 %v", files)
	}
}
