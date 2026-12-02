package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/just805/pangu/db"
)

func TestSafeDecompilePath(t *testing.T) {
	root := t.TempDir()
	for _, bad := range []string{"../etc/passwd", "/etc/passwd", "..", "."} {
		if _, ok := safeDecompilePath(root, bad); ok {
			t.Fatalf("path %q should be rejected", bad)
		}
	}
	got, ok := safeDecompilePath(root, "src/Program.cs")
	if !ok || !strings.HasPrefix(got, root) {
		t.Fatalf("valid path rejected: %q ok=%v", got, ok)
	}
}

func TestDecompileEngineFor(t *testing.T) {
	cases := []struct {
		name string
		s    *db.ReverseSample
		want string
	}{
		{"dotnet", &db.ReverseSample{Kind: "pe", Metadata: json.RawMessage(`{"dotnet":true}`)}, "ilspy"},
		{"asar", &db.ReverseSample{Kind: "electron-asar", Metadata: json.RawMessage(`{}`)}, "asar"},
		{"apk", &db.ReverseSample{Kind: "apk", Metadata: json.RawMessage(`{}`)}, "jadx"},
		{"jar", &db.ReverseSample{Kind: "jar", Metadata: json.RawMessage(`{}`)}, "jadx"},
		{"native-pe", &db.ReverseSample{Kind: "pe", Metadata: json.RawMessage(`{}`)}, "ghidra"},
		{"native-elf", &db.ReverseSample{Kind: "elf", Metadata: json.RawMessage(`{}`)}, "ghidra"},
	}
	for _, c := range cases {
		got, err := decompileEngineFor(c.s, "auto")
		if err != nil || got != c.want {
			t.Fatalf("%s: engine=%q err=%v want %q", c.name, got, err, c.want)
		}
	}
	if _, err := decompileEngineFor(&db.ReverseSample{Kind: "unknown"}, "auto"); err == nil {
		t.Fatal("unknown kind auto-decompile should return an explanatory error")
	}
	if got, err := decompileEngineFor(&db.ReverseSample{Kind: "pe"}, "asar"); err != nil || got != "asar" {
		t.Fatalf("explicit engine not honored: %q %v", got, err)
	}
}

func TestListDecompileFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "Program.cs"), []byte("class Program {}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "app.bin"), []byte{0, 1, 2}, 0o600); err != nil {
		t.Fatal(err)
	}
	files, total, err := listDecompileFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	if total == 0 || len(files) != 2 {
		t.Fatalf("files=%+v total=%d", files, total)
	}
	if files[0].Path != "app.bin" || files[1].Path != "src/Program.cs" {
		t.Fatalf("not sorted/relative: %+v", files)
	}
	if !files[1].Text || files[0].Text {
		t.Fatalf("text detection wrong: %+v", files)
	}
}

func TestGhidraScriptEmbedded(t *testing.T) {
	if !strings.Contains(ghidraDecompileScript, "class DecompileAll extends GhidraScript") {
		t.Fatal("embedded Ghidra script is missing the DecompileAll class")
	}
	for _, want := range []string{"getScriptArgs", "DecompInterface", "getFunctions"} {
		if !strings.Contains(ghidraDecompileScript, want) {
			t.Fatalf("embedded Ghidra script is missing %q", want)
		}
	}
}

func TestIsTextSourceGhidraOutput(t *testing.T) {
	for _, name := range []string{"00401000_main.c", "types.h", "impl.cpp", "impl.hpp", "unit.cc", "defs.inc"} {
		if !isTextSource(name) {
			t.Fatalf("%s should be treated as text", name)
		}
	}
	if isTextSource("app.bin") {
		t.Fatal("binary file should not be treated as text")
	}
}

func TestDecompileTimeoutFor(t *testing.T) {
	if got := decompileTimeoutFor("jadx"); got != jadxDecompileTimeout {
		t.Fatalf("jadx timeout=%v want %v", got, jadxDecompileTimeout)
	}
	if got := decompileTimeoutFor("ghidra"); got != ghidraDecompileTimeout {
		t.Fatalf("ghidra timeout=%v want %v", got, ghidraDecompileTimeout)
	}
	for _, engine := range []string{"ilspy", "asar", "auto"} {
		if got := decompileTimeoutFor(engine); got != decompileTimeout {
			t.Fatalf("%s timeout=%v want %v", engine, got, decompileTimeout)
		}
	}
}

func TestParseJadxHeapMB(t *testing.T) {
	for in, want := range map[string]int{"2048": 2048, "2g": 2048, "512m": 512, "3G": 3072} {
		got, ok := parseJadxHeapMB(in)
		if !ok || got != want {
			t.Fatalf("parseJadxHeapMB(%q)=%d,%v want %d,true", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "abc", "0", "-1g", "g"} {
		if _, ok := parseJadxHeapMB(bad); ok {
			t.Fatalf("parseJadxHeapMB(%q) should fail", bad)
		}
	}
}

func TestJadxEnvOverridesJavaOpts(t *testing.T) {
	t.Setenv("JAVA_OPTS", "-Xmx9g")
	count := 0
	for _, kv := range jadxEnv(1024) {
		if strings.HasPrefix(kv, "JAVA_OPTS=") {
			count++
			if kv != "JAVA_OPTS=-Xmx1024m" {
				t.Fatalf("unexpected JAVA_OPTS entry %q", kv)
			}
		}
	}
	if count != 1 {
		t.Fatalf("JAVA_OPTS entries=%d want 1", count)
	}
}

func TestIsOOMKilled(t *testing.T) {
	for _, out := range []string{"signal: killed", "exit status 137", "java.lang.OutOfMemoryError: Java heap space"} {
		if !isOOMKilled(out) {
			t.Fatalf("%q should be detected as OOM", out)
		}
	}
	if isOOMKilled("exit status 1") {
		t.Fatal("ordinary failure should not be treated as OOM")
	}
}
