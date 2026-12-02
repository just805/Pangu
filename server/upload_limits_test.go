package server

import "testing"

func TestEnvMB(t *testing.T) {
	t.Setenv("PANGU_TEST_LIMIT_MB", "4096")
	if got := envMB("PANGU_TEST_LIMIT_MB", 1<<20); got != 4096<<20 {
		t.Fatalf("envMB 应解析 MB，得到 %d", got)
	}
	t.Setenv("PANGU_TEST_LIMIT_MB", "abc")
	if got := envMB("PANGU_TEST_LIMIT_MB", 7<<20); got != 7<<20 {
		t.Fatalf("非法值应回落默认值，得到 %d", got)
	}
	t.Setenv("PANGU_TEST_LIMIT_MB", "0")
	if got := envMB("PANGU_TEST_LIMIT_MB", 7<<20); got != 7<<20 {
		t.Fatalf("0 应回落默认值，得到 %d", got)
	}
	t.Setenv("PANGU_TEST_LIMIT_MB", "999999")
	if got := envMB("PANGU_TEST_LIMIT_MB", 7<<20); got != envMaxUploadMB<<20 {
		t.Fatalf("超大值应被钳到 %d MB，得到 %d", envMaxUploadMB, got>>20)
	}
	t.Setenv("PANGU_TEST_LIMIT_MB", "")
	if got := envMB("PANGU_TEST_LIMIT_MB", 7<<20); got != 7<<20 {
		t.Fatalf("空值应回落默认值，得到 %d", got)
	}
}
