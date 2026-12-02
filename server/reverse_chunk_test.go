package server

import "testing"

func TestReverseChunkHelpers(t *testing.T) {
	if got := reverseChunkCount(0); got != 0 {
		t.Fatalf("chunk count(0)=%d", got)
	}
	if got := reverseChunkCount(1); got != 1 {
		t.Fatalf("chunk count(1)=%d", got)
	}
	if got := reverseChunkCount(reverseChunkSize); got != 1 {
		t.Fatalf("chunk count(chunk)=%d", got)
	}
	if got := reverseChunkCount(reverseChunkSize + 1); got != 2 {
		t.Fatalf("chunk count(chunk+1)=%d", got)
	}
	if got := reverseChunkCount(maxReverseSampleBytes); got <= 64 {
		t.Fatalf("默认 2GB 上限应切出超过 64 片（不再被固定分片数卡住），实际 %d", got)
	}
	if !validReverseChunkIndex(maxReverseSampleBytes, reverseChunkCount(maxReverseSampleBytes)-1) {
		t.Fatal("最后一片应通过序号校验")
	}
	if validReverseChunkIndex(maxReverseSampleBytes, reverseChunkCount(maxReverseSampleBytes)) {
		t.Fatal("超出分片数的序号应被拒绝")
	}
	if !validReverseUploadID("0123456789abcdef0123456789abcdef") {
		t.Fatal("合法 32 位 hex 上传 ID 被拒绝")
	}
	for _, bad := range []string{"", "../etc/passwd", "0123456789abcdef0123456789abcde", "0123456789abcdef0123456789abcdeg"} {
		if validReverseUploadID(bad) {
			t.Fatalf("非法上传 ID %q 被接受", bad)
		}
	}
}
