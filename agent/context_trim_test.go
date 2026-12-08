package agent

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func toolResultMsg(id, body string) llm.Message {
	return llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{
		{Type: llm.BlockToolResult, ToolUseID: id, Content: []llm.ContentBlock{llm.TextBlock(body)}},
	}}
}

// 超阈值时只裁剪最旧的、体积大的工具回显（保留最近 trimKeepRecent 条），且
// 保留头尾以便留下证据锚点；入参不可被修改。
func TestTrimOldToolResultsTrimsOldestAndPreservesHeadTail(t *testing.T) {
	body := "HEAD:" + strings.Repeat("x", 2900) + ":TAIL"
	var msgs []llm.Message
	for i := 0; i < 7; i++ {
		msgs = append(msgs, toolResultMsg("t"+strconv.Itoa(i), body))
	}
	c := &contextCompactor{window: 1000, enabled: true}

	out, changed := c.trimOldToolResults(msgs, 700)
	if !changed {
		t.Fatal("超过阈值却未裁剪")
	}
	// 最旧 2 条被裁剪
	for i := 0; i < 2; i++ {
		got := out[i].Content[0].Content[0].Text
		if !strings.Contains(got, trimMarkerKeyword) {
			t.Fatalf("第 %d 条未裁剪: %q", i, got)
		}
		if len(got) >= len(body) {
			t.Fatalf("第 %d 条裁剪后反而变长: %d >= %d", i, len(got), len(body))
		}
		if !strings.HasPrefix(got, "HEAD:") || !strings.HasSuffix(got, ":TAIL") {
			t.Fatalf("第 %d 条未保留头尾: %q", i, got)
		}
	}
	// 最近 5 条不动
	for i := 2; i < 7; i++ {
		if out[i].Content[0].Content[0].Text != body {
			t.Fatalf("最近第 %d 条不应被裁剪", i)
		}
	}
	// 非破坏性
	if msgs[0].Content[0].Content[0].Text != body {
		t.Fatal("入参被就地修改")
	}
}

// 未达阈值不裁剪。
func TestTrimOldToolResultsBelowThresholdNoop(t *testing.T) {
	body := strings.Repeat("x", 3000)
	var msgs []llm.Message
	for i := 0; i < 7; i++ {
		msgs = append(msgs, toolResultMsg("t"+strconv.Itoa(i), body))
	}
	c := &contextCompactor{window: 1000, enabled: true}
	if _, changed := c.trimOldToolResults(msgs, 100); changed {
		t.Fatal("未达阈值不应裁剪")
	}
}

// 小回显（<trimMinChars）不裁，避免把短结果也抹成标记。
func TestTrimOldToolResultsSkipsSmallBodies(t *testing.T) {
	body := strings.Repeat("x", trimMinChars-1)
	var msgs []llm.Message
	for i := 0; i < 7; i++ {
		msgs = append(msgs, toolResultMsg("t"+strconv.Itoa(i), body))
	}
	c := &contextCompactor{window: 1000, enabled: true}
	if _, changed := c.trimOldToolResults(msgs, 700); changed {
		t.Fatal("小回显不应裁剪")
	}
}
