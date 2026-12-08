package agent

// 零 LLM 上下文截断（上下文经济 Phase1）。
//
// 背景：agentcore 内置的 compaction 已带 MicroCompact（不调 LLM、直接清空旧的
// 工具回显），但它的「可裁剪工具表」是 claude-code 的工具名（Read/Bash/Grep…），
// 与盘古的工具名完全对不上，等于对本项目始终不生效。单意图长跑时上下文因此能
// 膨胀到百万 token，只能靠硬预算止损，降不了本。
//
// 这里给项目补一个确定性的第一段截断：在接近窗口阈值时，把「较旧的、体积较大的
// 工具回显」压成「头部 + 省略标记 + 尾部」，不调用任何 LLM。保留头尾是为了留下
// 证据锚点（命令行、响应首行、结论行通常出现在两端），同时把中段的大块噪音砍掉。
// 之后仍交给内置 compaction 做第二段（MicroCompact + AutoCompact），互不冲突。
//
// 开关：环境变量 PANGU_CONTEXT_TRIM=off/false/0/disabled 可整体回退到原行为；
// 默认开启。

import (
	"context"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/llm"
)

const (
	// trimKeepRecent 是永远不动的最新工具回显条数（与内置 MicroCompact 一致）。
	trimKeepRecent = 5
	// trimMinChars 只裁超过该字节数的旧回显；小回显压不出收益，反而损失上下文。
	trimMinChars = 2000
	// trimHeadChars / trimTailChars 是保留的头尾字节数。
	trimHeadChars = 1200
	trimTailChars = 600
	// trimMarkerKeyword 用于识别「已经裁剪过」的回显，避免重复压缩。
	trimMarkerKeyword = "上下文裁剪"
)

// contextCompactor 在阶段一做零 LLM 确定性截断，再把结果交给阶段二（agentcore
// 内置 compaction，含 LLM 摘要）。实现 harness.Compactor 的 Pre/Reactive/IsOverflow。
type contextCompactor struct {
	inner   *compaction.Compactor
	window  int
	enabled bool
}

// newContextCompactor 构造带确定性截断的上下文管理器。windowTokens<=0 时回落到
// 默认窗口；maxOutputTokens 供内置 summarizer 估算保留额度（0 = 由它取默认）。
func newContextCompactor(prov llm.Provider, windowTokens, maxOutputTokens int, nonStreaming bool) *contextCompactor {
	if windowTokens <= 0 {
		windowTokens = defaultWindowK * 1000
	}
	inner := compaction.New(
		compaction.Config{ContextWindow: windowTokens},
		compaction.ProviderSummarizer(prov, maxOutputTokens, nonStreaming),
	)
	return &contextCompactor{inner: inner, window: windowTokens, enabled: contextTrimEnabled()}
}

// contextTrimEnabled 读取回退开关（每次 run 构造时读一次）。
func contextTrimEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("PANGU_CONTEXT_TRIM"))) {
	case "off", "false", "0", "disabled", "no":
		return false
	default:
		return true
	}
}

// Pre 先做确定性截断，再交给内置 compaction。若阶段一改动了消息数组，把 token
// 计数清零，让阶段二按裁剪后的规模重新估算，避免用旧的高计数误触发 LLM 压缩。
func (c *contextCompactor) Pre(ctx context.Context, msgs []llm.Message, lastInputTokens int) []llm.Message {
	if c == nil {
		return msgs
	}
	if c.enabled {
		if out, changed := c.trimOldToolResults(msgs, lastInputTokens); changed {
			msgs = out
			lastInputTokens = 0
		}
	}
	return c.inner.Pre(ctx, msgs, lastInputTokens)
}

// Reactive 交给内置 compaction：阶段一只做常规裁剪，不处理 413 溢出。
func (c *contextCompactor) Reactive(ctx context.Context, msgs []llm.Message) ([]llm.Message, bool) {
	if c == nil {
		return msgs, false
	}
	return c.inner.Reactive(ctx, msgs)
}

// IsOverflow 委托内置判定，保证 413 重试路径不变。
func (c *contextCompactor) IsOverflow(err error) bool {
	if c == nil {
		return false
	}
	return c.inner.IsOverflow(err)
}

// trimOldToolResults 在超过窗口 60% 时，把最旧的工具回显（保留最近 trimKeepRecent
// 条）压成「头 + 省略标记 + 尾」。非破坏性：只构造新的消息切片，不改入参。
func (c *contextCompactor) trimOldToolResults(msgs []llm.Message, lastInputTokens int) ([]llm.Message, bool) {
	tok := lastInputTokens
	if tok <= 0 {
		tok = compaction.EstimateTokens(llm.MessagesForAPI(msgs)) * 4 / 3
	}
	if tok <= c.window*6/10 {
		return msgs, false
	}

	type pos struct{ mi, bi int }
	var positions []pos
	for mi := range msgs {
		for bi, b := range msgs[mi].Content {
			if b.Type == llm.BlockToolResult {
				positions = append(positions, pos{mi, bi})
			}
		}
	}
	if len(positions) <= trimKeepRecent {
		return msgs, false
	}

	out := append([]llm.Message(nil), msgs...)
	copied := map[int]bool{}
	changed := false
	for _, p := range positions[:len(positions)-trimKeepRecent] {
		b := &out[p.mi].Content[p.bi]
		text, ok := flattenToolResultText(b.Content)
		if !ok || len(text) <= trimMinChars || strings.Contains(text, trimMarkerKeyword) {
			continue
		}
		if !copied[p.mi] {
			out[p.mi].Content = append([]llm.ContentBlock(nil), out[p.mi].Content...)
			copied[p.mi] = true
			b = &out[p.mi].Content[p.bi]
		}
		head := safePrefix(text, trimHeadChars)
		tail := safeSuffix(text, trimTailChars)
		omitted := len(text) - len(head) - len(tail)
		b.Content = []llm.ContentBlock{llm.TextBlock(head +
			"\n\n…[" + trimMarkerKeyword + "：此处省略 " + strconv.Itoa(omitted) + " 字符，早期工具回显已精简]…\n\n" +
			tail)}
		changed = true
	}
	if !changed {
		return msgs, false
	}
	return out, true
}

// flattenToolResultText 拼接一个 tool_result 的全部文本块。含非文本块（如图片）时
// 返回 ok=false，调用方跳过该条，避免破坏非文本载荷。
func flattenToolResultText(blocks []llm.ContentBlock) (string, bool) {
	if len(blocks) == 0 {
		return "", false
	}
	var sb strings.Builder
	for _, b := range blocks {
		if b.Type != llm.BlockText {
			return "", false
		}
		sb.WriteString(b.Text)
	}
	return sb.String(), true
}

// safePrefix 返回 s 的前 n 字节，且不切断 UTF-8 rune。
func safePrefix(s string, n int) string {
	if n >= len(s) {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// safeSuffix 返回 s 的后 n 字节，且不切断 UTF-8 rune。
func safeSuffix(s string, n int) string {
	if n >= len(s) {
		return s
	}
	i := len(s) - n
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return s[i:]
}
