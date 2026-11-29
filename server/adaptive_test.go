package server

import "testing"

func TestAdaptiveWorkerLimit(t *testing.T) {
	cases := []struct {
		name       string
		base       int
		pressure   int
		failStreak int
		want       int
	}{
		{"单 worker 恒为 1", 1, 2, 5, 1},
		{"无压力保持配置值", 4, 0, 0, 4},
		{"无压力但连续故障减半", 4, 0, adaptiveFailHalf, 2},
		{"连续故障到硬阈值收到 1", 4, 0, adaptiveFailHard, 1},
		{"连接池高压减半", 4, 1, 0, 2},
		{"双压力收到 1", 4, 2, 0, 1},
		{"奇数基数减半向上取整", 3, 1, 0, 2},
		{"压力与故障叠加取更小", 5, 1, adaptiveFailHard, 1},
		{"结果永不超过配置值", 2, 0, 0, 2},
	}
	for _, c := range cases {
		if got := adaptiveWorkerLimit(c.base, c.pressure, c.failStreak); got != c.want {
			t.Fatalf("%s: adaptiveWorkerLimit(%d,%d,%d)=%d, want %d", c.name, c.base, c.pressure, c.failStreak, got, c.want)
		}
	}
}

func TestNoteIntentOutcomeHysteresis(t *testing.T) {
	e := &Engine{}
	e.noteIntentOutcome("t1", true)
	e.noteIntentOutcome("t1", true)
	if got := e.adaptiveFailStreak("t1"); got != adaptiveFailHalf {
		t.Fatalf("连续两次失败后 failStreak=%d, want %d", got, adaptiveFailHalf)
	}
	// 一次成功不足以解除降级（滞回），仍保持故障计数。
	e.noteIntentOutcome("t1", false)
	if got := e.adaptiveFailStreak("t1"); got != adaptiveFailHalf {
		t.Fatalf("单次成功不应解除降级，failStreak=%d", got)
	}
	// 连续成功达到恢复阈值后清零。
	e.noteIntentOutcome("t1", false)
	if got := e.adaptiveFailStreak("t1"); got != 0 {
		t.Fatalf("连续成功 %d 次后 failStreak 应清零，got %d", adaptiveRecoverAfter, got)
	}
}

func TestAdaptivePerTaskIsolated(t *testing.T) {
	e := &Engine{}
	for i := 0; i < adaptiveFailHard; i++ {
		e.noteIntentOutcome("bad", true)
	}
	e.noteIntentOutcome("good", false)
	if got := e.adaptiveFailStreak("bad"); got != adaptiveFailHard {
		t.Fatalf("bad 任务故障计数应保留，got %d", got)
	}
	if got := e.adaptiveFailStreak("good"); got != 0 {
		t.Fatalf("good 任务不应被 bad 任务拖累，got %d", got)
	}
}

func TestAdaptiveWorkerLimitNowDisabled(t *testing.T) {
	e := &Engine{}
	e.adaptEnabled.Store(false)
	e.adaptPressure.Store(2)
	e.noteIntentOutcome("t1", true)
	if got := e.adaptiveWorkerLimitNow("t1", 4); got != 4 {
		t.Fatalf("关闭自适应时应原样返回配置值，got %d", got)
	}
	e.adaptEnabled.Store(true)
	if got := e.adaptiveWorkerLimitNow("t1", 4); got != 1 {
		t.Fatalf("开启自适应且高压时应收到 1，got %d", got)
	}
}
