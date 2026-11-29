package server

// 资源自适应并发。
//
// worker 并发数此前只在任务启动时读一次设置（默认 3），此后固定不变。这带来一个
// 放大效应：LLM 限流/服务抖动期间，所有 worker 仍会同时发起下一次调用，把瞬时故障
// 拖成持续排队；数据库连接池紧张时同理。这里在引擎侧加一层确定性的闸门：
//
//   - 只收缩**新领取**的并发，已经在跑的意图不动（不打断工作、不丢结果）；
//   - 压力解除后自动恢复到用户配置值；
//   - 永远不超过用户设置的 workers——自适应是保护，不是扩容。
//
// 压力来源（都是进程内可观测、跨平台、无第三方依赖）：
//   - LLM：连续以模型故障/额度耗尽收场的意图数；
//   - 资源：采样周期内连接池累计等待时长，以及（可选）进程堆内存超过设定上限。
//
// 业务性 blocked（工具报错、目标不存在）不计入 LLM 故障——那不是资源不足，
// 降并发只会让任务更慢。

import (
	"context"
	"log"
	"runtime"
	"time"

	"github.com/just805/pangu/db"
)

const (
	settingAdaptiveEnabled  = "adaptive_concurrency_enabled"
	settingAdaptiveMemoryMB = "adaptive_concurrency_memory_mb"

	// 连续模型故障达到该值 → 并发减半；达到 hard 阈值 → 收到 1。
	adaptiveFailHalf = 2
	adaptiveFailHard = 3
	// 连续成功多少次才解除降级（滞回，避免抖动式伸缩）。
	adaptiveRecoverAfter = 2
	// 压力采样周期。
	adaptiveSampleInterval = 15 * time.Second
	// 连接池等待判定：一个采样周期内累计等待超过该时长视为高压。
	adaptiveDBWaitHot = 200 * time.Millisecond
)

type adaptiveConfig struct {
	Enabled  bool
	MemoryMB int // 0=不按内存判定
}

// adaptiveConfigFromPG 读取全局设置。读库失败回默认（开启、不按内存判定），
// 绝不把自适应配置变成硬故障。
func adaptiveConfigFromPG(pg *db.DB) adaptiveConfig {
	c := adaptiveConfig{Enabled: true}
	if pg == nil {
		return c
	}
	c.Enabled = pg.GetBool(settingAdaptiveEnabled, true)
	if n, ok := settingInt(pg, settingAdaptiveMemoryMB); ok && n > 0 {
		c.MemoryMB = clampInt(n, 64, 1_000_000)
	}
	return c
}

// adaptiveWorkerLimit 是纯决策函数（便于单测）：
//
//	base       用户配置的 worker 数
//	pressure   0 正常 / 1 高压 / 2 极高
//	failStreak 连续以模型故障收场的意图数
//
// 返回值始终落在 [1, base]：自适应只收缩、不扩容。
func adaptiveWorkerLimit(base, pressure, failStreak int) int {
	if base <= 1 {
		return 1
	}
	limit := base
	switch {
	case pressure >= 2:
		limit = 1
	case pressure == 1:
		limit = (base + 1) / 2
	}
	if failStreak >= adaptiveFailHard {
		limit = 1
	} else if failStreak >= adaptiveFailHalf && limit > (base+1)/2 {
		limit = (base + 1) / 2
	}
	if limit < 1 {
		limit = 1
	}
	return limit
}

// adaptState 是单个任务的连续收场计数（滞回：连续成功达到阈值才清故障数）。
type adaptState struct {
	fail int
	ok   int
}

// noteIntentOutcome 汇总一条意图的收场结果，供自适应闸门使用。
// failed 只认 LLM 层故障/额度耗尽这类资源性失败。
// 计数按任务隔离：某条任务的模型链坏掉不应拖慢其他任务；连接池/内存压力才是全局的。
func (e *Engine) noteIntentOutcome(taskID string, failed bool) {
	e.adaptMu.Lock()
	if e.adaptStates == nil {
		e.adaptStates = map[string]*adaptState{}
	}
	st := e.adaptStates[taskID]
	if st == nil {
		st = &adaptState{}
		e.adaptStates[taskID] = st
	}
	before := st.fail
	if failed {
		st.fail++
		st.ok = 0
	} else {
		st.ok++
		if st.ok >= adaptiveRecoverAfter {
			st.fail = 0
		}
	}
	after := st.fail
	recovered := before > 0 && after == 0
	e.adaptMu.Unlock()

	if after == adaptiveFailHalf && before < adaptiveFailHalf {
		log.Printf("[adaptive] task %s LLM 连续故障 %d 次，worker 并发收缩至一半", taskID, after)
	}
	if after == adaptiveFailHard && before < adaptiveFailHard {
		log.Printf("[adaptive] task %s LLM 连续故障 %d 次，worker 并发收缩至 1", taskID, after)
	}
	if recovered {
		log.Printf("[adaptive] task %s LLM 连续成功 %d 次，worker 并发恢复", taskID, adaptiveRecoverAfter)
	}
}

func (e *Engine) adaptiveFailStreak(taskID string) int {
	e.adaptMu.Lock()
	defer e.adaptMu.Unlock()
	if st := e.adaptStates[taskID]; st != nil {
		return st.fail
	}
	return 0
}

// adaptiveWorkerLimitNow 返回任务当前可用的并发上限。
func (e *Engine) adaptiveWorkerLimitNow(taskID string, base int) int {
	if !e.adaptEnabled.Load() {
		return base
	}
	return adaptiveWorkerLimit(base, int(e.adaptPressure.Load()), e.adaptiveFailStreak(taskID))
}

// refreshAdaptiveConfig 把设置刷进原子量，供 worker 循环高频读取（不查库）。
func (e *Engine) refreshAdaptiveConfig() {
	cfg := adaptiveConfigFromPG(e.m.pg)
	e.adaptEnabled.Store(cfg.Enabled)
	e.adaptMemoryMB.Store(int64(cfg.MemoryMB))
}

// startAdaptiveSampler 周期采样连接池与进程内存压力。全进程只启动一个，
// 跟随引擎 ctx 退出。
func (e *Engine) startAdaptiveSampler(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(adaptiveSampleInterval)
		defer ticker.Stop()
		var lastWait int64
		var lastWaitDur time.Duration
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			e.refreshAdaptiveConfig()
			pressure := 0
			if e.m != nil && e.m.pg != nil {
				st := e.m.pg.Stats()
				dCount := st.WaitCount - lastWait
				dDur := st.WaitDuration - lastWaitDur
				lastWait, lastWaitDur = st.WaitCount, st.WaitDuration
				if dCount > 0 && dDur >= adaptiveDBWaitHot {
					pressure++
				}
			}
			if limit := e.adaptMemoryMB.Load(); limit > 0 {
				var ms runtime.MemStats
				runtime.ReadMemStats(&ms)
				if ms.HeapAlloc > uint64(limit)<<20 {
					pressure++
				}
			}
			if pressure > 2 {
				pressure = 2
			}
			e.adaptPressure.Store(int64(pressure))
		}
	}()
}

// AdaptiveSnapshot 是监测页用的自适应状态快照（只读内存）。
func (e *Engine) AdaptiveSnapshot() map[string]any {
	e.adaptMu.Lock()
	maxFail := 0
	for _, st := range e.adaptStates {
		if st.fail > maxFail {
			maxFail = st.fail
		}
	}
	e.adaptMu.Unlock()
	return map[string]any{
		"enabled":         e.adaptEnabled.Load(),
		"pressure":        int(e.adaptPressure.Load()),
		"fail_streak_max": maxFail,
		"memory_limit_mb": int(e.adaptMemoryMB.Load()),
	}
}
