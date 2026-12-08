"use client";

import * as React from "react";

import { api } from "@/lib/api";
import type { Task } from "@/lib/types";

// ── 共享任务列表 ────────────────────────────────────────────────────────────────
//
// 此前任务列表被两处独立轮询：tasks 页（10s，含签名去重与本地突变）与 dashboard
// （5s，只读统计）——同一份全量列表、两套 state、两个 interval。这里收敛为模块级
// 单例：第一个订阅者启动轮询，订阅清零即停；页面隐藏时暂停（恢复可见补一轮）；
// 所有订阅者拿到同一份数据、同一渲染节奏。
//
// 轮询节奏带失败退避（O10，对齐 hooks/use-polling 的语义）：本轮请求失败则下一轮
// 间隔翻倍（上限 8×），成功恢复 10s——后端故障/网络断连时不会按固定频率继续打。
//
// tasks 页的交互语义通过两个出口保留：
//   - patchSharedTask：乐观更新单条任务（如行内改分类），本地立即生效，下一轮
//     轮询以服务端为准；
//   - refreshTaskList：本地操作（删除/暂停/改名/归档）后强制下一轮接收，否则
//     相同负载会被签名去重挡掉、UI 看起来没反应。

const POLL_MS = 10_000;
const MAX_BACKOFF_FACTOR = 8;

let tasks: Task[] = [];
let signature = "";
let timer: ReturnType<typeof setTimeout> | null = null;
let inflight = false;
let factor = 1; // 连续失败次数决定的退避倍数（1..8）
const listeners = new Set<React.Dispatch<React.SetStateAction<Task[]>>>();

function notify() {
	for (const listener of listeners) listener(tasks);
}

// poll 返回本轮是否成功；失败由调用方指数退避。
async function poll(): Promise<boolean> {
	if (inflight) return true;
	inflight = true;
	try {
		const r = await api.tasks();
		const next = r.tasks.map((t) => (t.id === r.active ? { ...t, active: true } : t));
		const sig = JSON.stringify(next);
		if (sig === signature) return true;
		signature = sig;
		tasks = next;
		notify();
		return true;
	} catch {
		// Polling is best-effort; the next round retries with backoff.
		return false;
	} finally {
		inflight = false;
	}
}

function arm() {
	if (listeners.size === 0) {
		timer = null;
		return;
	}
	timer = setTimeout(() => void tick(), POLL_MS * factor);
}

async function tick() {
	timer = null;
	if (listeners.size === 0) return;
	// 页面隐藏：不请求（控制台常开挂机，后台标签页的轮询是纯浪费），但保持节奏；
	// 退避只在请求失败时生效，隐藏期间重置。
	if (typeof document !== "undefined" && document.visibilityState !== "visible") {
		factor = 1;
		arm();
		return;
	}
	const ok = await poll();
	factor = ok ? 1 : Math.min(factor * 2, MAX_BACKOFF_FACTOR);
	arm();
}

function ensurePolling() {
	if (timer || inflight) return;
	void tick();
}

function stopPollingIfUnused() {
	if (timer && listeners.size === 0) {
		clearTimeout(timer);
		timer = null;
		factor = 1;
	}
}

// 订阅共享任务列表。首次订阅立即补一轮；订阅者全部离开后轮询停止。
export function useSharedTaskList(): Task[] {
	const [list, setList] = React.useState<Task[]>(tasks);
	React.useEffect(() => {
		listeners.add(setList);
		ensurePolling();
		return () => {
			listeners.delete(setList);
			stopPollingIfUnused();
		};
	}, []);
	return list;
}

// 乐观更新单条任务并失效签名（下一轮即使负载相同也照单接收，以服务端为准）。
export function patchSharedTask(id: string, patch: Partial<Task>) {
	tasks = tasks.map((t) => (t.id === id ? { ...t, ...patch } : t));
	signature = "";
	notify();
}

// 本地操作后调用：清签名并立即拉一轮。
export function refreshTaskList() {
	signature = "";
	void poll();
}
