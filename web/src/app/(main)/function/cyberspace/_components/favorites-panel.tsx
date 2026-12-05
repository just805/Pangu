"use client";

import * as React from "react";
import { Play, Plus, RefreshCw, Trash2 } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { CyberspaceChange, CyberspaceFavorite } from "@/lib/cyberspace-types";
import { errorText } from "./providers-panel";

export function FavoritesPanel({
  favorites: initialFavorites,
  onChanged,
  onOpenBatch,
}: {
  favorites: CyberspaceFavorite[];
  onChanged: () => void;
  onOpenBatch: (id: number) => void;
}) {
  const [favorites, setFavorites] = React.useState(initialFavorites);
  React.useEffect(() => setFavorites(initialFavorites), [initialFavorites]);

  const reload = React.useCallback(async () => {
    try {
      setFavorites(await api.cyberspaceFavorites());
    } catch (e) {
      toast.error(`刷新收藏失败：${errorText(e)}`);
    }
    onChanged();
  }, [onChanged]);

  const [creating, setCreating] = React.useState(false);
  const [editingID, setEditingID] = React.useState<number | null>(null);
  const [name, setName] = React.useState("");
  const [query, setQuery] = React.useState("");
  const [providers, setProviders] = React.useState<string[]>(["fofa"]);
  const [interval, setIntervalMinutes] = React.useState(1440);
  const [pageSize, setPageSize] = React.useState(50);
  const [monitor, setMonitor] = React.useState(false);
  const [changes, setChanges] = React.useState<Record<number, CyberspaceChange[]>>({});
  const [busy, setBusy] = React.useState<number | null>(null);

  function openCreate() {
    setEditingID(null);
    setName("");
    setQuery("");
    setProviders(["fofa"]);
    setIntervalMinutes(1440);
    setPageSize(50);
    setMonitor(false);
    setCreating(true);
  }

  function openEdit(f: CyberspaceFavorite) {
    setEditingID(f.id);
    setName(f.name);
    setQuery(f.query);
    setProviders(f.providers);
    setIntervalMinutes(f.interval_minutes);
    setPageSize(f.page_size);
    setMonitor(f.monitor_enabled);
    setCreating(true);
  }

  async function saveFavorite() {
    if (!query.trim()) return toast.error("请填写查询语句");
    try {
      const payload = { name: name || query, query, providers, page_size: pageSize, monitor_enabled: monitor, interval_minutes: interval };
      if (editingID) await api.cyberspaceUpdateFavorite(editingID, payload);
      else await api.cyberspaceCreateFavorite(payload);
      toast.success("收藏已保存");
      setCreating(false);
      setEditingID(null);
      setName("");
      setQuery("");
      await reload();
    } catch (e) {
      toast.error(errorText(e));
    }
  }

  async function toggle(f: CyberspaceFavorite, enabled: boolean) {
    try {
      await api.cyberspaceUpdateFavorite(f.id, { ...f, monitor_enabled: enabled });
      await reload();
    } catch (e) {
      toast.error(errorText(e));
    }
  }

  async function run(f: CyberspaceFavorite) {
    setBusy(f.id);
    try {
      await api.cyberspaceRunFavorite(f.id);
      toast.success("已开始运行，完成后刷新查看差异");
      window.setTimeout(onChanged, 1500);
    } catch (e) {
      toast.error(errorText(e));
    } finally {
      setBusy(null);
    }
  }

  async function remove(f: CyberspaceFavorite) {
    if (!window.confirm(`删除收藏「${f.name}」及其监控差异？历史查询批次会保留。`)) return;
    try {
      await api.cyberspaceDeleteFavorite(f.id);
      await reload();
    } catch (e) {
      toast.error(errorText(e));
    }
  }

  async function loadChanges(f: CyberspaceFavorite) {
    try {
      const list = await api.cyberspaceChanges(f.id);
      setChanges((prev) => ({ ...prev, [f.id]: list }));
    } catch (e) {
      toast.error(errorText(e));
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex justify-end">
        <Button size="sm" onClick={openCreate}><Plus className="mr-1 size-4" /> 新建收藏</Button>
      </div>
      {favorites.length === 0 && <Card><CardContent className="py-10 text-center text-muted-foreground text-sm">还没有收藏查询。收藏后可定时重跑并比较新增/未再出现/字段变化。</CardContent></Card>}
      {favorites.map((f) => (
        <Card key={f.id}>
          <CardHeader className="pb-2">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0">
                <CardTitle className="truncate text-base">{f.name}</CardTitle>
                <CardDescription className="mt-1 break-all font-mono text-xs">{f.query}</CardDescription>
              </div>
              <div className="flex items-center gap-2">
                <Badge variant={f.monitor_enabled ? "default" : "outline"}>{f.monitor_enabled ? `每 ${f.interval_minutes} 分钟` : "监控关闭"}</Badge>
                <Switch checked={f.monitor_enabled} onCheckedChange={(v) => toggle(f, v)} />
              </div>
            </div>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Badge variant="secondary">{f.providers.join(" / ")}</Badge>
              <span className="text-muted-foreground">上次：{fmtTime(f.last_run_at)}</span>
              <span className="text-muted-foreground">下次：{fmtTime(f.next_run_at)}</span>
              {f.running && <Badge>运行中</Badge>}
              {f.last_batch_id && <Button variant="link" size="sm" onClick={() => onOpenBatch(f.last_batch_id!)}>查看最近批次 #{f.last_batch_id}</Button>}
            </div>
            {f.last_error && <div className="rounded-md border border-red-500/30 bg-red-500/10 p-2 text-red-700 text-xs dark:text-red-300">{f.last_error}</div>}
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="outline" onClick={() => run(f)} disabled={busy === f.id || f.running}>
                {busy === f.id ? <RefreshCw className="mr-1 size-3.5 animate-spin" /> : <Play className="mr-1 size-3.5" />} 立即运行
              </Button>
              <Button size="sm" variant="ghost" onClick={() => loadChanges(f)}>查看差异</Button>
              <Button size="sm" variant="ghost" onClick={() => openEdit(f)}>编辑</Button>
              <Button size="sm" variant="ghost" onClick={() => remove(f)}><Trash2 className="mr-1 size-3.5" /> 删除</Button>
            </div>
            {changes[f.id] && (
              <div className="space-y-2 rounded-md border p-2">
                {changes[f.id].length === 0 && <div className="text-muted-foreground text-xs">暂无差异记录（首次运行只建立基线）。</div>}
                {changes[f.id].slice(0, 10).map((c) => (
                  <div key={c.id} className="flex flex-wrap items-center gap-2 text-xs">
                    <span>{fmtTime(c.created_at)}</span>
                    <Badge variant="secondary">新增 {c.added_count}</Badge>
                    <Badge variant="outline">未再出现 {c.removed_count}</Badge>
                    <Badge variant="outline">变化 {c.changed_count}</Badge>
                    <Button variant="link" size="sm" onClick={() => onOpenBatch(c.batch_id)}>批次 #{c.batch_id}</Button>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      ))}

      <Dialog open={creating} onOpenChange={setCreating}>
        <DialogContent className="grid max-h-[90vh] grid-rows-[auto_minmax(0,1fr)_auto] overflow-hidden">
          <DialogHeader className="shrink-0"><DialogTitle>{editingID ? "编辑收藏" : "新建收藏"}</DialogTitle></DialogHeader>
          <div className="space-y-3 overflow-y-auto pr-1">
            <div className="space-y-1.5"><Label>名称</Label><Input value={name} onChange={(e) => setName(e.target.value)} placeholder="例如：目标域名暴露面" /></div>
            <div className="space-y-1.5"><Label>查询语句</Label><Input value={query} onChange={(e) => setQuery(e.target.value)} /></div>
            <div className="space-y-1.5">
              <Label>数据源</Label>
              <div className="flex flex-wrap gap-3">
                {["fofa", "hunter", "quake", "zoomeye", "shodan"].map((p) => (
                  <label key={p} htmlFor={`favorite-provider-${p}`} className="flex items-center gap-1.5 text-sm">
                    <Checkbox id={`favorite-provider-${p}`} checked={providers.includes(p)} onCheckedChange={(v) => setProviders((prev) => v ? [...new Set([...prev, p])] : prev.filter((x) => x !== p))} /> {p}
                  </label>
                ))}
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5"><Label>周期</Label>
                <Select value={String(interval)} onValueChange={(v) => setIntervalMinutes(Number(v))}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="60">每小时</SelectItem>
                    <SelectItem value="360">每 6 小时</SelectItem>
                    <SelectItem value="1440">每天</SelectItem>
                    <SelectItem value="10080">每周</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5"><Label>每源每页条数</Label>
                <Select value={String(pageSize)} onValueChange={(v) => setPageSize(Number(v))}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="20">20 条</SelectItem>
                    <SelectItem value="50">50 条</SelectItem>
                    <SelectItem value="100">100 条</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <label htmlFor="favorite-monitor" className="flex items-center gap-2 text-sm"><Switch id="favorite-monitor" checked={monitor} onCheckedChange={setMonitor} /> 开启周期监控</label>
            <p className="text-muted-foreground text-xs">监控只查询并比较结果，不自动扫描或创建任务。“未再出现”仅表示本次查询未返回，不代表资产已下线。</p>
          </div>
          <DialogFooter className="shrink-0 border-t pt-3"><Button variant="outline" onClick={() => setCreating(false)}>取消</Button><Button onClick={saveFavorite}>保存</Button></DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export function fmtTime(v?: string): string {
  if (!v) return "—";
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? v : d.toLocaleString();
}
