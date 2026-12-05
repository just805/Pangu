"use client";

import * as React from "react";
import { Bookmark, ChevronLeft, ChevronRight, Download, Globe2, Search, ShieldAlert, Sparkles } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import type { CyberspaceBatch, CyberspaceFavorite, CyberspaceProvider, CyberspaceResult, CyberspaceProviderStatus } from "@/lib/cyberspace-types";
import { ProvidersPanel, errorText } from "./_components/providers-panel";
import { ResultsTable } from "./_components/results-table";
import { ImportDialog } from "./_components/import-dialog";
import { FavoritesPanel } from "./_components/favorites-panel";
import { HistoryPanel } from "./_components/history-panel";

const DEFAULT_QUERY = 'domain="example.com"';
const SYNTAX_EXAMPLES: Record<string, string[]> = {
  fofa: ['domain="example.com"', 'ip="203.0.113.10"', 'title="登录" && status_code="200"', 'cert="example.com"'],
  hunter: ['domain="example.com"', 'ip="203.0.113.10"', 'web.title="登录"'],
  quake: ['domain:"example.com"', 'ip:"203.0.113.10"', 'service.http.title:"登录"'],
  zoomeye: ['domain:"example.com"', 'ip:"203.0.113.10"', 'title:"登录"'],
  shodan: ['domain:example.com', 'ip:203.0.113.10', 'http.title:"登录"'],
};

export default function CyberspacePage() {
  const [tab, setTab] = React.useState("search");
  const [providers, setProviders] = React.useState<CyberspaceProvider[]>([]);
  const [providersLoading, setProvidersLoading] = React.useState(true);
  const [selectedProviders, setSelectedProviders] = React.useState<CyberspaceProvider["name"][]>([]);
  const [query, setQuery] = React.useState(DEFAULT_QUERY);
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(20);
  const [searching, setSearching] = React.useState(false);
  const [batchID, setBatchID] = React.useState(0);
  const [batch, setBatch] = React.useState<CyberspaceBatch | null>(null);
  const [results, setResults] = React.useState<CyberspaceResult[]>([]);
  const [statuses, setStatuses] = React.useState<CyberspaceProviderStatus[]>([]);
  const [filterProvider, setFilterProvider] = React.useState("all");
  const [filterType, setFilterType] = React.useState("all");
  const [filterStatus, setFilterStatus] = React.useState("all");
  const [keyword, setKeyword] = React.useState("");
  const [favorites, setFavorites] = React.useState<CyberspaceFavorite[]>([]);
  const [selected, setSelected] = React.useState<Map<string, { batchID: number; row: CyberspaceResult }>>(new Map());
  const [dialog, setDialog] = React.useState<"import" | "task" | null>(null);

  const loadProviders = React.useCallback(async () => {
    try {
      const list = await api.cyberspaceProviders();
      setProviders(list);
      const usable = list.filter((p) => p.enabled && p.api_key_set).map((p) => p.name);
      setSelectedProviders((prev) => {
        const retained = prev.filter((name) => usable.includes(name));
        return retained.length ? retained : usable;
      });
    } catch (e) {
      toast.error(`读取数据源失败：${errorText(e)}`);
    } finally {
      setProvidersLoading(false);
    }
  }, []);

  const loadFavorites = React.useCallback(async () => {
    try { setFavorites(await api.cyberspaceFavorites()); } catch { /* optional panel */ }
  }, []);

  React.useEffect(() => {
    void loadProviders();
    void loadFavorites();
    const favorite = new URLSearchParams(window.location.search).get("favorite");
    if (favorite) setTab("favorites");
  }, [loadProviders, loadFavorites]);

  async function runSearch(targetPage = page) {
    if (!query.trim()) return toast.error("请输入查询语句");
    if (selectedProviders.length === 0) return toast.error("请至少选择一个已启用数据源");
    setSearching(true);
    setPage(targetPage);
    try {
      const resp = await api.cyberspaceSearch({ query, providers: selectedProviders, page: targetPage, page_size: pageSize });
      setBatchID(resp.batch_id);
      setResults(resp.results);
      setStatuses(resp.providers);
      setBatch({ id: resp.batch_id, query: resp.query, page: resp.page, page_size: resp.page_size, result_count: resp.results.length } as CyberspaceBatch);
      const failed = resp.providers.filter((p) => !p.ok).length;
      if (failed > 0) toast.warning(`查询完成：${resp.providers.length - failed} 个源成功，${failed} 个源失败`);
      else toast.success(`返回 ${resp.results.length} 条结果`);
    } catch (e) {
      toast.error(`查询失败：${errorText(e)}`);
    } finally {
      setSearching(false);
    }
  }

  async function openBatch(id: number) {
    try {
      const resp = await api.cyberspaceBatch(id);
      setBatchID(id);
      setBatch(resp.batch);
      setResults(resp.results);
      setStatuses(resp.batch.provider_status ?? []);
      setQuery(resp.batch.query);
      setPage(resp.batch.page || 1);
      setTab("search");
      toast.success(`已打开查询批次 #${id}`);
    } catch (e) {
      toast.error(`打开批次失败：${errorText(e)}`);
    }
  }

  const filtered = React.useMemo(() => {
    const kw = keyword.trim().toLowerCase();
    return results.filter((r) => {
      if (filterProvider !== "all" && r.provider !== filterProvider) return false;
      if (filterType !== "all") {
        const type = (r.port ?? 0) > 0 || r.url ? "service" : r.ip ? "ip" : "domain";
        if (type !== filterType) return false;
      }
      if (filterStatus !== "all" && String(r.status_code || 0) !== filterStatus) return false;
      if (!kw) return true;
      return [r.host, r.ip, r.title, r.url, r.icp, ...(r.technologies ?? [])].filter(Boolean).join(" ").toLowerCase().includes(kw);
    });
  }, [results, filterProvider, filterType, filterStatus, keyword]);

  function selectionKey(id: number, rowKey: string) { return `${id}:${rowKey}`; }

  function toggleRow(r: CyberspaceResult, checked: boolean) {
    setSelected((prev) => {
      const next = new Map(prev);
      const key = selectionKey(batchID, r.row_key);
      if (checked) {
        if (next.size >= 200 && !next.has(key)) { toast.warning("单次最多选择 200 行"); return prev; }
        next.set(key, { batchID, row: r });
      } else next.delete(key);
      return next;
    });
  }

  function toggleAll(checked: boolean) {
    setSelected((prev) => {
      const next = new Map(prev);
      if (!checked) {
        for (const r of filtered) next.delete(selectionKey(batchID, r.row_key));
      } else {
        for (const r of filtered) {
          if (next.size >= 200 && !next.has(selectionKey(batchID, r.row_key))) break;
          next.set(selectionKey(batchID, r.row_key), { batchID, row: r });
        }
      }
      return next;
    });
  }

  const selectedRows = Array.from(selected.values());
  const currentSelected = new Map(Array.from(selected.values()).filter((v) => v.batchID === batchID).map((v) => [v.row.row_key, v.row]));
  const enabledCount = providers.filter((p) => p.enabled && p.api_key_set).length;
  const examples = Array.from(new Set(selectedProviders.flatMap((p) => SYNTAX_EXAMPLES[p] ?? []))).slice(0, 4);

  return (
    <div className="space-y-4 p-4 md:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 font-semibold text-xl"><Globe2 className="size-5" /> 网络空间搜索</h1>
          <p className="mt-1 text-muted-foreground text-sm">统一检索 FOFA / Hunter / Quake / ZoomEye / Shodan，结果可追溯、可入库、可监控。</p>
        </div>
        <Badge variant={enabledCount ? "secondary" : "outline"}>{enabledCount} 个数据源可用</Badge>
      </div>

      <div className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/5 p-3 text-xs">
        <ShieldAlert className="mt-0.5 size-4 shrink-0 text-amber-600" />
        <span>测绘结果仅是外部暴露面线索，<b>不等于授权范围</b>。导入默认只登记资产/任务线索，不会自动扩大任务授权；请仅对已获明确授权的目标开展测试。</span>
      </div>

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="search"><Search className="mr-1 size-3.5" /> 搜索台</TabsTrigger>
          <TabsTrigger value="favorites"><Bookmark className="mr-1 size-3.5" /> 收藏 / 监控</TabsTrigger>
          <TabsTrigger value="history"><HistoryIcon /> 历史批次</TabsTrigger>
          <TabsTrigger value="providers"><Sparkles className="mr-1 size-3.5" /> 数据源</TabsTrigger>
        </TabsList>

        <TabsContent value="search" className="space-y-4">
          <Card>
            <CardContent className="space-y-3 pt-5">
              <div className="flex flex-wrap gap-3">
                {providers.map((p) => (
                  <label key={p.name} htmlFor={`cyberspace-provider-${p.name}`} className={`flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs ${!p.enabled || !p.api_key_set ? "opacity-50" : ""}`} title={!p.enabled ? "数据源已禁用" : !p.api_key_set ? "尚未配置 API Key" : undefined}>
                    <Checkbox
                      id={`cyberspace-provider-${p.name}`}
                      checked={selectedProviders.includes(p.name)}
                      disabled={!p.enabled || !p.api_key_set}
                      onCheckedChange={(v) => setSelectedProviders((prev) => v ? [...new Set([...prev, p.name])] : prev.filter((x) => x !== p.name))}
                    />
                    {p.title}
                  </label>
                ))}
              </div>
              <div className="flex flex-col gap-2 lg:flex-row">
                <Input className="font-mono text-xs" value={query} onChange={(e) => setQuery(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && !searching) void runSearch(1); }} placeholder="输入测绘查询语法" />
                <Button onClick={() => runSearch(1)} disabled={searching} className="lg:w-32">{searching ? <ChevronRight className="mr-1 size-4 animate-pulse" /> : <Search className="mr-1 size-4" />}{searching ? "查询中" : "搜索"}</Button>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="text-muted-foreground">语法示例：</span>
                {examples.map((example) => <button type="button" key={example} className="rounded bg-muted px-1.5 py-0.5 font-mono hover:bg-muted/70" onClick={() => setQuery(example)}>{example}</button>)}
                <span className="text-muted-foreground">不同引擎语法不通用，示例按所选源取交集展示。</span>
              </div>
            </CardContent>
          </Card>

          {statuses.length > 0 && (
            <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-5">
              {statuses.map((st) => (
                <Card key={st.provider} className={st.ok ? "" : "border-red-500/40"}>
                  <CardContent className="p-3 text-xs">
                    <div className="flex items-center justify-between"><b>{st.provider}</b><Badge variant={st.ok ? "secondary" : "destructive"}>{st.ok ? `${st.count} 条` : "失败"}</Badge></div>
                    <div className="mt-1 text-muted-foreground">{st.ok ? `总量 ${st.total} · ${st.latency_ms}ms ${st.quota ?? ""}` : st.error}</div>
                  </CardContent>
                </Card>
              ))}
            </div>
          )}

          {batchID > 0 && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <Input className="h-8 w-56 text-xs" value={keyword} onChange={(e) => setKeyword(e.target.value)} placeholder="筛选 host/IP/标题/组件" />
                <Select value={filterProvider} onValueChange={setFilterProvider}>
                  <SelectTrigger className="h-8 w-36 text-xs"><SelectValue placeholder="全部来源" /></SelectTrigger>
                  <SelectContent><SelectItem value="all">全部来源</SelectItem>{Array.from(new Set(results.map((r) => r.provider))).map((p) => <SelectItem key={p} value={p}>{p}</SelectItem>)}</SelectContent>
                </Select>
                <Select value={filterType} onValueChange={setFilterType}>
                  <SelectTrigger className="h-8 w-28 text-xs"><SelectValue placeholder="类型" /></SelectTrigger>
                  <SelectContent><SelectItem value="all">全部类型</SelectItem><SelectItem value="domain">域名</SelectItem><SelectItem value="ip">IP</SelectItem><SelectItem value="service">服务</SelectItem></SelectContent>
                </Select>
                <Input className="h-8 w-24 text-xs" value={filterStatus === "all" ? "" : filterStatus} onChange={(e) => setFilterStatus(e.target.value || "all")} placeholder="状态码" />
                <span className="text-muted-foreground text-xs">显示 {filtered.length} / {results.length} 条 · 批次 #{batchID}</span>
                <div className="ml-auto flex items-center gap-2">
                  <Button size="sm" variant="outline" disabled={selectedRows.length === 0} onClick={() => setDialog("import")}><Download className="mr-1 size-3.5" /> 导入资产（{selected.size}）</Button>
                  <Button size="sm" disabled={selectedRows.length === 0} onClick={() => setDialog("task")}>创建侦察任务（{selected.size}）</Button>
                </div>
              </div>
              <ResultsTable rows={filtered} selected={currentSelected} onToggle={toggleRow} onToggleAll={toggleAll} />
              <div className="flex items-center justify-between text-xs">
                <span className="text-muted-foreground">第 {page} 页 · 每页 {pageSize} 条（每源独立分页）</span>
                <div className="flex items-center gap-2">
                  <Select value={String(pageSize)} onValueChange={(v) => { setPageSize(Number(v)); }}>
                    <SelectTrigger className="h-8 w-24"><SelectValue /></SelectTrigger>
                    <SelectContent><SelectItem value="20">20 / 页</SelectItem><SelectItem value="50">50 / 页</SelectItem><SelectItem value="100">100 / 页</SelectItem></SelectContent>
                  </Select>
                  <Button size="sm" variant="outline" disabled={page <= 1 || searching} onClick={() => runSearch(page - 1)}><ChevronLeft className="size-3.5" /> 上一页</Button>
                  <Button size="sm" variant="outline" disabled={searching || !statuses.some((s) => s.has_more)} onClick={() => runSearch(page + 1)}>下一页 <ChevronRight className="size-3.5" /></Button>
                </div>
              </div>
            </div>
          )}
        </TabsContent>

        <TabsContent value="favorites"><FavoritesPanel favorites={favorites} onChanged={() => { void loadFavorites(); }} onOpenBatch={openBatch} /></TabsContent>
        <TabsContent value="history"><HistoryPanel onOpenBatch={openBatch} /></TabsContent>
        <TabsContent value="providers"><ProvidersPanel providers={providers} loading={providersLoading} onChanged={loadProviders} /></TabsContent>
      </Tabs>

      <ImportDialog open={dialog !== null} onOpenChange={(v) => !v && setDialog(null)} selections={selectedRows} mode={dialog ?? "import"} onImported={(keys) => setSelected((prev) => { const next = new Map(prev); for (const key of keys) next.delete(key); return next; })} />
    </div>
  );
}

function HistoryIcon() {
  return <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="mr-1 size-3.5" aria-hidden="true"><title>历史批次</title><path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8" /><path d="M3 3v5h5" /><path d="M12 7v5l4 2" /></svg>;
}
