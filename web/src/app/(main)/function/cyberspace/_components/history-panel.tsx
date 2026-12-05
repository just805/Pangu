"use client";

import * as React from "react";
import { ChevronLeft, ChevronRight, History } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { CyberspaceBatch } from "@/lib/cyberspace-types";
import { errorText } from "./providers-panel";
import { fmtTime } from "./favorites-panel";
import { toast } from "sonner";

export function HistoryPanel({ onOpenBatch }: { onOpenBatch: (id: number) => void }) {
  const [batches, setBatches] = React.useState<CyberspaceBatch[]>([]);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(true);
  const [page, setPage] = React.useState(0);
  const pageSize = 20;

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const resp = await api.cyberspaceBatches(pageSize, page * pageSize);
      setBatches(resp.batches);
      setTotal(resp.total);
    } catch (e) {
      toast.error(`加载历史失败：${errorText(e)}`);
    } finally {
      setLoading(false);
    }
  }, [page]);

  React.useEffect(() => { void load(); }, [load]);

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between text-sm">
        <span className="text-muted-foreground">共 {total} 个查询批次；结果快照可回溯。</span>
        <Button variant="outline" size="sm" onClick={load}>刷新</Button>
      </div>
      <div className="rounded-md border">
        <Table>
          <TableHeader><TableRow><TableHead>ID</TableHead><TableHead>查询</TableHead><TableHead>数据源</TableHead><TableHead>结果</TableHead><TableHead>状态</TableHead><TableHead>时间</TableHead><TableHead /></TableRow></TableHeader>
          <TableBody>
            {loading && <TableRow><TableCell colSpan={7} className="py-8 text-center text-muted-foreground">加载中…</TableCell></TableRow>}
            {!loading && batches.length === 0 && <TableRow><TableCell colSpan={7} className="py-8 text-center text-muted-foreground"><History className="mx-auto mb-2 size-5" />暂无查询历史</TableCell></TableRow>}
            {batches.map((b) => (
              <TableRow key={b.id}>
                <TableCell>#{b.id}</TableCell>
                <TableCell className="max-w-[360px] truncate font-mono text-xs" title={b.query}>{b.query}</TableCell>
                <TableCell className="text-xs">{b.providers.join(", ")}</TableCell>
                <TableCell>{b.result_count}</TableCell>
                <TableCell><Badge variant={b.status === "failed" ? "destructive" : b.status === "partial" ? "secondary" : "outline"}>{b.status}</Badge></TableCell>
                <TableCell className="whitespace-nowrap text-xs">{fmtTime(b.created_at)}</TableCell>
                <TableCell><Button size="sm" variant="ghost" onClick={() => onOpenBatch(b.id)}>查看 <ChevronRight className="size-3.5" /></Button></TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      <div className="flex items-center justify-between text-xs">
        <span className="text-muted-foreground">第 {page + 1} 页 · 每页 {pageSize} 条</span>
        <div className="flex gap-2">
          <Button size="sm" variant="outline" disabled={page === 0 || loading} onClick={() => setPage((p) => Math.max(0, p - 1))}><ChevronLeft className="size-3.5" /> 上一页</Button>
          <Button size="sm" variant="outline" disabled={loading || (page + 1) * pageSize >= total} onClick={() => setPage((p) => p + 1)}>下一页 <ChevronRight className="size-3.5" /></Button>
        </div>
      </div>
    </div>
  );
}
