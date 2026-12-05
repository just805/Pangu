"use client";

import * as React from "react";
import { Eye, ExternalLink } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { CyberspaceResult } from "@/lib/cyberspace-types";

export function ResultsTable({
  rows,
  selected,
  onToggle,
  onToggleAll,
}: {
  rows: CyberspaceResult[];
  selected: Map<string, CyberspaceResult>;
  onToggle: (r: CyberspaceResult, checked: boolean) => void;
  onToggleAll: (checked: boolean) => void;
}) {
  const [raw, setRaw] = React.useState<CyberspaceResult | null>(null);
  const allChecked = rows.length > 0 && rows.every((r) => selected.has(r.row_key));
  return (
    <>
      <div className="overflow-x-auto rounded-md border">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-9"><Checkbox checked={allChecked} onCheckedChange={(v) => onToggleAll(v === true)} aria-label="选择当前结果" /></TableHead>
              <TableHead className="w-20">源</TableHead>
              <TableHead>主机 / URL</TableHead>
              <TableHead>IP / 端口</TableHead>
              <TableHead>标题 / 组件</TableHead>
              <TableHead className="w-16">状态</TableHead>
              <TableHead>地区</TableHead>
              <TableHead className="w-16">原始</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.length === 0 && <TableRow><TableCell colSpan={8} className="py-10 text-center text-muted-foreground text-sm">没有符合筛选条件的结果</TableCell></TableRow>}
            {rows.map((r) => (
              <TableRow key={r.row_key} data-state={selected.has(r.row_key) ? "selected" : undefined}>
                <TableCell><Checkbox checked={selected.has(r.row_key)} onCheckedChange={(v) => onToggle(r, v === true)} aria-label={`选择 ${r.host || r.ip}`} /></TableCell>
                <TableCell><Badge variant="outline">{r.provider}</Badge></TableCell>
                <TableCell className="max-w-[300px]">
                  <div className="truncate font-medium text-xs" title={r.host || r.url}>{r.host || r.domain || "—"}</div>
                  {r.url && <a href={r.url} target="_blank" rel="noreferrer" className="inline-flex max-w-full items-center gap-1 truncate text-muted-foreground text-xs hover:text-foreground"><span className="truncate">{r.url}</span><ExternalLink className="size-3 shrink-0" /></a>}
                </TableCell>
                <TableCell className="whitespace-nowrap text-xs">{r.ip || "—"}{r.port ? <span className="text-muted-foreground">:{r.port}</span> : null}{r.protocol ? <div className="text-muted-foreground">{r.protocol}</div> : null}</TableCell>
                <TableCell className="max-w-[280px]">
                  <div className="truncate text-xs" title={r.title}>{r.title || "—"}</div>
                  {r.technologies && r.technologies.length > 0 && <div className="truncate text-muted-foreground text-xs" title={r.technologies.join(", ")}>{r.technologies.slice(0, 4).join(" · ")}</div>}
                </TableCell>
                <TableCell className="text-xs">{r.status_code || "—"}</TableCell>
                <TableCell className="whitespace-nowrap text-xs">{[r.country, r.region, r.city].filter(Boolean).join(" / ") || "—"}</TableCell>
                <TableCell><Button size="icon" variant="ghost" onClick={() => setRaw(r)} aria-label="查看原始记录"><Eye className="size-4" /></Button></TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      <Dialog open={!!raw} onOpenChange={(v) => !v && setRaw(null)}>
        <DialogContent className="max-h-[85vh] max-w-3xl overflow-y-auto">
          <DialogHeader><DialogTitle>原始记录 · {raw?.provider}</DialogTitle></DialogHeader>
          <pre className="overflow-x-auto rounded-md bg-muted p-3 text-xs leading-relaxed">{JSON.stringify(raw?.raw ?? raw, null, 2)}</pre>
        </DialogContent>
      </Dialog>
    </>
  );
}
