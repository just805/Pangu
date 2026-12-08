"use client";

import * as React from "react";

import { GitBranch, Loader2, RefreshCw, ScanSearch } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { api, type CodeAsset, type CodeAssetDetail } from "@/lib/api";

function shortCommit(c?: string): string {
  const s = (c ?? "").trim();
  return s ? s.slice(0, 10) : "";
}

function scannerText(m?: Record<string, number>): string {
  if (!m) return "—";
  const parts = Object.entries(m).map(([k, v]) => `${k} ${v}`);
  return parts.length ? parts.join(" · ") : "—";
}

export default function CodeAssetsPage() {
  const [assets, setAssets] = React.useState<CodeAsset[]>([]);
  const [activeId, setActiveId] = React.useState<number | null>(null);
  const [detail, setDetail] = React.useState<CodeAssetDetail | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [detailLoading, setDetailLoading] = React.useState(false);
  const [error, setError] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const r = await api.codeAssets();
      setAssets(r.assets ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const openDetail = async (id: number) => {
    setActiveId(id);
    setDetailLoading(true);
    try {
      setDetail(await api.codeAsset(id));
    } catch (e) {
      setDetail(null);
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setDetailLoading(false);
    }
  };

  const copyScanHint = (a: CodeAsset) => {
    const base = (a.last_scan_commit ?? "").trim();
    const text = base
      ? `对代码资产 #${a.id}（${a.name}）做增量扫描：code_scan_plan(code_asset_id=${a.id}) 不传 base，会自动从基线 ${base} 增量；跑完用 code_scan_ingest 入库并前移基线。`
      : `对代码资产 #${a.id}（${a.name}）先做一次全量扫描建立基线：code_scan_plan(code_asset_id=${a.id}, full=true)，跑完用 code_scan_ingest 入库（会自动记录基线）。`;
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(text).then(
        () => toast.success("已复制扫描指令"),
        () => toast.error("复制失败"),
      );
    }
  };

  const selected = assets.find((a) => a.id === activeId) ?? null;

  return (
    <div className="flex flex-col gap-4 p-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-semibold">代码资产</h1>
          <p className="text-sm text-muted-foreground">
            静态扫描结果与增量基线。登记 / 扫描 / 入库由 Agent 工具完成，本页只读。
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
          {loading ? <Loader2 className="size-4 animate-spin" /> : <RefreshCw className="size-4" />}
          刷新
        </Button>
      </div>

      {error && <div className="text-sm text-destructive">{error}</div>}

      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)]">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">仓库 / 源码包（共 {assets.length} 个）</CardTitle>
          </CardHeader>
          <CardContent>
            {assets.length === 0 && !loading ? (
              <div className="py-8 text-center text-sm text-muted-foreground">
                暂无代码资产。让 Agent 用 code_asset_register 登记后再扫描。
              </div>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>名称</TableHead>
                    <TableHead>类型</TableHead>
                    <TableHead>增量基线</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {assets.map((a) => (
                    <TableRow
                      key={a.id}
                      className={`cursor-pointer ${a.id === activeId ? "bg-muted/60" : ""}`}
                      onClick={() => void openDetail(a.id)}
                    >
                      <TableCell>
                        <div className="font-medium">{a.name}</div>
                        <div className="max-w-[240px] truncate text-xs text-muted-foreground" title={a.location}>
                          {a.location || "—"}
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge variant="secondary">{a.kind === "archive" ? "源码包" : "仓库"}</Badge>
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {a.last_scan_commit ? (
                          <span title={a.last_scan_commit}>{shortCommit(a.last_scan_commit)}</span>
                        ) : (
                          <span className="text-muted-foreground">无（需先全量扫描）</span>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-2 text-sm">
              <ScanSearch className="size-4" />
              {selected ? selected.name : "资产详情"}
            </CardTitle>
          </CardHeader>
          <CardContent>
            {!selected ? (
              <div className="py-8 text-center text-sm text-muted-foreground">选择左侧代码资产查看扫描概况。</div>
            ) : detailLoading ? (
              <div className="flex justify-center py-8">
                <Loader2 className="size-5 animate-spin text-muted-foreground" />
              </div>
            ) : detail ? (
              <div className="flex flex-col gap-3">
                <div className="rounded-md border bg-muted/30 p-3 text-xs">
                  <div className="flex items-center gap-2 font-medium">
                    <GitBranch className="size-4" />
                    增量扫描
                  </div>
                  {detail.asset.last_scan_commit ? (
                    <p className="mt-1 text-muted-foreground">
                      基线 <span className="font-mono">{shortCommit(detail.asset.last_scan_commit)}</span>：
                      下次让 Agent 调 <code>code_scan_plan(code_asset_id={detail.asset.id})</code>（不传 base）
                      即自动从基线增量。
                    </p>
                  ) : (
                    <p className="mt-1 text-muted-foreground">
                      尚无基线：先做一次全量扫描并在 <code>code_scan_ingest</code> 入库，系统会自动记录基线。
                    </p>
                  )}
                  <div className="mt-2">
                    <Button size="sm" variant="outline" onClick={() => copyScanHint(detail.asset)}>
                      复制扫描指令
                    </Button>
                  </div>
                </div>

                <div className="grid grid-cols-3 gap-2 text-xs">
                  <div className="rounded-md border p-2">
                    <div className="text-muted-foreground">线索总数</div>
                    <div className="text-lg font-semibold">{detail.summary?.total ?? 0}</div>
                  </div>
                  <div className="rounded-md border p-2">
                    <div className="text-muted-foreground">按扫描器</div>
                    <div className="truncate" title={scannerText(detail.summary?.by_scanner)}>
                      {scannerText(detail.summary?.by_scanner)}
                    </div>
                  </div>
                  <div className="rounded-md border p-2">
                    <div className="text-muted-foreground">高危及以上</div>
                    <div className="text-lg font-semibold">
                      {(detail.summary?.by_severity?.critical ?? 0) + (detail.summary?.by_severity?.high ?? 0)}
                    </div>
                  </div>
                </div>

                <div>
                  <div className="mb-1 text-xs text-muted-foreground">扫描线索（最多 50 条）</div>
                  {detail.sinks.length === 0 ? (
                    <div className="py-4 text-center text-sm text-muted-foreground">暂无扫描结果。</div>
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>等级</TableHead>
                          <TableHead>规则</TableHead>
                          <TableHead>位置</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {detail.sinks.map((s, i) => (
                          <TableRow key={s.id ?? i}>
                            <TableCell className="uppercase text-xs">{s.severity}</TableCell>
                            <TableCell className="max-w-[160px] truncate text-xs" title={s.rule_id}>
                              {s.rule_id}
                            </TableCell>
                            <TableCell className="max-w-[220px] truncate font-mono text-xs" title={s.file_path}>
                              {s.file_path}
                              {s.line_start ? `:${s.line_start}` : ""}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  )}
                </div>
              </div>
            ) : (
              <div className="py-8 text-center text-sm text-muted-foreground">加载失败。</div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
