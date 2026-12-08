"use client";

import * as React from "react";

import { Loader2, RefreshCw, ShieldAlert } from "lucide-react";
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
import { api, type PersistenceItem } from "@/lib/api";

const kindCN: Record<string, string> = {
  account: "账号",
  scheduled_task: "计划任务",
  service: "服务",
  autorun: "自启项",
  ssh_key: "SSH 公钥",
  webshell: "WebShell",
  db_object: "数据库对象",
  acl: "域 ACL",
  wmi_subscription: "WMI 订阅",
  other: "其他",
};

const statusCN: Record<string, string> = {
  pending: "待清除",
  cleaned: "已清除·待复核",
  verified: "已验证",
  waived: "人工豁免",
};

const statusChip: Record<string, string> = {
  pending: "bg-rose-500/15 text-rose-600 dark:text-rose-400",
  cleaned: "bg-amber-500/15 text-amber-600 dark:text-amber-400",
  verified: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
  waived: "bg-slate-500/15 text-slate-600 dark:text-slate-400",
};

export function PersistenceTab({ taskId }: { taskId: string }) {
  const [items, setItems] = React.useState<PersistenceItem[]>([]);
  const [unresolved, setUnresolved] = React.useState(0);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const r = await api.persistence(taskId);
      setItems(r.items ?? []);
      setUnresolved(r.summary?.unresolved ?? 0);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const [showForm, setShowForm] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [form, setForm] = React.useState({ kind: "scheduled_task", location: "", created_evidence: "", note: "" });

  const submit = async () => {
    if (!form.location.trim() || !form.created_evidence.trim()) {
      toast.error("位置与创建证据必填");
      return;
    }
    setSaving(true);
    try {
      await api.registerPersistence(taskId, form);
      toast.success("已登记");
      setForm({ kind: "scheduled_task", location: "", created_evidence: "", note: "" });
      setShowForm(false);
      void load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  };

  const advance = async (it: PersistenceItem, status: string) => {
    let evidence = "";
    let waiver = "";
    if (status === "cleaned") {
      evidence = window.prompt("请输入清除证据（命令/输出/复核片段）：") ?? "";
      if (!evidence.trim()) return;
    } else if (status === "verified") {
      evidence = window.prompt("请输入只读复核证据（证明该项已不存在）：") ?? "";
      if (!evidence.trim()) return;
    } else if (status === "waived") {
      waiver = window.prompt("请输入人工豁免原因：") ?? "";
      if (!waiver.trim()) return;
    }
    try {
      await api.updatePersistence(taskId, it.id, { status, evidence, waiver_reason: waiver });
      toast.success("状态已更新");
      void load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <div className="flex flex-col gap-3 p-4">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <ShieldAlert className="size-4 text-muted-foreground" />
          <span className="text-sm text-muted-foreground">
            保持项清除清单：临时落地的持久化机制及清除状态（平台不自动删除）
          </span>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => setShowForm((v) => !v)}>
            {showForm ? "取消补登" : "手工补登"}
          </Button>
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
            {loading ? <Loader2 className="size-4 animate-spin" /> : <RefreshCw className="size-4" />}
            刷新
          </Button>
        </div>
      </div>

      {showForm && (
        <Card>
          <CardContent className="flex flex-col gap-2 pt-4">
            <div className="flex flex-wrap gap-2">
              <select
                className="h-8 rounded-md border border-input bg-background px-2 text-sm"
                value={form.kind}
                onChange={(e) => setForm({ ...form, kind: e.target.value })}
              >
                <option value="scheduled_task">计划任务</option>
                <option value="service">服务</option>
                <option value="autorun">自启项</option>
                <option value="ssh_key">SSH 公钥</option>
                <option value="webshell">WebShell</option>
                <option value="account">账号</option>
                <option value="db_object">数据库对象</option>
                <option value="acl">域 ACL</option>
                <option value="other">其他</option>
              </select>
              <input
                className="h-8 min-w-[240px] flex-1 rounded-md border border-input bg-background px-2 text-sm"
                placeholder="位置：主机/路径/服务名/账号（必填）"
                value={form.location}
                onChange={(e) => setForm({ ...form, location: e.target.value })}
              />
            </div>
            <input
              className="h-8 rounded-md border border-input bg-background px-2 text-sm"
              placeholder="创建证据：流量ID/附件ID/sha256/命令输出摘要（必填）"
              value={form.created_evidence}
              onChange={(e) => setForm({ ...form, created_evidence: e.target.value })}
            />
            <input
              className="h-8 rounded-md border border-input bg-background px-2 text-sm"
              placeholder="备注（可选）"
              value={form.note}
              onChange={(e) => setForm({ ...form, note: e.target.value })}
            />
            <div className="flex justify-end">
              <Button size="sm" onClick={() => void submit()} disabled={saving}>
                {saving ? <Loader2 className="size-4 animate-spin" /> : null}
                登记
              </Button>
            </div>
          </CardContent>
        </Card>
      )}

      {unresolved > 0 && (
        <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-600 dark:text-rose-400">
          仍有 {unresolved} 项保持项未清除或未验证，请尽快处置；未处置不得视为完成交付。
        </div>
      )}
      {error && <div className="text-sm text-destructive">{error}</div>}

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">保持项（共 {items.length} 项）</CardTitle>
        </CardHeader>
        <CardContent>
          {items.length === 0 ? (
            <div className="py-8 text-center text-sm text-muted-foreground">暂无保持项登记。</div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>类型</TableHead>
                  <TableHead>位置 / 技术</TableHead>
                  <TableHead>风险</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>证据</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((it) => (
                  <TableRow key={it.id}>
                    <TableCell>{kindCN[it.kind] ?? it.kind}</TableCell>
                    <TableCell className="max-w-[280px] break-all">
                      {it.location}
                      {it.technique ? `（${it.technique}）` : ""}
                    </TableCell>
                    <TableCell className="uppercase">{it.risk}</TableCell>
                    <TableCell>
                      <span className={`rounded px-1.5 py-0.5 text-xs ${statusChip[it.status] ?? ""}`}>
                        {statusCN[it.status] ?? it.status}
                      </span>
                    </TableCell>
                    <TableCell className="max-w-[280px] break-all text-xs text-muted-foreground">
                      {it.status === "waived"
                        ? `豁免：${it.waiver_reason}`
                        : it.cleanup_evidence || it.verify_evidence || it.created_evidence || "—"}
                    </TableCell>
                    <TableCell className="text-right">
                      {it.status === "pending" && (
                        <div className="flex justify-end gap-1">
                          <Button size="sm" variant="outline" onClick={() => void advance(it, "cleaned")}>
                            已清除
                          </Button>
                          <Button size="sm" variant="ghost" onClick={() => void advance(it, "waived")}>
                            豁免
                          </Button>
                        </div>
                      )}
                      {it.status === "cleaned" && (
                        <div className="flex justify-end gap-1">
                          <Button size="sm" variant="outline" onClick={() => void advance(it, "verified")}>
                            已验证
                          </Button>
                          <Button size="sm" variant="ghost" onClick={() => void advance(it, "pending")}>
                            回退
                          </Button>
                        </div>
                      )}
                      {(it.status === "verified" || it.status === "waived") && (
                        <Badge variant="secondary">终态</Badge>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
