"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { AlertTriangle, ArrowRight, ShieldAlert } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Company, LLMProfile, Task } from "@/lib/types";
import type { CyberspaceImportResult, CyberspaceResult } from "@/lib/cyberspace-types";
import { errorText } from "./providers-panel";

type Selection = { batchID: number; row: CyberspaceResult };

function selectionKey(s: Selection): string { return `${s.batchID}:${s.row.row_key}`; }

function groupSelections(items: Selection[]): { batchID: number; keys: string[] }[] {
  const groups = new Map<number, string[]>();
  for (const item of items) {
    const keys = groups.get(item.batchID) ?? [];
    keys.push(item.row.row_key);
    groups.set(item.batchID, keys);
  }
  return Array.from(groups, ([batchID, keys]) => ({ batchID, keys }));
}

function mergeResults(results: CyberspaceImportResult[]): CyberspaceImportResult {
  const merged: CyberspaceImportResult = { requested: 0, created: 0, existing: 0, attached: 0, scope_added: 0, errors: 0, rows: [], warnings: [] };
  for (const r of results) {
    merged.requested += r.requested;
    merged.created += r.created;
    merged.existing += r.existing;
    merged.attached += r.attached;
    merged.scope_added += r.scope_added;
    merged.errors += r.errors;
    merged.rows.push(...(r.rows ?? []));
    merged.warnings?.push(...(r.warnings ?? []));
  }
  return merged;
}

export function ImportDialog({
  open,
  onOpenChange,
  selections,
  mode,
  onDone,
  onImported,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  selections: { batchID: number; row: CyberspaceResult }[];
  mode: "import" | "task";
  onDone?: () => void;
  onImported?: (keys: string[]) => void;
}) {
  const router = useRouter();
  const [selectionSnapshot, setSelectionSnapshot] = React.useState<Selection[]>(selections);
  const rows = React.useMemo(() => selectionSnapshot.map((s) => s.row), [selectionSnapshot]);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [companyID, setCompanyID] = React.useState("");
  const [taskID, setTaskID] = React.useState("");
  const [addScope, setAddScope] = React.useState(false);
  const [rootScope, setRootScope] = React.useState(false);
  const [addCompanyScope, setAddCompanyScope] = React.useState(false);
  const [companyRoot, setCompanyRoot] = React.useState(false);
  const [authorized, setAuthorized] = React.useState(false);
  const [companyAuthorized, setCompanyAuthorized] = React.useState(false);
  const [llmProfileID, setLlmProfileID] = React.useState("");
  const [timeoutMinutes, setTimeoutMinutes] = React.useState(0);
  const [seedFirstIntent, setSeedFirstIntent] = React.useState(false);
  const [startPaused, setStartPaused] = React.useState(false);
  const [name, setName] = React.useState("测绘侦察任务");
  const [goal, setGoal] = React.useState("对本次授权范围内的测绘资产进行攻击面梳理与漏洞验证；范围外目标只记录，不测试。");
  const [submitting, setSubmitting] = React.useState(false);
  const [result, setResult] = React.useState<CyberspaceImportResult | null>(null);
  const [preview, setPreview] = React.useState<CyberspaceImportResult | null>(null);
  const [previewing, setPreviewing] = React.useState(false);
  const [createdTaskID, setCreatedTaskID] = React.useState<number | null>(null);
  const requestID = React.useRef("");
  const selectionsRef = React.useRef(selections);

  React.useEffect(() => {
    selectionsRef.current = selections;
  }, [selections]);

  React.useEffect(() => {
    if (!open) return;
    setResult(null);
    setPreview(null);
    setSelectionSnapshot(selectionsRef.current);
    setCreatedTaskID(null);
    setAuthorized(false);
    setAddScope(false);
    setRootScope(false);
    setAddCompanyScope(false);
    setCompanyRoot(false);
    setCompanyAuthorized(false);
    setLlmProfileID("");
    setTimeoutMinutes(0);
    setSeedFirstIntent(false);
    setStartPaused(false);
    setTaskID("");
    setCompanyID("");
    requestID.current = newRequestID();
    void api.companies().then(setCompanies).catch(() => setCompanies([]));
    void api.llmProfiles().then(setProfiles).catch(() => setProfiles([]));
    void api.tasks().then((r) => setTasks(r.tasks.filter((t) => !["done", "failed", "timeout"].includes(t.status)))).catch(() => setTasks([]));
  // Capture once per opening; parent selection cleanup after success must not
  // rewrite the receipt into "0 rows". eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  function validateOptions(): string | null {
    if (rows.length === 0) return "请至少选择一行";
    if (mode === "task" && new Set(selectionSnapshot.map((s) => s.batchID)).size !== 1) return "创建侦察任务只能选择同一个批次的结果";
    if (addScope && !authorized) return "扩大任务授权范围前必须确认目标已获授权";
    if (mode === "import" && addScope && !taskID) return "请选择要加入范围的任务";
    if (addCompanyScope && !companyID) return "请选择要同步范围的企业";
    if (addCompanyScope && !companyAuthorized) return "同步企业范围前必须确认企业授权";
    return null;
  }

  function importOptions(id: number, rowKeys: string[]) {
    return {
      batch_id: id,
      row_keys: rowKeys,
      company_id: companyID ? Number(companyID) : undefined,
      task_id: mode === "import" && taskID ? Number(taskID) : undefined,
      add_to_scope: addScope,
      confirm_scope: addScope && authorized,
      scope_root: rootScope,
      add_company_scope: addCompanyScope,
      confirm_company_scope: addCompanyScope && companyAuthorized,
      company_scope_root: companyRoot,
    };
  }

  async function previewImport() {
    const invalid = validateOptions();
    if (invalid) return toast.error(invalid);
    setPreviewing(true);
    try {
      const groups = groupSelections(selectionSnapshot);
      const previews = await Promise.all(groups.map((g) => api.cyberspaceImportPreview(importOptions(g.batchID, g.keys))));
      const merged = mergeResults(previews);
      setPreview(merged);
    } catch (e) {
      toast.error(`预览失败：${errorText(e)}`);
    } finally {
      setPreviewing(false);
    }
  }

  async function submit() {
    const invalid = validateOptions();
    if (invalid) return toast.error(invalid);
    setSubmitting(true);
    try {
      if (mode === "task") {
        const group = groupSelections(selectionSnapshot)[0];
        const resp = await api.cyberspaceCreateTask({
          request_id: requestID.current,
          batch_id: group.batchID,
          row_keys: group.keys,
          name,
          goal,
          company_ids: companyID ? [Number(companyID)] : [],
          llm_profile_ids: llmProfileID ? [Number(llmProfileID)] : [],
          timeout_seconds: Math.max(0, Math.round(timeoutMinutes * 60)),
          seed_first_intent: seedFirstIntent,
          start_paused: startPaused,
          authorized,
          add_to_scope: authorized && addScope,
          scope_root: rootScope,
          add_company_scope: addCompanyScope,
          confirm_company_scope: addCompanyScope && companyAuthorized,
          company_scope_root: companyRoot,
        });
        setResult(resp.import ?? { requested: 0, created: 0, existing: 0, attached: 0, scope_added: 0, errors: 0, rows: [], warnings: ["该请求由旧版本完成，未保存导入回执；可在任务资产页查看关联结果。"] });
        setCreatedTaskID(resp.task_id);
        onImported?.(selectionSnapshot.map(selectionKey));
        toast.success(resp.duplicate ? "已返回此前创建的任务" : startPaused ? "任务已保存为暂停状态，可稍后手动继续" : "任务已创建并进入现有调度流程");
      } else {
        const groups = groupSelections(selectionSnapshot);
        const results: CyberspaceImportResult[] = [];
        const importedKeys: string[] = [];
        const failures: string[] = [];
        for (const group of groups) {
          try {
            const resp = await api.cyberspaceImport(importOptions(group.batchID, group.keys));
            results.push(resp);
            importedKeys.push(...group.keys.map((key) => selectionKey({ batchID: group.batchID, row: { row_key: key } as CyberspaceResult })));
          } catch (e) {
            failures.push(`批次 #${group.batchID}：${errorText(e)}`);
          }
        }
        const merged = mergeResults(results);
        if (failures.length) merged.warnings = [...(merged.warnings ?? []), ...failures];
        setResult(merged);
        if (importedKeys.length) onImported?.(importedKeys);
        if (failures.length) toast.warning(`部分批次失败：${failures.join("；")}`);
        else toast.success(`导入完成：新增 ${merged.created}，已存在 ${merged.existing}，错误 ${merged.errors}`);
      }
      onDone?.();
    } catch (e) {
      toast.error(`操作失败：${errorText(e)}`);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="grid max-h-[90vh] max-w-2xl grid-rows-[auto_minmax(0,1fr)_auto] overflow-hidden">
        <DialogHeader className="shrink-0">
          <DialogTitle>{mode === "task" ? "从测绘结果创建侦察任务" : "导入测绘资产"}</DialogTitle>
          <DialogDescription>
            已选 {rows.length} 行{new Set(selectionSnapshot.map((s) => s.batchID)).size > 1 ? `，跨 ${new Set(selectionSnapshot.map((s) => s.batchID)).size} 个批次，导入时将分批提交` : ""}。单次最多 200 行；默认只写资产台账/任务线索，不改变任务或企业授权范围。
          </DialogDescription>
        </DialogHeader>

        {result ? (
          <div className="space-y-4">
            <div className="grid grid-cols-3 gap-2 text-center text-sm">
              <Stat label="新增资产" value={result.created} />
              <Stat label="已存在" value={result.existing} />
              <Stat label="关联任务" value={result.attached} />
              <Stat label="范围新增" value={result.scope_added} />
              <Stat label="错误" value={result.errors} />
              <Stat label="提交行数" value={result.requested} />
            </div>
            {result.warnings && result.warnings.length > 0 && (
              <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
                <div className="mb-1 flex items-center gap-1 font-medium"><AlertTriangle className="size-3.5" /> 部分项目需要注意</div>
                <ul className="list-disc space-y-1 pl-5">{result.warnings.slice(0, 20).map((w, i) => <li key={`${w}-${i}`}>{w}</li>)}</ul>
              </div>
            )}
            {createdTaskID && (
              <Button onClick={() => router.push(`/function/tasks/detail?id=${createdTaskID}`)}>
                打开任务 #{createdTaskID} <ArrowRight className="ml-1 size-4" />
              </Button>
            )}
          </div>
        ) : (
          <div className="min-h-0 space-y-4 overflow-y-auto pr-1">
            {preview && (
              <div className="rounded-md border bg-muted/40 p-3 text-xs">
                <div className="mb-2 font-medium">导入预览（尚未写入）：{preview.rows.length} 行可处理</div>
                <div className="max-h-28 space-y-1 overflow-y-auto">
                  {preview.rows.map((row, index) => (
                    <div key={`${row.row_key}-${index}`} className="flex justify-between gap-2">
                      <span className="truncate font-mono">{row.row_key.slice(0, 12)}…</span>
                      <span>{row.scope ? `任务范围 ${row.scope}` : row.company_scope ? `企业范围 ${row.company_scope}` : row.status}{row.message ? ` · ${row.message}` : ""}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
            <div className="max-h-36 space-y-1 overflow-y-auto rounded-md border p-2 text-xs">
              {selectionSnapshot.slice(0, 50).map((s) => (
                <div key={selectionKey(s)} className="flex items-center justify-between gap-2">
                  <span className="truncate">{s.row.url || `${s.row.host || s.row.ip}:${s.row.port || ""}`}</span>
                  <Badge variant="outline" className="shrink-0">{s.row.provider}</Badge>
                </div>
              ))}
              {rows.length > 50 && <div className="text-muted-foreground">…另有 {rows.length - 50} 行</div>}
            </div>

            {mode === "task" && (
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label>任务名称</Label>
                  <Input value={name} onChange={(e) => setName(e.target.value)} />
                </div>
                <div className="space-y-1.5">
                  <Label>关联企业（可选）</Label>
                  <Select value={companyID} onValueChange={setCompanyID}>
                    <SelectTrigger><SelectValue placeholder="不关联企业" /></SelectTrigger>
                    <SelectContent>
                      {companies.map((c) => <SelectItem key={c.id} value={String(c.id)}>{c.name}</SelectItem>)}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1.5 sm:col-span-2">
                  <Label>任务目标</Label>
                  <Textarea rows={3} value={goal} onChange={(e) => setGoal(e.target.value)} />
                </div>
                <div className="space-y-1.5">
                  <Label>LLM 配置（可选）</Label>
                  <Select value={llmProfileID} onValueChange={setLlmProfileID}>
                    <SelectTrigger><SelectValue placeholder="使用全局激活配置" /></SelectTrigger>
                    <SelectContent>
                      {profiles.map((p) => <SelectItem key={p.id} value={String(p.id)}>{p.name}{p.is_default ? "（默认）" : ""}</SelectItem>)}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1.5">
                  <Label>任务超时（分钟，0=不限）</Label>
                  <Input type="number" min={0} max={10080} value={timeoutMinutes} onChange={(e) => setTimeoutMinutes(Math.max(0, Number(e.target.value)))} />
                </div>
                <label htmlFor="cyberspace-seed-intent" className="flex items-start gap-2 text-xs">
                  <Checkbox id="cyberspace-seed-intent" checked={seedFirstIntent} onCheckedChange={(v) => setSeedFirstIntent(v === true)} />
                  <span>创建后直接下发种子意图（否则先进行第 0 轮目标拆解）</span>
                </label>
                <label htmlFor="cyberspace-start-paused" className="flex items-start gap-2 text-xs">
                  <Checkbox id="cyberspace-start-paused" checked={startPaused} onCheckedChange={(v) => setStartPaused(v === true)} />
                  <span>保存为暂停任务，不立即拆解/进入调度；之后可在任务页手动“继续”，并发满时仍按现有队列等待。</span>
                </label>
              </div>
            )}

            {mode === "import" && (
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label>关联企业（可选）</Label>
                  <Select value={companyID} onValueChange={setCompanyID}>
                    <SelectTrigger><SelectValue placeholder="仅全球资产台账" /></SelectTrigger>
                    <SelectContent>
                      {companies.map((c) => <SelectItem key={c.id} value={String(c.id)}>{c.name}</SelectItem>)}
                    </SelectContent>
                  </Select>
                  <p className="text-muted-foreground text-xs">默认仅记录企业归属意向，不写企业范围；如需同步，必须在下方单独确认。</p>
                </div>
                <div className="space-y-1.5">
                  <Label>关联已有任务（可选）</Label>
                  <Select value={taskID} onValueChange={setTaskID}>
                    <SelectTrigger><SelectValue placeholder="不关联任务" /></SelectTrigger>
                    <SelectContent>
                      {tasks.map((t) => <SelectItem key={t.id} value={String(t.id)}>#{t.id} {t.name || t.description?.slice(0, 40)}</SelectItem>)}
                    </SelectContent>
                  </Select>
                </div>
              </div>
            )}

            <div className="space-y-3 rounded-md border border-amber-500/40 bg-amber-500/5 p-3">
              <div className="flex items-start gap-2 text-sm">
                <ShieldAlert className="mt-0.5 size-4 shrink-0 text-amber-600" />
                <div>
                  <div className="font-medium">测绘结果 ≠ 授权范围</div>
                  <p className="mt-1 text-muted-foreground text-xs">
                    不勾选扩权时，仅登记为资产/任务线索。平台不会因为查询到了目标就允许对其测试。
                  </p>
                </div>
              </div>
              {((mode === "task") || taskID) && (
                <label htmlFor="cyberspace-authorized" className="flex items-start gap-2 text-sm">
                  <Checkbox id="cyberspace-authorized" checked={authorized} onCheckedChange={(v) => setAuthorized(v === true)} />
                  <span>我确认所选目标均属于本次已授权测试范围，并理解域名范围的匹配语义。</span>
                </label>
              )}
              {((mode === "task") || taskID) && (
                <label htmlFor="cyberspace-add-scope" className="flex items-start gap-2 text-sm">
                  <Checkbox id="cyberspace-add-scope" checked={addScope} onCheckedChange={(v) => setAddScope(v === true)} disabled={!authorized} />
                  <span>同时把所选主机/IP 加入任务授权范围（默认精确主机；不会自动加入整段 C 段）。</span>
                </label>
              )}
              {addScope && (
                <label htmlFor="cyberspace-root-scope" className="ml-6 flex items-start gap-2 text-xs">
                  <Checkbox id="cyberspace-root-scope" checked={rootScope} onCheckedChange={(v) => setRootScope(v === true)} />
                  <span>对域名使用根域范围（同根域及其子域均可能被视为范围内）。不勾选则只加入完整主机名。</span>
                </label>
              )}
              {companyID && (
                <div className="space-y-2 border-t border-amber-500/20 pt-2">
                  <label htmlFor="cyberspace-company-authorized" className="flex items-start gap-2 text-sm">
                    <Checkbox id="cyberspace-company-authorized" checked={companyAuthorized} onCheckedChange={(v) => setCompanyAuthorized(v === true)} />
                    <span>我确认该企业及所选目标的企业级授权，理解企业范围会影响资产归属。</span>
                  </label>
                  <label htmlFor="cyberspace-add-company-scope" className="flex items-start gap-2 text-sm">
                    <Checkbox id="cyberspace-add-company-scope" checked={addCompanyScope} onCheckedChange={(v) => setAddCompanyScope(v === true)} disabled={!companyAuthorized} />
                    <span>同时把 IP 或显式根域同步到企业范围；默认不写任何企业范围。</span>
                  </label>
                  {addCompanyScope && (
                    <label htmlFor="cyberspace-company-root-scope" className="ml-6 flex items-start gap-2 text-xs">
                      <Checkbox id="cyberspace-company-root-scope" checked={companyRoot} onCheckedChange={(v) => setCompanyRoot(v === true)} />
                      <span>确认把所选域名扩大为企业根域范围（同根域及子域）。不勾选时，域名行不会写入企业范围并会显示警告。</span>
                    </label>
                  )}
                </div>
              )}
            </div>
          </div>
        )}

        <DialogFooter className="shrink-0 border-t pt-3">
          <Button variant="outline" onClick={() => onOpenChange(false)}>{result ? "关闭" : "取消"}</Button>
          {!result && mode === "import" && <Button variant="secondary" onClick={previewImport} disabled={previewing || submitting}>{previewing ? "预览中…" : "预览"}</Button>}
          {!result && <Button onClick={submit} disabled={submitting || previewing}>{submitting ? "处理中…" : mode === "task" ? "创建任务" : "确认导入"}</Button>}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function Stat({ label, value }: { label: string; value: number }) {
  return <div className="rounded-md border p-2"><div className="font-semibold text-lg">{value}</div><div className="text-muted-foreground text-xs">{label}</div></div>;
}

function newRequestID(): string {
  if (typeof crypto !== "undefined" && "randomUUID" in crypto) return crypto.randomUUID();
  return `cs-${Date.now()}-${Math.random().toString(36).slice(2)}`;
}
