"use client";

import * as React from "react";

import { DownloadIcon } from "lucide-react";
import { toast } from "sonner";

import { HttpCodeBlock } from "@/components/http-code-block";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import type {
  EvidenceBodyPreview,
  FindingTraffic,
  FindingTrafficBinding,
  FindingTrafficDetail,
  TrafficEvidenceRole,
} from "@/lib/types";

// 文本正文自动加载上限：绑定通常只有几条、正文几十 KB；超过这个体积
// （大导出流、下载文件）不再自动拉取，提示走「下载完整正文」。
const AUTO_FULL_LIMIT = 2 * 1024 * 1024;

const ROLE_LABELS: Record<TrafficEvidenceRole, string> = {
  baseline: "正常对照",
  proof: "漏洞证明",
  verification: "补充验证",
  supporting: "辅助证据",
};

function downloadBody(findingId: string, bindingId: string, side: "request" | "response", contextTask?: string) {
  void api.downloadFindingTrafficBody(findingId, bindingId, side, contextTask).catch((e: Error) => toast.error(e.message));
}

/** 单侧报文：头块 + 尽可能完整的正文，Burp 可直接粘贴的 wire 格式。 */
export function RawTrafficSide({
  findingId,
  bindingId,
  side,
  head,
  preview,
  contextTask,
}: {
  findingId: string;
  bindingId: string;
  side: "request" | "response";
  head?: string;
  preview: EvidenceBodyPreview;
  contextTask?: string;
}) {
  const [content, setContent] = React.useState(preview.content);
  const [loaded, setLoaded] = React.useState(preview.next_offset);
  const [capped, setCapped] = React.useState(preview.truncated && preview.next_offset >= AUTO_FULL_LIMIT);

  // 首个 8KB 由详情接口带回，这里自动续拉，直到正文完整或触达 2MB 上限。
  React.useEffect(() => {
    if (preview.binary || !preview.truncated) return;
    let active = true;
    let offset = preview.next_offset;
    let acc = preview.content;
    void (async () => {
      while (active && offset < preview.total) {
        if (offset >= AUTO_FULL_LIMIT) break;
        try {
          const chunk = await api.findingTrafficBody(
            findingId,
            bindingId,
            side,
            offset,
            contextTask,
            Math.min(AUTO_FULL_LIMIT, preview.total) - offset,
          );
          if (!active) return;
          if (chunk.next_offset <= offset) break;
          acc += chunk.content;
          offset = chunk.next_offset;
          setContent(acc);
          setLoaded(offset);
          if (!chunk.truncated) return;
        } catch (e) {
          if (active) toast.error((e as Error).message);
          return;
        }
      }
      if (active) setCapped(offset < preview.total);
    })();
    return () => {
      active = false;
    };
  }, [findingId, bindingId, side, contextTask, preview]);

  const raw = `${(head ?? "").trimEnd()}\n\n${content}`;
  return (
    <div className="flex min-w-0 flex-col gap-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-muted-foreground text-xs">
          {preview.binary ? "二进制正文" : `正文 ${preview.total.toLocaleString()} 字节`}
          {!preview.binary && capped ? ` · 已自动加载 ${loaded.toLocaleString()} 字节，其余请下载` : ""}
        </span>
        <Button
          variant="outline"
          size="sm"
          onClick={() => downloadBody(findingId, bindingId, side, contextTask)}
        >
          <DownloadIcon data-icon="inline-start" />
          下载完整{side === "request" ? "请求" : "响应"}正文
        </Button>
      </div>
      {preview.binary ? (
        <p className="text-muted-foreground text-xs">二进制正文不在此预览，请使用上方下载。</p>
      ) : (
        <HttpCodeBlock raw={raw} />
      )}
    </div>
  );
}

/** 单条绑定：请求/响应两个页签，各自自动加载完整报文。 */
function RawBindingBlock({
  findingId,
  binding,
  contextTask,
}: {
  findingId: string;
  binding: FindingTrafficBinding;
  contextTask?: string;
}) {
  const [detail, setDetail] = React.useState<FindingTrafficDetail | null>(null);
  const [error, setError] = React.useState("");
  React.useEffect(() => {
    let active = true;
    setDetail(null);
    setError("");
    api
      .findingTrafficDetail(findingId, binding.id, contextTask)
      .then((value) => {
        if (active) setDetail(value);
      })
      .catch((e: Error) => {
        if (active) setError(e.message);
      });
    return () => {
      active = false;
    };
  }, [findingId, binding.id, contextTask]);

  return (
    <div className="flex min-w-0 flex-col gap-2 rounded-md border p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline">{ROLE_LABELS[binding.role]}</Badge>
        <Badge variant="secondary">
          {binding.snapshot.method} · {binding.snapshot.status}
        </Badge>
        <span className="break-all font-mono text-muted-foreground text-xs">{binding.snapshot.url}</span>
      </div>
      {error ? (
        <p className="text-destructive text-xs">报文加载失败：{error}</p>
      ) : !detail ? (
        <Skeleton className="h-40 w-full" />
      ) : (
        <Tabs defaultValue="request">
          <TabsList>
            <TabsTrigger value="request">请求 Request</TabsTrigger>
            <TabsTrigger value="response">响应 Response</TabsTrigger>
          </TabsList>
          <TabsContent value="request">
            <RawTrafficSide
              findingId={findingId}
              bindingId={binding.id}
              side="request"
              head={detail.binding.snapshot.req_head}
              preview={detail.request}
              contextTask={contextTask}
            />
          </TabsContent>
          <TabsContent value="response">
            <RawTrafficSide
              findingId={findingId}
              bindingId={binding.id}
              side="response"
              head={detail.binding.snapshot.resp_head}
              preview={detail.response}
              contextTask={contextTask}
            />
          </TabsContent>
        </Tabs>
      )}
    </div>
  );
}

/** 漏洞详情内联的「原始报文（Burp 格式）」区域；无绑定流量时不渲染。 */
export function FindingRawTrafficPanel({ findingId, contextTask }: { findingId: string; contextTask?: string }) {
  const [data, setData] = React.useState<FindingTraffic | null>(null);
  const [error, setError] = React.useState("");
  React.useEffect(() => {
    let active = true;
    setData(null);
    setError("");
    api
      .findingTraffic(findingId, contextTask)
      .then((value) => {
        if (active) setData(value);
      })
      .catch((e: Error) => {
        if (active) setError(e.message);
      });
    return () => {
      active = false;
    };
  }, [findingId, contextTask]);

  if (error) return <p className="text-destructive text-sm">原始报文加载失败：{error}</p>;
  if (!data) return <Skeleton className="h-24 w-full" />;
  if (data.bindings.length === 0) return null;
  return (
    <div className="flex flex-col gap-3 border-t pt-3">
      <div>
        <p className="font-medium text-sm">原始报文（Burp 格式）</p>
        <p className="text-muted-foreground text-xs">
          绑定时保存的完整请求与响应，可直接复制到 Burp Repeater / Proxy 复现与对比。
        </p>
      </div>
      {data.bindings.map((b) => (
        <RawBindingBlock key={b.id} findingId={findingId} binding={b} contextTask={contextTask} />
      ))}
    </div>
  );
}
