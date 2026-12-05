"use client";

import * as React from "react";
import { ExternalLink, PlugZap, RefreshCw } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { CyberspaceProvider } from "@/lib/cyberspace-types";

export function ProvidersPanel({ providers, loading, onChanged }: { providers: CyberspaceProvider[]; loading: boolean; onChanged: () => void }) {
  if (loading) return <div className="py-10 text-center text-muted-foreground text-sm">正在读取数据源配置…</div>;
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      {providers.map((provider) => (
        <ProviderCard key={provider.name} provider={provider} onChanged={onChanged} />
      ))}
      <Card className="lg:col-span-2">
        <CardHeader>
          <CardTitle className="text-base">凭据与配额说明</CardTitle>
          <CardDescription>
            API Key 仅保存在服务端数据库，页面只显示掩码。保存时留空表示清除；保持掩码不变表示不修改。
            查询消耗以各厂商账户配额为准，平台不会绕过套餐限制。真实连通性取决于部署网络与账户权限。
          </CardDescription>
        </CardHeader>
      </Card>
    </div>
  );
}

function ProviderCard({ provider, onChanged }: { provider: CyberspaceProvider; onChanged: () => void }) {
  const [enabled, setEnabled] = React.useState(provider.enabled);
  const [email, setEmail] = React.useState(provider.email ?? "");
  const [apiKey, setApiKey] = React.useState("");
  const [apiBase, setApiBase] = React.useState(provider.api_base ?? "");
  const [proxy, setProxy] = React.useState(provider.proxy ?? "");
  const [saving, setSaving] = React.useState(false);
  const [testing, setTesting] = React.useState(false);

  React.useEffect(() => {
    setEnabled(provider.enabled);
    setEmail(provider.email ?? "");
    setApiBase(provider.api_base ?? "");
    setProxy(provider.proxy ?? "");
    setApiKey("");
  }, [provider]);

  async function save() {
    setSaving(true);
    try {
      await api.cyberspaceSaveProvider(provider.name, {
        enabled,
        email: provider.needs_email ? email : undefined,
        // Empty string intentionally clears the stored key. The input starts
        // empty, so require the operator to choose "clear" explicitly via the
        // separate checkbox-like action below; ordinary blank means unchanged.
        ...(apiKey ? { api_key: apiKey } : {}),
        api_base: apiBase,
        proxy,
      });
      toast.success(`${provider.title} 配置已保存`);
      setApiKey("");
      onChanged();
    } catch (e) {
      toast.error(`保存失败：${errorText(e)}`);
    } finally {
      setSaving(false);
    }
  }

  async function clearKey() {
    if (!window.confirm(`确定清除 ${provider.title} 的 API Key？清除后该源不可查询。`)) return;
    try {
      await api.cyberspaceSaveProvider(provider.name, { api_key: "" });
      toast.success("API Key 已清除");
      onChanged();
    } catch (e) {
      toast.error(`清除失败：${errorText(e)}`);
    }
  }

  async function test() {
    setTesting(true);
    try {
      const result = await api.cyberspaceTestProvider(provider.name);
      if (result.ok) toast.success(`${provider.title}：${result.message}（${result.latency_ms}ms）`);
      else toast.error(`${provider.title}：${result.message}`);
      onChanged();
    } catch (e) {
      toast.error(`测试失败：${errorText(e)}`);
    } finally {
      setTesting(false);
    }
  }

  return (
    <Card>
      <CardHeader className="pb-3">
        <div className="flex items-start justify-between gap-3">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              {provider.title}
              <Badge variant={provider.api_key_set ? "secondary" : "outline"}>{provider.api_key_set ? "已配置" : "未配置"}</Badge>
              {provider.enabled && <Badge>已启用</Badge>}
            </CardTitle>
            <CardDescription className="mt-1 break-all text-xs">
              {provider.api_key_hint ?? "尚未保存密钥"}
              {provider.last_test_message ? ` · ${provider.last_test_message}` : ""}
            </CardDescription>
          </div>
          <Switch checked={enabled} onCheckedChange={setEnabled} aria-label={`启用 ${provider.title}`} />
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        {provider.needs_email && (
          <div className="grid gap-1.5">
            <Label htmlFor={`${provider.name}-email`}>账号 Email（FOFA 可选）</Label>
            <Input id={`${provider.name}-email`} value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="off" />
          </div>
        )}
        <div className="grid gap-1.5">
          <Label htmlFor={`${provider.name}-key`}>API Key{provider.api_key_set ? "（留空保持不变）" : ""}</Label>
          <Input
            id={`${provider.name}-key`}
            type="password"
            value={apiKey}
            onChange={(e) => setApiKey(e.target.value)}
            placeholder={provider.api_key_set ? provider.api_key_hint : "输入新的 API Key"}
            autoComplete="new-password"
          />
        </div>
        <details className="space-y-3">
          <summary className="cursor-pointer text-muted-foreground text-xs">高级：自定义 API 地址 / 代理</summary>
          <div className="grid gap-1.5">
            <Label htmlFor={`${provider.name}-base`}>API Base</Label>
            <Input id={`${provider.name}-base`} value={apiBase} onChange={(e) => setApiBase(e.target.value)} placeholder="留空使用官方地址" />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor={`${provider.name}-proxy`}>出站代理（http/https/socks5）</Label>
            <Input id={`${provider.name}-proxy`} value={proxy} onChange={(e) => setProxy(e.target.value)} placeholder="留空直连" />
          </div>
        </details>
        <div className="flex flex-wrap items-center gap-2 pt-1">
          <Button size="sm" onClick={save} disabled={saving}>{saving ? "保存中…" : "保存配置"}</Button>
          <Button size="sm" variant="outline" onClick={test} disabled={testing || !provider.api_key_set}>
            {testing ? <RefreshCw className="mr-1 size-3.5 animate-spin" /> : <PlugZap className="mr-1 size-3.5" />}
            测试连接
          </Button>
          {provider.api_key_set && <Button size="sm" variant="ghost" onClick={clearKey}>清除密钥</Button>}
          <a className="ml-auto inline-flex items-center gap-1 text-muted-foreground text-xs hover:text-foreground" href={provider.syntax_url} target="_blank" rel="noreferrer">
            语法/API 文档 <ExternalLink className="size-3" />
          </a>
        </div>
      </CardContent>
    </Card>
  );
}

export function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
