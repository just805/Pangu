// 网络空间测绘中心 DTO。独立于 lib/types.ts，避免把持续膨胀的全局类型文件
// 与单一业务模块耦合；页面只通过 lib/api.ts 的 cyberspace 方法访问后端。

export type CyberspaceProviderName = "fofa" | "hunter" | "quake" | "zoomeye" | "shodan";

export interface CyberspaceProvider {
  name: CyberspaceProviderName;
  title: string;
  enabled: boolean;
  email?: string;
  api_key?: string;
  api_key_set: boolean;
  api_key_hint?: string;
  api_base?: string;
  proxy?: string;
  needs_email: boolean;
  syntax_url: string;
  last_test_ok?: boolean;
  last_test_message?: string;
  last_test_at?: string;
}

export interface CyberspaceResult {
  row_key: string;
  identity: string;
  provider: string;
  provider_id?: string;
  host?: string;
  domain?: string;
  root_domain?: string;
  ip?: string;
  port?: number;
  protocol?: string;
  url?: string;
  title?: string;
  technologies?: string[];
  status_code?: number;
  content_length?: number;
  country?: string;
  region?: string;
  city?: string;
  icp?: string;
  updated_at?: string;
  raw?: Record<string, unknown>;
}

export interface CyberspaceProviderStatus {
  provider: string;
  ok: boolean;
  total?: number;
  has_more?: boolean;
  count: number;
  latency_ms: number;
  quota?: string;
  error_kind?: string;
  error?: string;
}

export interface CyberspaceSearchResponse {
  batch_id: number;
  query: string;
  page: number;
  page_size: number;
  results: CyberspaceResult[];
  providers: CyberspaceProviderStatus[];
  took_ms: number;
}

export interface CyberspaceBatch {
  id: number;
  favorite_id?: number;
  kind: string;
  query: string;
  providers: string[];
  page: number;
  page_size: number;
  status: string;
  provider_status: CyberspaceProviderStatus[];
  result_count: number;
  error?: string;
  actor?: string;
  is_baseline: boolean;
  started_at: string;
  completed_at?: string;
  created_at: string;
}

export interface CyberspaceFavorite {
  id: number;
  name: string;
  query: string;
  providers: string[];
  page_size: number;
  monitor_enabled: boolean;
  interval_minutes: number;
  last_batch_id?: number;
  baseline_batch_id?: number;
  last_run_at?: string;
  next_run_at?: string;
  running: boolean;
  last_error?: string;
  last_diff?: CyberspaceDiff;
  created_at: string;
  updated_at: string;
}

export interface CyberspaceDiffField {
  field: string;
  from?: string;
  to?: string;
}

export interface CyberspaceChangedResult {
  identity: string;
  before: CyberspaceResult;
  after: CyberspaceResult;
  fields: CyberspaceDiffField[];
}

export interface CyberspaceDiff {
  added?: CyberspaceResult[];
  removed?: CyberspaceResult[];
  changed?: CyberspaceChangedResult[];
}

export interface CyberspaceChange {
  id: number;
  favorite_id: number;
  batch_id: number;
  previous_batch_id?: number;
  diff: CyberspaceDiff;
  added_count: number;
  removed_count: number;
  changed_count: number;
  notified: boolean;
  created_at: string;
}

export interface CyberspaceImportRow {
  row_key: string;
  status: string;
  asset_id?: number;
  message?: string;
  scope?: string;
  company_scope?: string;
}

export interface CyberspaceImportResult {
  requested: number;
  created: number;
  existing: number;
  attached: number;
  scope_added: number;
  errors: number;
  rows: CyberspaceImportRow[];
  warnings?: string[];
}
