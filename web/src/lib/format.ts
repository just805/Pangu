// 共享格式化函数（R4 下沉：fmtTokens / fmtBytes 此前在多个页面重复实现）。

// fmtTokens 把 token 数压成人类可读格式：159M / 144M / 3.8M / 12.4k / 999。
export function fmtTokens(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0";
  if (n >= 1e9) return `${(n / 1e9).toFixed(1)}B`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(n >= 1e7 ? 0 : 1)}M`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(n >= 1e4 ? 0 : 1)}k`;
  return String(n);
}

const BYTE_UNITS = ["B", "KB", "MB", "GB", "TB"];

// fmtBytes 把字节数压成人类可读格式：1.5 MB / 512 KB / 999 B。
export function fmtBytes(n?: number | null): string {
  if (n == null || !Number.isFinite(n) || n <= 0) return "0 B";
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), BYTE_UNITS.length - 1);
  const v = n / 1024 ** i;
  return `${i === 0 ? v : v.toFixed(1)} ${BYTE_UNITS[i]}`;
}
