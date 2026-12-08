// 生产构建的空桩：next.config.mjs 在未设置 NEXT_PUBLIC_MOCK=1 时把
// @/lib/mock/handler 别名到本文件，避免 242KB 的 demo 数据集被打进静态产物
// （动态 import 在 Turbopack 下仍会产出 chunk，必须替换模块本身才能排除）。

export async function mockHandle<T>(_method: string, _path: string, _body?: unknown): Promise<T> {
  throw new Error("mock 仅用于 NEXT_PUBLIC_MOCK=1 的演示构建");
}

export function mockReport(_task?: string): string {
  throw new Error("mock 仅用于 NEXT_PUBLIC_MOCK=1 的演示构建");
}
