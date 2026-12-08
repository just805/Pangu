# AGENTS.md — AI 协作规范（Agent Harness 指引）

> 本文件给在本仓库工作的 AI 编码代理（Claude Code / ZCode / Codex 等）看。
> 目标：不读聊天记录也能正确构建、测试、发版，不踩已知的坑。
> 人读的文档见 [README.md](README.md) 与 [docs/](docs/)。

## 0. 项目一句话

盘古 Pangu = AI 自主渗透测试平台（Go 单体后端 + Next.js 静态导出前端 + PostgreSQL 唯一存储）。
planner/worker 双角色多 Agent 自主推进，双图架构（资产图×探索图），三层拦截规则，全程证据留痕。
接手自已删除的原作者仓库（基线 v0.3.15），现为独立演进项目。**仅供授权测试**（README 免责条款）。

## 1. 常用命令

```bash
# 后端构建（两条都要能过）
go build ./...

# 前端：类型检查 + 静态导出（注意：必须在 web/ 目录下跑；NEXT_EXPORT=1 是 Git Bash 语法，
# 不要用 `npm run build:static`——Windows cmd 下该 script 里的环境变量语法会挂）
cd web && npx tsc --noEmit
cd web && NEXT_EXPORT=1 npx next build

# 全量测试：连真 PG（Docker），-p 1 不能去（跨包死锁），先给新鲜库（共享库跑多轮会撞
# 固定名 fixture 的唯一键，产生假失败）
docker run -d --name pangu-audit-pg -e POSTGRES_PASSWORD=pangu-pass -e POSTGRES_USER=pangu \
  -e POSTGRES_DB=pangu -p 15432:5432 postgres:16-alpine
docker exec pangu-audit-pg psql -U pangu -d postgres -c "DROP DATABASE IF EXISTS pangu_ci" -c "CREATE DATABASE pangu_ci OWNER pangu"
PANGU_PG_DSN="postgres://pangu:pangu-pass@127.0.0.1:15432/pangu_ci?sslmode=disable" go test -p 1 ./... -count=1

# 发版构建（本机交叉编译验证用；正式发版靠 CI）
PANGU_SKIP_FRONTEND=1 PANGU_SKIP_NPM_CI=1 PANGU_COMPRESS=0 PANGU_PACKAGE=0 \
  PANGU_OUTPUT=/abs/path/pangu ./build.sh --target linux/amd64
```

## 2. 测试基线（判定 FAIL 是否与你有关）

- **已知负载性 flaky（2026-11-25 已治理，见下）**：
  `TestChatMentionWorkerReceivesServerDetails`、`TestNotifyDigestSegmentsAndDefersRemainder`（共享库脏数据）、
  `TestChatUnavailableReasonDistinguishesStates`（Windows TempDir 清理竞态）。
  - **根因与修复**：notify 系列的真凶是 Manager 后台 Notifier 每 3s 全局领
    `NOT fanned_out` 事件，与测试自驱的 FanOut/stepDigest 竞争同一批事件——
    `newNotifyFixture` 现已把 `notify_enabled` 关为 false（用例全部显式自驱，
    cleanup 恢复默认）；chat mention 的 5s 窗口放宽到 15s（CI 负载下排队慢）。
  - **CI 兜底**：ci.yml Test 步失败后自动提取 `--- FAIL` 名单只重跑失败测试
    （重跑过 = flaky 绿灯但日志可见；重跑挂 = 真回归）；重跑前会新建独占测试库，
    避免首轮留下的固定名 fixture 把假失败带进重跑。
- **CI 测试库**：每个 job 用 `pangu_ci_<run_id>_<attempt>` 独占库，不再复用服务容器
  自带的 `pangu_test`。本地多轮跑同理——先 DROP/CREATE（上面两条 `-c`）。
- **竞态门禁**：ci.yml 的 `race` job 对 `db/guard/traffic/evidence/intercept/agent/server`
  跑 `go test -race -p 1`。本地复现用同一组包，不要加 `./...`（慢且无额外收益）。
- **判定法**：`go test ./server/ -run <name> -count=1` 单跑，过 = 环境问题。
- **Windows 特有**：`evidence` 目录 fsync 已做 GOOS 分支；不要引入依赖目录 fsync 的新代码。

## 3. 发版流程（tag → CI → Release）

1. `CHANGELOG.md` 补节（**编辑前确认锚点存在**——历史上 str.replace 锚点失配静默吞过整节）。
2. commit → push main → `git tag v0.1.x` → push tag → GitHub Actions 自动出 4 平台 zip（darwin/arm64、darwin/amd64、linux/amd64、linux/arm64）+ SHA256SUMS + Docker + Release。
   **版本号现行为 v0.1.x 序列**（2026-11-18 起从 v0.4.80 重排为 v0.1.0）；`docs/` 与
   CHANGELOG 旧节里的 v0.3.x / v0.4.x 是旧编号，新版本号一律在最新 tag 上递增。
3. CI 门禁与本地等价：`go build ./...`、`go test -p 1`（真 PG）、前端 tsc + `NEXT_EXPORT=1 next build`。
4. **提示词改动会随 `SeedPromptVersioned` 自动下发**已部署实例（用户手改过的不受影响）——改 worker/planner 默认模板不用写迁移。
5. **拦截规则新增走 seed 批次**（v1…v5 先例）：除 `seedBuiltinInterceptRulesBatch` 外**必须**配按名补种 + enabled 工具集合并（v4/v5 有真实升级路径缺陷教训：flag 早退会吞掉新规则）。
6. git push 对 github.com 常因本机代理抖动失败——`git -c http.proxy= -c https.proxy= push` 直连 + 重试循环（30-45s 间隔）+ `git ls-remote` 确认落地。

## 4. 关键坑（真实踩过的）

- **默认构建不含前端**：`go build ./cmd/pangu` 出的是 stub（页面报「前端未内嵌」）。内嵌必须
  `-tags embedui` 且先 `cp -r web/out server/webui/dist`。别把无 tags 的现场编译版当正式版部署。
- **dev 版本号禁用一键更新**：`CompareVersions` 只认纯净三段式；`0.3.95-dev` 这类会被判不可比较。
  本机交叉编译验证时传 `PANGU_BUILD_VERSION` 要注意。
- **next build 的 cwd 必须是 `web/`**——曾在 `web/src` 下误跑，产物 `.next` 被 `git add -A` 带进仓库。
- **短 sleep 等定时器的测试不许写**：`1ms 超时 + sleep 2ms 断言` 在 CI 高负载翻车（本地必过）。
  用有界轮询。
- **工具实现了必须注册**：`agent/tools_*.go` 里的领域工具要进
  `PlannerTools/WorkerTools/MainAgentTools` 三张清单（tools.go / tools_insert.go），
  还要考虑 `agent/toolcatalog.go` 的 BuiltinToolSeeds。listener（v0.3.87）和
  list_worker_traces（v0.3.89）都栽过「实现了没注册」。
- **静态导出不支持服务端 redirect()**：会被静默丢弃、路由导出成 404 页。用客户端
  `router.replace`（v0.3.88 根路由修复先例）。
- **纯读工具用 readTool/readExpTool**：writeTool 会丢 ReadOnly/Concurrent 标记，被调度串行化。
- **不要在对话/报告里写**：FOFA key、LLM API key、任何密码明文——凭据只进运行时配置。

## 5. 目录速览

```
cmd/            入口（pangu / pangu-hostd 特权助手 / pangu-maint 维护工具）
agent/          多 Agent 层（planner/worker/mainagent 提示词与工具；三张工具清单在 tools.go/tools_insert.go）
db/             PostgreSQL 唯一存储（schema.sql 幂等迁移；拦截规则 seed 批次 v1-v5）
server/         HTTP 面与引擎调度（全部路由注册在 server.go:680-1000 一带）
intercept/      三层拦截（规则+LLM judge+ask 审批；judge prompt 在 prompt.go）
guard/          工具调用审批门（PreToolUse；Attributions 已回流 planner 态势）
listener/       回连接收器
traffic/        MITM 流量录制 + 出口代理池 + 隐藏服务上游
vulnintel/      漏洞情报（NVD/KEV/GHSA/PoC 同步、资产指纹联动）
llmpool/        LLM 多通道轮询（熔断/故障转移）
llmrec/         LLM 请求录制与 token 计量
llmguard/      LLM 调用外围守卫（拒答重试等，与 provider 无关）
netguard/       服务端 HTTP 客户端的出站拨号守卫
proxyprobe/     代理连通性自测；按 host 分流 Tor/I2P
mcphttp/        远程 HTTP/SSE MCP 客户端
sidequestion/   主 Agent 检查点快照（供旁路提问，不持有会话）
enrich/         资产自动补全（DNS 解析 + HTTP 探测，非 AI）
reverse/        客户端/二进制静态 triage 与反编译（不执行样本）
docpreview/     Office/PDF 文档取样渲染成图
hosttools/      宿主工具体检 + 安装配方
hostd/          特权助手后端（供 cmd/pangu-hostd 使用）
evidence/       发现证据独立留存
notify/         通知推送（钉钉/飞书/企业微信）与事件分发
selfupdate/     一键自更新
report/         报告生成（手写 OOXML，勿引第三方文档库）
skills/         24 个内置技能（新增需绑默认可见性，守门测试 db/skill_visibility_test.go）
mcp-servers/    内置 MCP server（fofa）
web/            Next.js 前端（src/app 路由；lib/api.ts 单一 API 封装）
docs/           设计文档 + 阶段报告（按日期命名的是阶段性快照，越新的越权威）
```

### 5.1 核心链路入口（2026-11-26 对照代码核对；行号会漂移，按函数名找）

- **调度**（`server/engine.go`）：`Run` 启动 → `plannerLoop`（`Task.Notify` 边沿 + 心跳唤醒
  → 800ms debounce → `runPlannerRound`；心跳下限 600s）+ `workerLoop`（`runWorkerStep` →
  `claimNext`：`Frontier(20)` 逐个 `ClaimIntent` CAS 领取）→ `runIntent`（唯一的执行+结算点）。
- **任务准入**（`server/goals.go`）：`launchTask` → `admitTask`（唯一准入，含排队）→
  `startAdmittedTask` → 第 0 轮目标拆解（`DecomposeGoalsWithProvider`）之后才 `engine.Run`。
- **收尾**：`server/engine_timeout.go`（`settleTask` / `settleTerminalStatus`）、
  `server/auto_finish.go`（`evaluateAutoFinish`）。
- **拦截链**：工具调用 → `guard.Guard.preToolUse` → `applyIntercept`（`guard/guard.go`）→
  `interceptor.MatchWithContext` 规则匹配（含 `server/scope_guard.go` 的授权范围守卫）→
  未命中走 `Judge` 兜底研判、规则动作为 judge 走 `JudgeRuleWithTimeout` →
  deny 直接 `block`，ask 走 `HandleAsk` 人工审批。装配：`server/manager.go`
  `guard.NewWithInterceptor`，`server/intercept.go` `wireInterceptReviewer` 注入裁判模型。
- **HTTP**：路由全在 `server/server.go`；认证中间件 `requireAuth`（`server/auth.go`，
  jti 会话 + 吊销哨兵 `server/session_revoke.go`）。
- `docs/02-引擎与调度闭环.md` 的行号已漂移，机制描述仍可用。

## 6. 文档权威顺序（同一话题以新为准）

`docs/深度优化方案-2026-10-31.md`（当前路线图）> `docs/产品全面体检-2026-10-31.md`（缺陷基线）>
`docs/模型路由策略.md`（模型选型）> `docs/红队能力建设-2026-10-30.md` > `docs/产品优化清单-2026-10-29.md`
（历史，35% 完成度快照）。部署与排障：`docs/部署手册.md`（含 LAN 源安装配方）。
接手背景：`docs/项目交接文档.md`。
