# 架构说明 / Architecture

## 设计目标

1. **API 完整**：11 个路由分组、15 张数据表对应的全部业务模块均提供 REST 路径。
2. **无 CLI 控制面**：所有配置通过文件 / 环境变量 / 设置 API 完成，服务只负责运行。
3. **API 优先**：每个能力都有一条 REST 路径，MCP、兼容网关、Web 控制台都调用同一服务层。
4. **单一事件漏斗**：所有状态变化产生一个事件，事件日志、SSE、Webhook 三者共享。
5. **零外部运行时依赖**：不需要数据库服务器；原生库依赖为 0（仅 PFX/JKS/SM2 转换时按需调用外部二进制）。

---

## 进程结构

```
                    ┌──────────────────────────────────────────┐
   Browser  ──────▶ │  /  /app.js  /styles.css  (include_str!) │
   MCP client ────▶ │  /mcp                JSON-RPC 2.0        │
   REST client ───▶ │  /api/v1/*            104 endpoints      │
   Legacy client ▶│  /v1/{group}/{action}  gateway        │
                    └──────────────────┬───────────────────────┘
                                       │ auth_middleware (Arc<Core>)
                    ┌──────────────────▼───────────────────────┐
                    │             Service layer                │
                    │ certs · acme · dns · deploy · notify     │
                    │ workflow · monitor · private_ca · access │
                    │ plugin · webhook · overview · scheduler  │
                    └──────────────────┬───────────────────────┘
                                       │ Core::emit(event, source, payload)
              ┌────────────────────────┼────────────────────────┐
              ▼                        ▼                        ▼
       event_log (JSON)        EventBus (broadcast)     webhook::spawn_dispatch
                                     │                        │
                                     ▼                        ▼
                            SSE /events/stream        signed HTTP + retries
```

`Core` 是唯一的共享状态（`Arc<Core>`），持有 `Store`、`Config`、事件总线、复用的 `reqwest::Client` 与启动时间。`emit()` 是唯一事件入口，保证任何调用方都不会漏掉日志、实时推送或 Webhook。

---

## 模块地图（27 个 Rust 源文件，约 6,500 行）

| 模块 | 职责 |
| --- | --- |
| `main.rs` | 启动参数、配置加载、scheduler、HTTP/HTTPS 监听 |
| `config.rs` | 配置结构与环境变量覆盖 |
| `error.rs` | `AppError`、统一响应封装 `ok` / `created` / `message` |
| `models.rs` | 全部数据结构（证书、凭据、工作流、订阅、事件……） |
| `store.rs` | JSON 原子快照、`RwLock<Database>`、`next_id` / `trim` |
| `state.rs` | `Core`、`emit()`、操作日志 |
| `events.rs` | `tokio::sync::broadcast` 总线 |
| `providers.rs` | 能力注册表与事件匹配规则（API / UI / MCP 共用） |
| `api.rs` | 104 个 REST 端点、静态资源、SSE、OpenAPI、鉴权中间件 |
| `compat.rs` | 71+ 个原始 `/v1/{group}/{action}` 动作映射，CLI 控制动作返回 410 |
| `mcp.rs` | JSON-RPC 2.0、15 个粗粒度工具、4 个资源 |
| `webhook.rs` | 订阅规范化、模板渲染、签名、重试、投递台账、重放、统计 |
| `acme.rs` | 完整 ACME v2 客户端、JWS、EAB、ARI |
| `crypto.rs` | PEM/X.509 解析、CSR、CA/叶子签发、导出、HMAC、JWK |
| `dns.rs` | 25 个 DNS 适配、UDP TXT 传播校验 |
| `cloud.rs` | 云厂商统一签名 HTTP 层（HMAC-SHA1 / TC3 / SigV4 / Bearer / Basic / API Key） |
| `deploy.rs` | 32 个部署目标、before/after 命令、幂等跳过 |
| `certs.rs` | 证书仓库、导入导出、复用、ACME 申请高层入口 |
| `access.rs` | 凭据、EAB、ACME 账户、连通性测试与脱敏 |
| `notify.rs` | 5 类通知渠道：字段表 + 校验 + 发送 + 签名（一份表驱动三处） |
| `workflow.rs` | 嵌套节点树执行器、分支、节点日志 |
| `monitor.rs` | HTTPS/SMTPS 探测、链解析、告警抑制、批量导入 |
| `private_ca.rs` | 三级 CA、SM2 双证书、约束校验 |
| `plugin.rs` | module 插件与 deploy 插件协议 |
| `overview.rs` | 首页聚合与推荐动作、安全审计 |
| `scheduler.rs` | 10 秒 tick：监控、计划工作流、过期扫描、日志清理 |
| `auth.rs` | session、登录锁定、验证码、安全入口、API 签名 |

前端为 `web/index.html` + `styles.css` + `app.js`（约 1,400 行），由 `include_str!` 编译进二进制，部署时只有一个可执行文件。

---

## 数据模型

`store.rs` 的 `Database` 含 15 个核心集合：

| 集合 | 对应原表 / 说明 |
| --- | --- |
| `users`、`sessions`、`settings` | `users`、`settings` + 运行期设置 |
| `access_types`、`accesses`、`eabs`、`acme_accounts` | `access_type`、`access`、`_eab`、`accounts` |
| `certs` | `cert`，增加来源、部署状态、SHA256 |
| `channels` | `report` 通知渠道 |
| `workflows`、`histories`、`workflow_deploys` | `workflow`、`workflow_history`、`workflow_deploy` |
| `monitors`、`err_records` | `monitor`、`err_record` |
| `cas`、`leaves` | `ca`、`leaf` |
| `webhooks`、`deliveries`、`event_log`、`plugins`、`oplogs`、`jobs` | ssld 新增：Webhook、事件、插件、审计、任务状态 |
| `counters` | 自增 id 分配 |

**持久化策略**：`Store::mutate()` 在写锁内修改内存 `Database`，然后写临时文件并原子 rename 到 `data/state.json`。启动时若文件损坏会先备份为 `state.corrupt.<ts>.json` 再重建。没有 SQLite / sqlx / 原生 C 依赖，因此在任何有 Rust 工具链的平台都能直接构建。

取舍：单机中小规模舰队非常适合；写入频繁或需要多节点共享时应替换为数据库后端（服务层已与存储解耦，替换面只在 `store.rs`）。

---

## ACME 签发流程

```
apply_certificate
  ├─ 解析 end_day（复用窗口与有效期都靠它，必须先算）
  ├─ cert_id > 0 时从该证书继承空字段（domains / ca / algorithm / email / dns_access_id / name）
  ├─ 未强制时查找可复用证书（域名匹配 + 剩余有效期 > end_day）
  ├─ 解析 CA / 目录 URL，要求 EAB（Google / SSL.com / custom）
  ├─ Acme::new          目录发现、nonce、账户密钥（P-256 / ES256）
  ├─ register           newAccount（强制内嵌 JWK、不带 kid）→ 落库复用 kid
  ├─ ARI                读取 renewalInfo，计算 certID（AKI 与序列号的原始 DER 字节），order 带 replaces
  ├─ newOrder           identifiers 原样保留 "*.example.com"（RFC 8555 §7.1.3）后去重
  │                     replaces 被拒（旧证书非本 CA 签发）时自动去掉重试一次
  ├─ 阶段一：遍历所有 pending authz
  │    ├─ 选 dns-01 challenge，计算 keyAuthorization 与 TXT 值
  │    └─ dns::set_record  写入 TXT
  │       （通配符与基础域共用同一个 _acme-challenge owner 名，两条值必须并存）
  ├─ 阶段二：dns::confirm_txt 逐条确认 **解析器** 能查到（UDP → DoH），查不到就中止
  ├─ 阶段三：逐个 POST challenge url，轮询到 valid / invalid
  │           invalid 时带出 CA 返回的 error detail 与期望的 TXT 值
  ├─ finalize          提交 CSR（generate_csr，RSA 由 aws-lc-rs 生成、EC 由 rcgen 生成）
  ├─ 下载证书链，拆分 leaf / issuer
  └─ 清理所有 TXT 记录（成功与失败路径均清理）→ save() → emit(cert.issued | cert.renewal.succeeded)
```

挑战必须分三个阶段，不能一边写一边验：`x.example.com` 与 `*.example.com` 的授权点同名（`_acme-challenge.example.com`）却要求两条不同值的 TXT，逐条「写入 → 验证」会让第二次写入与第一次的验证互相干扰。

`cert_id` 的继承规则是「只补空，不覆盖」：请求里显式给的值永远赢，因此同一张关联证书可以按单次需要改域名或算法，而不影响原证书。**继承必须发生在复用判断之前**——一张仍在有效期内的证书若因没记邮箱而被「校验 email」拦下，关联它就等于没意义；复用既不需要 CA 也不需要联系邮箱，所以顺序是「解析 end_day → 继承 → 复用判断 → 校验 CA → 校验 email → 校验凭据」。

**确认只认解析器答案**，厂商 API 的回显只作为诊断信息。这不是保守，而是实测差异：Cloudflare 的 `POST /dns_records` 约 70ms 就返回，`GET /dns_records` 也能立刻读回该记录，但它的权威服务器要 ~2–4 秒才开始应答这个新名字。把 API 回显当成「已传播」会让 CA 在窗口内去查，得到的是 `NXDOMAIN`（名字还不存在），而不是「没有 TXT」——这正是 `app.iman.us.ci` + `*.app.iman.us.ci` 申请失败的成因。因此：

- `confirm_txt` 依次问 UDP 53（配置的 `nameservers`，默认 8.8.8.8 / 1.1.1.1 / 223.5.5.5，并发发出）与三个 DoH 端点（alidns / doh.pub / dns.google，并发发出），只有拿到匹配值才算确认。
- `SERVFAIL` / `REFUSED` 是「这个服务器答不了」，不是「记录不存在」；早期版本把它当空答案，导致 DoH 回退永远不会被尝试（第一个返回 SERVFAIL 的端点就把路堵死了）。
- 确认失败时**不会触发挑战**：直接返回「记录不可解析」并说明原因，避免白烧一次校验失败与速率限额。确需跳过时用 `skip_check`，或给该次申请指定 `nameservers`。

**JWS 的两条硬性规则**（写错时宽松的 mock 不会报错，只有真实 CA 会拒绝）：

- POST-as-GET 的 `payload` 必须是空字符串（base64url 编码零字节），序列化 `null` 会得到 `bnVsbA`，CA 返回 `400 Invalid status value`。
- `newAccount` 是唯一必须内嵌 `jwk`、且不能携带 `kid` 的请求；复用已存账户时若带上 `kid`，CA 返回 `No embedded JWK in JWS header`，导致首次之后的每次签发都失败。

第二条不再靠「调用前临时清空 `self.kid`」来保证，而是结构性的：`Acme::send()` 用 `as_jwk` 决定头部形态，`register()` 只走 `post_jwk()`，该函数**永远不读 `self.kid`**。这样「第一次签发成功、之后全挂」这种状态相关的回归无法再被后续改动重新引入。`tests/verify-dns-acme.mjs` 里对应的断言不是「至少有一次内嵌 JWK」，而是「账户已落库且带 kid 之后再跑两次，三次 newAccount 全部内嵌 JWK」。

二进制带构建戳（`build.rs` 写入 `SSLD_COMMIT` / `SSLD_BUILT_AT`，经 `GET /api/v1/health` 的 `build` 字段暴露）。`1.0.0` 对每次构建都相同，没有构建戳时「跑的是旧二进制」与「修复无效」无法区分——上一轮的复报正是这种情况。

---

## DNS provider 的三类适配器

| 类 | 实现 | provider |
| --- | --- | --- |
| `native` | 专用代码 | cloudflare（zone 探测、能力诊断、API 侧传播确认）、webhook（模板渲染）、acmedns |
| `signed` | `cloud.rs` 签名层 + `dns.rs` 的 `DNS_APIS` 表 | aliyun、tencentcloud、godaddy、ns1、namedotcom、spaceship、gcore、bunny、rainyun |
| `unsupported` | 不实现，直接给原因 | huaweicloud、baidu、volcengine、jdcloud、aws、azure、westcn、btdomain、cloudns、namesilo、namecheap、constellix |

`DNS_APIS` 是**唯一**把「凭据表单声明的字段」和「代码实际读的字段」绑在一起的地方：每个 provider 显式声明 `id_field` / `secret_field` / 头部名 / 额外参数。以前签名层靠字段名扫描猜哪个值是密钥，结果 `namecheap` 的 `api_key` 被当成 identifier（密码位为空），`godaddy` 的密钥进了错误的头。猜名字的写法删掉后，`every_signed_provider_consumes_exactly_what_it_declares` 用单测锁住两边一致。

`unsupported` 不是「没做」，而是「做了也一定是错的」：这些厂商的鉴权要么是自家 HMAC 方案（Huawei、Baidu、Volcengine、JD、Constellix）、要么需要先换 OAuth token（Azure）、要么是 XML/表单而不是 JSON（Route 53、NameSilo、West.cn）、要么语义危险（Namecheap 的 `setHosts` 会用给定记录覆盖整区）。宁可明确报错并指向 webhook / acme-dns，也不发一个必然 401 的请求，把「适配器不支持」伪装成「你的密钥不对」。

---

## 工作流与调度

`Workflow.content` 是嵌套 JSON 树：`child_node` 表示后继，`condition_nodes` 表示并行分支，`inputs` 把上游节点输出接到下游。执行器 `workflow::execute()` 递归 `run_node()`，按节点类型分派到 `certs::apply_certificate`、`deploy::deploy`、`notify::notify_many`、`private_ca::workflow_issue` 等服务；每个节点写 `NodeRun` 日志，整次运行写 `WorkflowHistory`。结果分支（`execute_result_branch`）根据上游成功/失败选择后继；部署节点通过 `workflow_deploys` 做幂等跳过。

`RunCtx.last` 记录**上一个业务节点**的状态，供结果分支与 `notify` 的 `__status__` 使用。早先是 `ctx.status.values().last()`——`HashMap` 的迭代顺序是任意的，等于随机挑一个节点的结果；结构节点（`start` / `end` / `default` / `branch` / `condition`）现在只继承 `last` 而不覆盖它，所以「分支之后的成败判断」不再取决于哈希顺序。

### 调度模型

`ExecTime` 从「`type` + 单个 `week`/`month` 数字」扩成集合语义，同时保留旧字段：

| 字段 | 语义 |
| --- | --- |
| `weekdays: [1-7]` | 每周指定几天（1=周一 … 7=周日），空则回落到旧的 `week` |
| `month_days: [0-31]` | 每月指定几号，`0` = 当月最后一天（按实际月份与闰年算），空则回落到旧的 `month` |
| `interval_days: N` | 每 N 天，仅 `type=day` 生效 |
| `anchor: "YYYY-MM-DD"` | 间隔计数的相位锚点，默认 `2024-01-01` |

`interval_days` 必须配一个**稳定锚点**：以「进程启动日」或「上次触发日」为基准，「每 3 天」的相位会随重启漂移，同一份配置在不同机器上落在不同日期。锚点是个常量日期，与启动时刻无关，因此可复现。

回读与匹配共用一套解析：`schedule_matches()` 判断是否该触发，`describe_schedule()` 生成给人看的一句话（`1st, 15th, last day at 04:30 UTC`），`GET /workflows` 的 `schedule` 字段直接用它。两者读同一个 `ExecTime`，不会出现「列表写星期三、实际按星期四跑」。

`scheduler::start()` 每 10 秒（可配 `SSLD_TICK_SECONDS`）执行：到期监控探测、计划工作流（按上述规则匹配）、证书过期扫描、事件与投递日志清理。`POST /api/v1/renew-expiring` 与 MCP `renew_expiring` 复用同一批量续期逻辑。

### 通知渠道：一份字段表

`notify.rs` 的 `KINDS` 表是字段的**唯一**来源，同时驱动三处：`catalog()` 输出到 `/capabilities`（控制台据此生成表单）、`validate()` 在保存时校验、`send()` 取值发送。这样「表单让填 `signing_secret`、代码读 `secret`」这类漂移在结构上不可能发生，`notify::tests::every_channel_ships_a_form_the_console_can_render` 会先失败。

保存即校验：缺必填字段、`method` 不在 `POST/PUT/GET` 内的渠道会被拒绝入库，而不是等到第一次 `notify` 节点执行时才暴露。`******`（脱敏回写值）在校验中被视为「已有值」，否则「编辑一个不相关的字段」会误报密钥缺失。

发送侧修掉了三处签名问题：DingTalk 的签名 URL 原先用字符串拼 `?`/`&`，URL 不带查询串时会拼出 `&timestamp=` 导致签名无效，现改用 `Url::query_pairs_mut()`；Feishu 在没有 `secret` 时不再用空串签名（会被对方拒绝），只在配置了密钥时才带 `timestamp`/`sign`；三者都真正检查响应里的返回码，不再把 `errcode != 0` 当作成功。

---

## 安全边界

| 机制 | 实现 |
| --- | --- |
| 本地/生产模式 | 无 key 时免鉴权便于本机使用；设 `SSLD_API_KEY` 或 `SSLD_AUTH_REQUIRED=1` 后强制鉴权 |
| 登录 | 密码散列、失败计数锁定、验证码、安全入口 Cookie 标记 |
| 开放 API | `api_token` + `timestamp` 双 SHA-256 或 HMAC-SHA256 签名，带 300 秒时间窗与常量时间比较 |
| 敏感信息 | 凭据与 Webhook 密钥在列表接口脱敏为 `******`，更新时回填保留 |
| Webhook | HMAC-SHA256 签名、幂等键、可选跳过 TLS 校验（默认关闭） |
| 路径与路由 | axum 0.8 `{param}` 路由、静态资源 `include_str!` 不读磁盘 |
| 审计 | 所有变更写 `oplogs`，`GET /api/v1/audit` 给出风险清单 |

不在本实现范围内（按需求排除）：数字菜单式服务启停/重启、改端口、改密码、安全入口设置、卸载更新等 CLI 控制功能。这些动作在兼容网关里明确返回 `410 Gone`。

---

## 前端动效

单一 `requestAnimationFrame` 时钟驱动所有循环：KPI 计数、expiry runway 扫描线、流水线脉冲、健康环扫过、事件流淡入。`IntersectionObserver` 负责进入视口才启动的动效；`prefers-reduced-motion` 下全部关闭。SVG 图表的 viewBox 会按容器实际宽度重算并在 resize 时重绘，保证手机端标签维持真实字号。主题通过 `data-theme="system|light|dark"` 与 CSS 变量切换，界面文案中英双语。

设计验证（仓库外的设计评审脚本，不随源码分发）：静态规范检查 0 FAIL；1440 / 768 / 390 三档视口检查 0 FAIL、0 WARN。
