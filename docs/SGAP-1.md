# SGAP-1 · StarGate Auth Protocol v1

> 星糖网关（下称 **GW**）与星鉴网关（外置登录验证站，下称 **AG**）之间的独立验证协议。
> 协议与具体网站实现解耦：只要实现本规范的消息格式与密码学，就能替换任意验证端。

- 版本：`1`
- 协议标识：`sgap: "1"`
- 传输：HTTP `POST`，`Content-Type: application/json; charset=utf-8`
- 端点：`{authUrl}/sgap/v1/{type}`
- 适用范围：控制台登录验证（三因子）。GW 不保存验证因子，只做「基础防护 + 封装 + 验签」。

---

## 1. 角色与密钥

| 角色 | 说明 |
| --- | --- |
| **Client（GW）** | 星糖网关。持有 `gatewayId`（形如 `gw_xxxx`）与 `gatewaySecret`（高熵共享密钥）。 |
| **Server（AG）** | 星鉴网关。保存每个接入方的 `clientId → clientSecret`。 |

密钥派生（两侧一致，`secret` 按 UTF-8 取字节）：

```
K_sign = HMAC-SHA256(key = secret, data = "SGAP1|sign")
K_enc  = HMAC-SHA256(key = secret, data = "SGAP1|enc")     // 32 字节，用作 AES-256-GCM 密钥
```

每个信封使用随机 96-bit IV，同一密钥下不会重复；共享密钥只在本机回环或受信内网中传输，生产环境请置于 HTTPS 之后。

---

## 2. 信封（Envelope）

所有请求与响应都是同一种 JSON 信封，负载一律加密（`enc` 必填）。

```json
{
  "sgap": "1",
  "type": "auth.begin",
  "id": "env_3xQ9...",
  "iss": "gw_ab12cd34",
  "aud": "stargate-auth",
  "iat": 1797740000,
  "exp": 1797740060,
  "nonce": "V8m1...",
  "enc": { "alg": "A256GCM", "iv": "...", "tag": "...", "ct": "..." },
  "sig": "..."
}
```

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `sgap` | string | 固定 `"1"` |
| `type` | string | 请求为消息类型（如 `auth.begin`）；响应固定 `"sgap.reply"` |
| `id` | string | 信封唯一 ID（`env_` + 18 字节 base64url），用于防重放 |
| `iss` | string | 签发方。请求：`gatewayId`；响应：`"stargate-auth"` |
| `aud` | string | 受众。请求：`"stargate-auth"`；响应：`gatewayId` |
| `iat` | number | 签发时间（Unix 秒） |
| `exp` | number | 过期时间（Unix 秒），`exp - iat ≤ 300`，建议 60 |
| `nonce` | string | 16 字节随机数（base64url） |
| `enc` | object | AES-256-GCM 密文；明文是 UTF-8 JSON 的负载 |
| `sig` | string | HMAC-SHA256 签名（base64url，无填充） |

### 2.1 加密

```
AAD  = UTF8("SGAP1|" + type + "|" + id + "|" + iss + "|" + aud + "|" + iat + "|" + exp + "|" + nonce)
iv   = 12 字节随机
ct,tag = AES-256-GCM(K_enc, iv, AAD, UTF8(JSON.stringify(payload)))
enc  = { alg:"A256GCM", iv:b64u(iv), tag:b64u(tag), ct:b64u(ct) }
```

`AAD` 把信封头绑定进密文：任何对 `type/iss/aud/iat/exp/nonce/id` 的篡改都会让解密失败。

### 2.2 签名

规范化 JSON（对象键按 Unicode 码点升序、无多余空白）：

```
canon(v):
  null/基础类型 → JSON.stringify(v)
  数组          → "[" + v.map(canon).join(",") + "]"
  对象          → "{" + keys(v).sort().map(k => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}"
```

签名输入（以 `\n` 连接，共 9 行）：

```
"SGAP1"
type
id
iss
aud
iat
exp
nonce
b64u( SHA-256( UTF8(canon(enc)) ) )
```

`sig = b64u( HMAC-SHA256(K_sign, UTF8(签名输入)) )`，比较时必须使用常量时间比较。

### 2.3 接收方校验顺序（必须全部通过）

1. `sgap === "1"`，`type` 与路由一致，字段齐全且类型正确；
2. `iss` / `aud` 与预期一致（请求：`iss=clientId, aud="stargate-auth"`；响应：`iss="stargate-auth", aud=clientId`）；
3. 时间窗：`now ≤ exp`，`iat ≤ now + 60`，`exp - iat ≤ 300`；
4. 验签（常量时间比较）；
5. 防重放：`(iss, id)` 未在有效期内出现过，否则 `E_REPLAY`；记录保留至 `exp + 300s`；
6. 用 `K_enc` 与 AAD 解密 `enc` 并解析 JSON，失败即 `E_BAD_CRYPT`。

### 2.4 协议层错误（无法构造加密响应时）

仅在「信封无法归属到已知且启用的接入方」时返回明文 JSON，HTTP 状态码非 200：

```json
{ "sgap": "1", "error": { "code": "E_BAD_SIG", "message": "..." } }
```

| HTTP | code | 含义 |
| --- | --- | --- |
| 400 | `E_BAD_ENVELOPE` / `E_BAD_TYPE` | 结构或类型不合法 |
| 401 | `E_UNKNOWN_CLIENT` | `iss` 未登记 |
| 401 | `E_BAD_SIG` | 签名不匹配 |
| 401 | `E_REPLAY` | 信封重放 |
| 401 | `E_EXPIRED` | 信封过期 |
| 401 | `E_BAD_CRYPT` | 解密失败 |
| 403 | `E_CLIENT_DISABLED` | 接入方被停用 |

信封合法后，业务结果一律用加密的 `sgap.reply` 信封返回（HTTP 200）：

```json
{ "re": "<请求 type>", "ok": true, ... }               // 成功
{ "re": "<请求 type>", "ok": false, "code": "E_...", "message": "..." }  // 业务失败
```

业务错误码：

| code | 说明 |
| --- | --- |
| `E_BAD_PAYLOAD` | 负载字段缺失/非法 |
| `E_BAD_PASSWORD` | 账号或密码不正确（不区分账号不存在） |
| `E_ACCOUNT_DISABLED` | 验证账号被停用 |
| `E_ACCOUNT_LOCKED` | 密码连续失败被临时锁定，带 `retryAfterSec` |
| `E_GW_DISABLED` | 网关接入方被停用 |
| `E_RATE_LIMITED` | 触发限流 |
| `E_NOT_FOUND` | `rid` 不存在或已清理 |
| `E_FACTORS_INCOMPLETE` | 因子未全部完成 |
| `E_DEVICE` | 本机通行证校验/绑定失败 |
| `E_TOTP` | 动态口令不正确或已使用 |
| `E_INTERNAL` | 验证端内部错误 |

---

## 3. 消息

### 3.1 `ping` — 连通性探测

请求负载：`{ "gwVersion": "1.0.0", "ts": 1797740000 }`

响应：`{ "re": "ping", "ok": true, "service": "星鉴网关", "sgap": "1", "amr": ["pwd","totp","device"], "time": 1797740000 }`

### 3.2 `auth.begin` — 包装登录，发起三因子验证

GW 把用户在网关登录页输入的账号密码封装进信封发出（这是「所有登录流量经网关包装」的落点）。

请求负载：

```json
{
  "username": "admin",
  "password": "••••••",
  "siteName": "星糖网关",
  "gwOrigin": "http://localhost:3453",
  "userAgent": "Mozilla/5.0 ...",
  "requestId": "gwreq_ab12"
}
```

响应负载（成功）：

```json
{
  "re": "auth.begin",
  "ok": true,
  "rid": "rid_9fK2...",
  "verifyUrl": "http://127.0.0.1:4399/verify?rid=rid_9fK2...",
  "expiresAt": 1797740180000,
  "factors": ["pwd", "totp", "device"],
  "steps": { "pwd": "ok", "totp": "pending", "device": "pending" },
  "next": "totp",
  "hasDevice": false
}
```

- AG 在收到信封时校验**第一因子（密码）**；校验通过才创建待验证请求 `rid`，否则返回 `E_BAD_PASSWORD` / `E_ACCOUNT_DISABLED` / `E_ACCOUNT_LOCKED`。
- 账号归属：`scope=platform`（只为本平台创建）的账号只允许在所属网关接入方登录，其它平台即使密码正确也返回 `E_WRONG_PLATFORM`；`scope=star`（星耀账号）可跨所有接入平台登录。
- `rid` 为 128-bit 不可猜测标识；`verifyUrl` 指向 AG 的验证页面，用户在浏览器中打开完成剩余因子。
- 请求有效期（TTL）默认 180 秒，可在 AG 设置中调整（60–600 秒）。
- `hasDevice=false` 表示该账号尚未绑定本机通行证，第三因子走「绑定」流程；`true` 走「签名确认」流程。

### 3.3 `auth.poll` — 取回验证状态与断言

请求负载：`{ "rid": "rid_9fK2..." }`

响应负载：

```json
{ "re": "auth.poll", "ok": true, "status": "pending", "step": "totp", "steps": { "pwd": "ok", "totp": "pending", "device": "pending" }, "expiresAt": 1797740180000 }
```

`status` 取值：

| status | 含义 | 附加字段 |
| --- | --- | --- |
| `pending` | 等待用户完成因子，`step` 为当前所在步骤 | `step`, `steps` |
| `approved` | 三因子全部通过，**仅首次**返回断言 | `assertion` |
| `consumed` | 断言已被取走（重复轮询） | — |
| `denied` | 用户拒绝/取消，或失败次数超限 | — |
| `expired` | 请求过期 | — |
| `unknown` | `rid` 不存在 | — |

断言（`assertion`）——「返至本网关验证」的凭证：

```json
{
  "v": "1",
  "gw": "gw_ab12cd34",
  "sub": "admin",
  "name": "站长",
  "role": "owner",
  "emoji": "🛡️",
  "amr": ["pwd", "totp", "device"],
  "aal": 3,
  "rid": "rid_9fK2...",
  "begNonce": "<auth.begin 信封的 nonce>",
  "iat": 1797740060,
  "exp": 1797740180,
  "jti": "ast_7hQ1...",
  "sig": "<断言签名>"
}
```

`role` / `emoji` 是**身份信息**：验证账号在星鉴管理后台登记时选定「网关角色」（`owner` 站长 / `admin` 管理员 / `viewer` 围观群众 / `user` 普通用户 / `guest` 游客，默认 `owner`）。网关不保存用户，登录后会话里的身份（用户名、昵称、角色、头像）全部取自断言，权限判断也只看断言里的 `role`（未知值降级为 `guest`）。

断言签名：`sig = b64u(HMAC-SHA256(K_sign, "SGAP1-ASSERT\n" + rid + "\n" + sub + "\n" + amr.join(",") + "\n" + iat + "\n" + exp + "\n" + jti))`

GW 验签断言（任一不满足即拒绝建立会话）：

1. `gw === 本网关 gatewayId`；
2. `rid === 本次待验证请求的 rid`，`begNonce === 发起 auth.begin 时信封的 nonce`（把断言绑定到这一次具体登录，防跨请求重放）；
3. `sub` 与本网关记录的登录账号一致（不区分大小写）；
4. `amr` 同时包含 `pwd`、`totp`、`device`，且 `aal === 3`；
5. `exp > now`，`jti` 未被使用过（有效期 120 秒）；
6. 用 `K_sign` 重算 `sig` 常量时间比较通过；
7. 用断言身份建立**仅存在于会话内存**的外置身份（`external: true`，不写网关账号库）；`role` 不属于已知角色时按 `guest` 处理。

### 3.4 `auth.cancel` — 取消待验证请求

请求负载：`{ "rid": "rid_9fK2..." }`；响应：`{ "re": "auth.cancel", "ok": true, "cancelled": true }`。之后的 `auth.poll` 返回 `denied`（或 `unknown`）。

### 3.5 `sgap.reply` — 统一响应信封

`type = "sgap.reply"`，`iss = "stargate-auth"`，`aud = gatewayId`，负载必含 `re`（对应请求类型）与 `ok`。

---

## 4. 三因子（3FA）验证流程

| 步骤 | 因子类别 | 名称 | 验证方 | 说明 |
| --- | --- | --- | --- | --- |
| ① `pwd` | 所知（知识） | 验证密码 | AG | 用户仍在 GW 登录页输入，GW 加密封装后交给 AG 用 scrypt 哈希比对 |
| ② `totp` | 所持（持有） | 动态口令 | AG | 6 位 TOTP（RFC 6238，HMAC-SHA1，30 秒，±1 步窗口），同一时间步只能使用一次 |
| ③ `device` | 本机（设备） | 本机通行证 | AG | ECDSA P-256 密钥对；私钥只存在用户这台电脑的浏览器（WebCrypto + IndexedDB），每次登录对 AG 下发的一次性挑战串签名 |

**用户浏览器 ↔ AG 的验证面接口**（同源，`rid` 即能力凭证）：

| 方法与路径 | 请求 | 响应 |
| --- | --- | --- |
| `GET /api/verify/request?rid=` | — | `{ ok, status, siteName, username, gwOrigin, steps, next, hasDevice, deviceLabel, expiresAt, remainingAttempts }` |
| `POST /api/verify/totp` | `{ rid, code }` | `{ ok, next:"device", hasDevice }`；失败 `{ ok:false, code:"E_TOTP", message, remainingAttempts }` |
| `POST /api/verify/device/challenge` | `{ rid }` | `{ ok, mode:"bind"\|"sign", challenge, ticket, expiresAt }`（须 `totp` 已完成） |
| `POST /api/verify/device/bind` | `{ rid, ticket, publicKey, label }` | `{ ok, next:"done" }`；`publicKey` 为 SPKI DER 的 base64（ECDSA P-256） |
| `POST /api/verify/device/sign` | `{ rid, ticket, signature }` | `{ ok, next:"done" }`；`signature` 为 IEEE P1363 原始 `r‖s`（64 字节）的 base64，对 `challenge` 的 UTF-8 字节做 SHA-256 ECDSA |
| `POST /api/verify/deny` | `{ rid }` | `{ ok }` |

挑战串格式：`SGAP1-DEVICE-BIND|{rid}|{nonce}|{expiresAt}` 或 `SGAP1-DEVICE-SIGN|{rid}|{nonce}|{expiresAt}`（Unix **毫秒**），`ticket` 与挑战绑定、一次性、120 秒有效。

状态机：

```
created(pwd✓) ──totp✓──▶ totp_ok ──challenge──▶ device_pending ──bind/sign✓──▶ approved
      │                     │                          │
      └──── deny / 超时 ────┴──── 失败超限 / 超时 ─────┴──▶ denied / expired / cancelled
```

限制（默认值，AG 可配）：

- 密码：连续 5 次失败锁定账号 5 分钟；
- 动态口令：同一请求最多 5 次；账号连续 8 次失败锁定 5 分钟；同一时间步不可复用；
- 本机通行证：同一请求最多 3 次；
- 待验证请求：单接入方最多 200 条，过期即清理。

---

## 5. 网关侧基础防护与同源反向代理（GW）

外置模式下 GW 不做任何因子校验、不保存登录用户，只保留：

1. **登录限流**：按 `IP`（5 分钟 20 次）与 `IP+账号`（5 分钟 8 次失败即锁定 5 分钟）限流，超限返回 `429 + Retry-After`；
2. **封装**：把账号密码用 SGAP-1 加密并签名后发往 AG；密钥缺失或配置不全时直接拒绝（fail-closed，不回退本地密码）；
3. **待验证会话**：`rid → { 账号, beginNonce, 过期时间 }` 仅存内存，TTL 180 秒，上限 200 条；同一 `rid` 的并发轮询合并为一次 `auth.poll`；
4. **断言验签**：按 §3.3 逐项校验，通过后只用断言里的身份信息建立会话（不写账号库、不保存用户）；
5. **同源反向代理验证页**（见 §5.1）：浏览器只访问网关，AG 端口不需要对公网开放；
6. **关闭旁路入口**：外置模式下本地登录 `/api/login`、注册 `/api/register`、首次初始化 `/api/bootstrap`、本地账号增删改一律拒绝（403），避免绕过外置三因子；
7. **审计**：发起、通过、拒绝、限流、AG 不可达均写入系统日志。

### 5.1 验证页反向代理（`/ext-auth/*`）

部署上通常只给 GW 做内网穿透 / 公网暴露，AG 只监听本机或内网。因此 `auth.begin` 返回的 `rid` 由 GW 改写成**同源反代地址**交给浏览器：

```
verifyUrl = /ext-auth/verify?rid=<rid>&back=%2F
```

浏览器只认识 GW 源；GW 按白名单把以下路径转发到 `{authUrl}`（去掉 `/ext-auth` 前缀），其余一律 404：

| 浏览器请求（GW 源） | 转发到 AG | 说明 |
| --- | --- | --- |
| `GET /ext-auth/verify?rid=…&back=/` | `GET /verify?rid=…` | 三因子验证页（页面内资源与接口都用相对路径，自动落在 `/ext-auth/` 下） |
| `GET /ext-auth/verify.js` | `GET /verify.js` | 验证页脚本 |
| `GET /ext-auth/style.css` | `GET /style.css` | 样式 |
| `GET /ext-auth/token` | `GET /token` | 软件令牌页 |
| `GET /ext-auth/token.js` | `GET /token.js` | 软件令牌脚本（网关对响应带 CSP `script-src 'self'`，页面不允许内联脚本，脚本独立成文件） |
| `GET /ext-auth/register?scope=star｜platform&back=/` | `GET /register` | 登录页自助注册页（页面内资源与接口都用相对路径） |
| `GET /ext-auth/register.js` | `GET /register.js` | 注册页脚本（外部文件，兼容 CSP；无内联脚本） |
| `GET /ext-auth/api/register/meta` | `GET /api/register/meta?platform=<网关ID>` | 注册上下文；平台归属由网关代理由服务端注入 |
| `POST /ext-auth/api/register` | `POST /api/register` | 自助注册；网关代理覆盖 `platformId` 为当前网关，浏览器无法伪造 |
| `GET /ext-auth/api/verify/request` | `GET /api/verify/request` | 查询验证请求 |
| `POST /ext-auth/api/verify/totp` | `POST /api/verify/totp` | 动态口令 |
| `POST /ext-auth/api/verify/device/challenge` | `POST /api/verify/device/challenge` | 取本机挑战 |
| `POST /ext-auth/api/verify/device/bind` | `POST /api/verify/device/bind` | 绑定本机通行证 |
| `POST /ext-auth/api/verify/device/sign` | `POST /api/verify/device/sign` | 本机通行证签名 |
| `POST /ext-auth/api/verify/deny` | `POST /api/verify/deny` | 拒绝 |

**不转发**：`/ext-auth/admin*`、`/ext-auth/api/admin/*`、`/ext-auth/sgap/*`——AG 的管理后台与协议端点永远不经过网关暴露。`back` 参数只接受同源相对路径（如 `/`）或 `http(s)://` 地址，验证页的「返回网关」按钮用它回到 GW。

> AG 返回的 `verifyUrl` 字段仍按其自身地址生成，供直连调试使用；经网关登录时浏览器**不应**直接访问 AG，GW 始终使用上面的 `/ext-auth/...` 同源地址。

### 5.2 登录页自助注册（`/ext-auth/register*`）

外置登录的注册入口在**网关登录页**（不在星鉴管理页），注册动作由 AG 完成、页面经 GW 同源反代提供：

1. GW 登录页在 `/api/meta` 返回 `externalRegister = { page: "/ext-auth/register", modes: [{id:"star",name:"星耀账号",...},{id:"platform",name:"只为本平台创建",...}] }`；用户选择归属后打开 `/ext-auth/register?scope=star|platform&back=/`。
2. 两种归属：
   - `scope=star`：**星耀账号**，多平台账号通用，可登录所有接入本 AG 的平台（GW 接入方），`platformId` 为空；
   - `scope=platform`：**只为本平台创建**，`platformId` 绑定当前网关接入方（`client.id`）；其它平台执行 `auth.begin` 返回 `E_WRONG_PLATFORM`。
3. **归属平台由网关强制写入**：GW 收到 `GET /ext-auth/api/register/meta` 时注入 `?platform=<cfg.gatewayId>`，收到 `POST /ext-auth/api/register` 时解析 JSON 并把 `platformId` 覆盖为 `cfg.gatewayId`，忽略浏览器提交的值；AG 校验该接入方存在且启用（否则 `E_PLATFORM_REQUIRED`）。
4. AG `POST /api/register` 校验：账号 2–24 位 `[A-Za-z0-9_.-]`、密码 ≥6 位、账号不重复（不区分大小写）；同一 IP 10 分钟最多 5 次注册（`E_RATE_LIMITED`）；可在 AG 设置 `registerEnabled=false` 关闭注册（`E_REGISTER_CLOSED`）。
5. 自助注册账号固定 `gwRole=guest`（游客），`createdVia=self`；返回一次性动态口令密钥 `totpSecret` 与 `otpauth`。星鉴后台可查看归属标签并把角色改成更高档位。
6. 注册成功页把账号写入同源 `localStorage.gw_reg_prefill`；回到 GW 登录页时自动预填账号并提示，随后按正常三因子流程（密码 → 动态口令 → 本机通行证）登录。
7. 与登录用户一样，注册账号只存在 AG `authdb.json`，GW 不保存任何注册用户信息；本地密码模式下 `/ext-auth/register*` 反代一律 404。

---

## 6. 传输与部署约定

- 默认 AG 监听 `127.0.0.1:4399`（仅本机回环），**只需 GW 能访问它**；公网只暴露 GW（内网穿透 / 反向代理只需指向 GW 端口），验证页与验证接口经 GW 的 `/ext-auth/*` 反代送达浏览器。
- 若隧道/CDN 终止 TLS，请把路径原样（含 `/ext-auth/` 前缀）转发到 GW；GW 生成的验证地址是站内相对路径，不依赖外部域名与协议。
- GW 与 AG 可同机部署（「外置本地电脑」），也可分机部署，此时 AG 放在受信内网或 HTTPS 之后。
- 外置身份不持久化：GW 不写 `admins`，不保存密码 / 昵称 / 角色；每次登录都由断言重新下发。纯外置部署可用启动参数 `--auth-mode external --auth-url … --auth-id … --auth-secret …`（或环境变量 `GW_AUTH_MODE/GW_AUTH_URL/GW_AUTH_ID/GW_AUTH_SECRET`）直接启动，无需也不允许创建本地账号。
- 本机通行证依赖浏览器 WebCrypto（安全上下文）：请通过 `http://localhost` / `http://127.0.0.1` 或 HTTPS 打开验证页（经隧道访问时请用 HTTPS 域名）。
- 协议版本协商：`sgap` 字段不匹配时，接收方直接以 `E_BAD_ENVELOPE` 拒绝，不做降级。

---

## 7. 完整时序

```
 用户浏览器（只访问 GW 源）    星糖网关 GW                    星鉴网关 AG（仅 GW 可达）
     │  POST /api/login/external/begin                  │
     ├──────────────▶│                                  │
     │               │  SGAP auth.begin（加密+签名）     │
     │               ├─────────────────────────────────▶│ 校验信封 / 密码因子
     │               │  ◀──── sgap.reply {rid,verifyUrl} │
     │  ◀─ {rid, verifyUrl:"/ext-auth/verify?rid=…&back=/"}
     │  GET /ext-auth/verify?rid=…（同源反代）            │
     ├──────────────▶│  GET /verify?rid=…（反代转发）    │
     │               ├─────────────────────────────────▶│
     │  ◀─ 验证页 HTML / verify.js / style.css（反代返回） │
     │  POST /ext-auth/api/verify/totp                  │
     ├──────────────▶│  POST /api/verify/totp ──────────▶│ 校验动态口令
     │  POST /ext-auth/api/verify/device/challenge      │
     ├──────────────▶│  ────────────────────────────────▶│ 下发一次性挑战
     │  POST /ext-auth/api/verify/device/bind|sign      │
     ├──────────────▶│  ────────────────────────────────▶│ 校验 ECDSA 公钥 / 签名
     │  ◀─ 三因子通过（验证页显示 approved）               │ 生成断言（含身份 role/name/emoji）
     │               │  SGAP auth.poll（加密+签名）       │
     │               ├─────────────────────────────────▶│
     │               │  ◀──── sgap.reply {approved, assertion}
     │               │  验签断言（gw/rid/begNonce/sub/amr/aal/exp/jti/签名）
     │               │  → 用断言身份建立会话（不存库）
     │  ◀─ poll {status:"approved", token, admin}         │
     │  进入控制台                                        │
```

> 浏览器全程只与 GW 通信；AG 的验证页与验证接口由 GW 以 `/ext-auth/*` 同源反代提供，AG 端口无需暴露公网。
