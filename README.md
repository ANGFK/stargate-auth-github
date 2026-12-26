<h1 align="center">🛡️ 星鉴网关 · StarGate Auth</h1>

<p align="center">
  <b>独立部署的外置三因子登录验证站</b><br/>
  把「这次登录的人是不是本人」从业务网关里摘出来，交给一台独立电脑与三把钥匙：密码、动态口令、本机通行证。
</p>

<p align="center">
  <a href="https://nodejs.org/"><img src="https://img.shields.io/badge/Node-%E2%89%A5%2018-3c873a?logo=node.js&logoColor=white" alt="Node.js ≥ 18" /></a>
  <img src="https://img.shields.io/badge/protocol-SGAP--1-0ea5e9" alt="SGAP-1" />
  <img src="https://img.shields.io/badge/dependencies-0-22c55e" alt="Zero dependencies" />
  <img src="https://img.shields.io/badge/version-1.0.0-6366f1" alt="v1.0.0" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License" /></a>
</p>

<p align="center">
  <a href="docs/产品介绍词.md">产品介绍</a> ·
  <a href="docs/SGAP-1.md">协议规范</a> ·
  <a href="docs/协议接入文档.md">协议接入</a> ·
  <a href="docs/接口文档.md">接口文档</a> ·
  <a href="CHANGELOG.md">更新日志</a>
</p>

<p align="center">
  <img src="docs/assets/architecture.svg" alt="星鉴网关架构：浏览器只访问业务网关，业务网关通过 SGAP-1 与独立部署的星鉴网关通信" width="100%" />
</p>

## 为什么是星鉴网关

星鉴网关把通常写在业务网关里的登录验证拆成一个**独立部署的网站**。星糖网关等业务网关只保留基础防护——登录限流、加密封装、断言验签、会话管理——所有登录流量由网关按 [SGAP-1 协议](docs/SGAP-1.md) 加密封装后送往星鉴，三因子通过后星鉴签发 120 秒有效的签名断言，网关验签后以断言身份建立会话。

- 🛡️ **三因子，缺一不可**：验证密码（所知）＋ 动态口令（所持）＋ 本机通行证（本机私钥现场签名），`amr = [pwd, totp, device]`、`aal = 3`。
- 🕵️ **网关不保存用户信息**：账号、密码哈希、昵称、头像、角色只存在星鉴；网关于是用断言身份建立**仅存内存**的会话。
- 🔒 **验证站不暴露公网**：默认只监听 `127.0.0.1:4399`；验证页、注册页和接口由网关同源反代 `/ext-auth/*` 提供，`/admin`、`/api/admin/*`、`/sgap/v1/*` 永不外露。
- 📦 **零依赖、开箱即用**：只需要 Node.js ≥ 18；内置管理后台、软件令牌、协议规范与接入 / 接口文档。

> 设计上与星糖网关配套使用，也可按 [协议接入文档](docs/协议接入文档.md) 接入任意业务网关。星鉴与业务网关完全解耦：各自的进程、端口、数据库与账号体系。

## 界面预览

| 门户首页 | 三因子验证页 |
| :---: | :---: |
| ![门户首页](docs/assets/portal.png) | ![三因子验证页](docs/assets/verify.png) |
| **管理后台 · 总览** | **管理后台 · 验证账号** |
| ![管理后台总览](docs/assets/admin-overview.png) | ![验证账号](docs/assets/admin-accounts.png) |
| **软件令牌** | **网关接入** |
| ![软件令牌](docs/assets/token.png) | ![网关接入](docs/assets/admin-clients.png) |

> 截图由临时数据目录的演示实例生成，不包含任何真实账号或密钥。

## 快速开始

```bash
node server.js              # 默认 http://127.0.0.1:4399
# 可选参数
node server.js --port 4399 --host 127.0.0.1
```

零依赖，只需要 **Node.js ≥ 18**。也可以 `npm start`，Windows 可直接双击 `start.bat`。首次启动会自动生成空库 `data/authdb.json`。

| 地址 | 用途 |
| --- | --- |
| `/` | 门户首页：三因子与流程介绍 |
| `/admin` | 管理后台：验证账号 / 网关接入 / 验证记录 / 设置（首次打开先创建星鉴管理员） |
| `/verify?rid=…` | 三因子验证页（由网关发起登录后带过来，用户在这里完成 ②③ 因子） |
| `/register?scope=star｜platform&back=/` | 登录页自助注册页（推荐经网关 `/ext-auth/register` 反代打开） |
| `/token` | 软件令牌：输入动态口令密钥，本机计算 6 位 TOTP（替代手机验证器） |
| `/health` | 健康检查 |
| `POST /sgap/v1/{type}` | SGAP-1 协议端点（`ping` / `auth.begin` / `auth.poll` / `auth.cancel`） |

## 接入星糖网关

1. 打开 `http://127.0.0.1:4399/admin`，创建**星鉴管理员**账号。
2. 进入「**网关接入**」→「新建网关接入」，复制 **网关 ID**（`gw_…`）与 **网关密钥**（`gws_…`）。
3. 打开星糖网关控制台 → **设置** → **登录验证** → 选择「外置星鉴网关（三因子）」，填入星鉴地址 `http://127.0.0.1:4399`、网关 ID、网关密钥，**保存**后点「**测试连接**」。
   - 也可以不给网关建任何本地账号：`node server.js --auth-mode external --auth-url http://127.0.0.1:4399 --auth-id gw_… --auth-secret gws_…`，网关启动后直接走星鉴验证。
4. 回到「**验证账号**」，创建与网关登录账号**同名**的验证账号，并选择**网关角色**（站长 `owner` / 管理员 `admin` / 围观群众 `viewer` / 普通用户 `user` / 游客 `guest`）。创建成功的弹窗会显示**动态口令密钥**，之后可随时「查看口令密钥」或「重置动态口令」。

此后登录：输入账号密码 → 网关封装送往星鉴 → 验证页以同源地址 `/ext-auth/verify?rid=…` 打开 → ① 密码已通过 → ② 输入动态口令 → ③ 首次「在这台电脑上绑定通行证」、之后「用本机通行证签名确认」→ 三因子通过 → 断言回到网关验签通过 → 自动进入控制台。

> 本机通行证依赖浏览器 WebCrypto（安全上下文）：请通过 `http://localhost` / `http://127.0.0.1` 或 HTTPS 打开验证页；从局域网纯 HTTP 访问时，验证页会禁用本机通行证按钮并提示。换电脑或清浏览器数据后需管理员「解绑本机通行证」再重绑。

## 三因子与安全机制

| 因子 | 类别 | 验证方式 |
| --- | --- | --- |
| ① 验证密码 | 所知 | 业务网关把账号密码加密封装进 SGAP-1 信封送来，星鉴用 scrypt 哈希比对 |
| ② 动态口令 | 所持 | 6 位 TOTP（RFC 6238 / SHA1 / 30 秒 / ±1 步），同一时间步只能使用一次 |
| ③ 本机通行证 | 本机 | 浏览器内生成 ECDSA P-256 密钥对，私钥不出这台电脑；每次登录现场签名一次性挑战 |

- **断言**：三因子齐备后签发 120 秒有效的签名断言，包含身份 `sub / name / role / emoji` 与 `gw / rid / begNonce / amr / aal / exp / jti / 签名`；网关用 `auth.poll` 取回并逐项验签后才建立会话。用户角色（网关权限）由星鉴「验证账号 → 网关角色」决定，网关不保存任何用户信息。
- **防爆破锁定**：密码失败 5 次锁定 5 分钟；动态口令失败 8 次锁定 5 分钟；单次验证请求中口令最多尝试 5 次、设备签名最多 3 次。
- **协议安全**：AES-256-GCM 加密 + HMAC-SHA256 签名 + AAD 绑定信封头 + `(iss, id)` 防重放；`fail-closed`，校验失败一律拒绝。
- **传输边界**：星鉴默认只监听 `127.0.0.1:4399`，浏览器只访问业务网关；同源反代白名单见 [SGAP-1.md §5.1](docs/SGAP-1.md)。

## 登录页自助注册

用户无需进入管理后台，可直接在**平台登录页**注册账号：

1. 在网关登录页点「还没有账号？注册一个」→ 在登录卡片中选择账号归属：
   - 🌟 **星耀账号**：多平台账号通用，一次注册可登录所有接入本星鉴网关的平台；
   - 🏠 **只为本平台创建**：只可登录当前平台，绑定当前网关接入方（`client.id`）。
2. 经网关同源反代 `/ext-auth/register?scope=star|platform&back=/` 打开注册页，填写账号、昵称（选填）、密码（≥ 6 位）。
3. 成功页给出**动态口令密钥**（只显示这一次，可复制或去「软件令牌」），回到登录页后账号自动预填。

实现要点：

- **归属平台不可伪造**：网关反代 `GET /api/register/meta` 时注入 `?platform=<本网关 ID>`，`POST /api/register` 时由网关服务端覆盖 `platformId`；星鉴校验该接入方存在且已启用。
- **平台隔离**：`scope=platform` 的账号在其它平台执行 `auth.begin`（即使密码正确）会被星鉴以 `E_WRONG_PLATFORM` 拒绝；`scope=star` 的星耀账号可跨平台登录。旧数据默认迁移为星耀账号。
- **角色与限流**：自助注册账号默认为游客 `guest`，管理员可在「验证账号」里改网关角色；同一 IP 10 分钟最多注册 5 个账号；可在星鉴设置接口 `PATCH /api/admin/settings { "registerEnabled": false }` 临时关闭注册。

## 文档

| 文档 | 内容 |
| --- | --- |
| [docs/SGAP-1.md](docs/SGAP-1.md) | 协议规范：信封格式、密钥派生、消息、断言、错误码、反代白名单、状态机与时序 |
| [docs/协议接入文档.md](docs/协议接入文档.md) | 如何对接 SGAP-1：接入准备、信封与断言校验、消息定义、白名单、自助注册、示例代码与检查清单 |
| [docs/接口文档.md](docs/接口文档.md) | 全部 HTTP 接口参考：验证页 / 自助注册 / 管理后台 / SGAP 端点、错误码与数据模型 |
| [docs/产品介绍词.md](docs/产品介绍词.md) | 产品定位、Slogan、长 / 短版文案、核心卖点与适用场景 |
| [CHANGELOG.md](CHANGELOG.md) | 版本更新记录 |
| [SECURITY.md](SECURITY.md) | 安全模型、边界与漏洞报告方式 |
| [CONTRIBUTING.md](CONTRIBUTING.md) | 开发约定与提交前自检 |

## 目录结构

```
stargate-auth/
├── server.js            HTTP 入口：SGAP 端点、验证页接口、注册接口、管理接口、静态页面
├── start.bat            Windows 一键启动
├── package.json         npm start / dev（零依赖）
├── LICENSE              MIT
├── SECURITY.md          安全策略
├── CONTRIBUTING.md      贡献指南
├── CHANGELOG.md         更新日志
├── src/
│   ├── sgap.js          SGAP-1 信封：密钥派生、AES-256-GCM、HMAC 签名、防重放、断言签名
│   ├── verify.js        三因子状态机 + auth.begin / auth.poll / auth.cancel
│   ├── register.js      登录页自助注册（星耀账号 / 只为本平台创建、限流、校验）
│   ├── admin.js         管理后台 API
│   ├── crypto.js        scrypt、base32、TOTP（RFC 6238）
│   └── store.js         data/authdb.json 持久化
├── public/
│   ├── index.html       门户首页
│   ├── verify.html/js   三因子验证页（WebCrypto 本机通行证）
│   ├── register.html/js 登录页自助注册页
│   ├── token.html       软件令牌（纯前端 TOTP）+ token.js
│   ├── admin.html/js    管理后台
│   └── style.css        样式
├── docs/
│   ├── SGAP-1.md        协议规范
│   ├── 协议接入文档.md   接入指南
│   ├── 接口文档.md       HTTP 接口参考
│   ├── 产品介绍词.md     产品宣传文案
│   └── assets/          README 截图与架构图
├── .github/workflows/   CI（语法检查 + 启动冒烟）
└── data/authdb.json     运行时生成：管理员 / 账号 / 接入方 / 审计日志（已被 .gitignore 忽略）
```

## 部署与安全说明

- **只给业务网关访问**：星鉴默认监听 `127.0.0.1:4399`，**不要给星鉴端口做公网穿透**。浏览器访问的验证页、注册页、令牌页和对应接口由业务网关以 `/ext-auth/*` 同源反代提供（白名单外一律 404）。
- **数据文件**：`data/authdb.json` 保存管理员、验证账号（密码为 scrypt 哈希）、TOTP 密钥、本机通行证公钥、网关共享密钥与审计日志。请限制文件权限、妥善备份，**不要提交到版本库**（`.gitignore` 已排除 `data/`，发布包也不含它）。
- **共享密钥**：`gws_…` 需要同时用于加密与签名，因此以明文存于 `data/authdb.json`；泄露后在「网关接入」里**轮换密钥**即可作废旧密钥。
- **跨机部署**：如用 `--host 0.0.0.0` 部署到另一台电脑，请置于 HTTPS 或受信内网之后，并在业务网关里填写实际可达的星鉴地址。
- **不要暴露管理端**：`/admin`、`/api/admin/*`、`/sgap/v1/*` 只应让本机或受信网络访问。
- **前端脚本无内联**：令牌页脚本独立为 `token.js`，兼容业务网关的 `script-src 'self'` CSP 策略。

## 参与贡献

欢迎提交 issue 与 pull request。开发约定、提交前自检与代码风格见 [CONTRIBUTING.md](CONTRIBUTING.md)；安全问题请按 [SECURITY.md](SECURITY.md) 私下报告，不要公开披露细节或真实凭据。

## 许可

本项目基于 [MIT License](LICENSE) 开源。© 2026 StarGate Auth contributors

---

## English

**StarGate Auth** is a standalone, zero-dependency Node.js (≥ 18) authentication service implementing the **SGAP-1** protocol. It moves console login verification out of your API gateway: password (scrypt) + TOTP + a device-bound ECDSA P-256 passkey, issuing a short-lived signed assertion. The gateway keeps only rate limiting, envelope sealing, assertion verification and sessions — it stores no user records — while the auth service stays bound to `127.0.0.1:4399` behind the gateway's same-origin `/ext-auth/*` reverse proxy. Documentation is in Chinese: see [`docs/SGAP-1.md`](docs/SGAP-1.md), [`docs/协议接入文档.md`](docs/协议接入文档.md) and [`docs/接口文档.md`](docs/接口文档.md).
