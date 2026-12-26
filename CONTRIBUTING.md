# 参与贡献（Contributing）

欢迎提交 issue 与 pull request 改进星鉴网关。

## 开发环境

- Node.js ≥ 18（项目**零依赖**，无需 `npm install`）。
- 启动：`node server.js`（默认 `http://127.0.0.1:4399`，数据写入 `data/authdb.json`）。
- 首次启动后可访问 `/admin` 创建管理员，再在「网关接入」新建接入方自查完整流程。

## 提交前自检

```bash
node --check server.js
for f in src/*.js public/*.js; do node --check "$f"; done
```

再启动一次实例做冒烟检查：

```bash
SGA_PORT=4399 SGA_DATA_DIR="$(mktemp -d)" node server.js &
curl -fsS http://127.0.0.1:4399/health
curl -fsS http://127.0.0.1:4399/api/admin/meta
```

并确认 `/`、`/admin`、`/verify`、`/register`、`/token` 与对应脚本返回 200。

## 约定

- 保持**零运行时依赖**、CommonJS 写法与 Node ≥ 18 兼容。
- 不要提交 `data/`、真实账号、密钥或日志；演示/调试请使用临时 `SGA_DATA_DIR`。
- 涉及协议、接口或行为的改动请同步更新 `docs/`（并保持 `docs/SGAP-1.md` 与接入方网关的副本一致）。
- 安全相关问题请不要开公开 issue，按 [SECURITY.md](SECURITY.md) 私下报告。
- 每个 PR 尽量聚焦一件事，并在描述里写清动机、改动点与验证方式。

## 提交信息

建议使用简短的前缀：`feat:`、`fix:`、`docs:`、`refactor:`、`chore:`。
