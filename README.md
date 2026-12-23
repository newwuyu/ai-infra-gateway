# AI Infra Gateway (SSH Landlock & MySQL Native GRANT 安全网关)

面向个人与小团队的**单二进制、零 CGO、自带可视化管理后台**的 AI Agent 安全代理网关。

## 核心架构与安全模型

网关将权限边界**下沉到目标机内核 / 数据库引擎原生强制执行**，同时通过强制准入检测（`Ready` 门禁）确保不满足安全条件的主机或数据库无法被绑定使用：

- **SSH 主机（强制 Linux Landlock LSM + 自动部署 `gw-runner`）**
  - 内置 `linux/amd64` 与 `linux/arm64` 双架构纯 Go 静态 `gw-runner`（无需手动上传）。
  - 纳管流程：认证前探测 HostKey 指纹 → 确认绑定 → 自动检测 Linux 架构与 **Landlock ABI** → 自动安装 `gw-runner` → 自动创建低权限执行账号（如 `agw_exec`）并签发专属 Ed25519 密钥。
  - **执行期无降级路径**：AI Agent 仅通过独立低权限执行账号（不可与管理账号同名，且校验非 UID/GID 0、非 root 组、非交互 `sudo -n`/`doas -n` 不可用）调用 `gw-runner`，内部 `runtime.LockOSThread()` → 应用 Landlock → `syscall.Exec("/bin/sh", ...)` 原地替换进程镜像，避免非沙盒降级执行。自定义 SUID、宿主 ACL 及更细粒度的权限策略仍需主机管理员加固，上线前建议在目标 Linux 6.2+ 主机完成实机验收。
  - 策略层严格遵循 Landlock 父子权限叠加语义（禁止子目录收窄父目录权限），并统一对模板命令与自由命令执行 AST 校验。

- **MySQL 实例（原生 `GRANT` 最小权限隔离）**
  - 纳管流程：校验连通性、`default_db` 及管理账号 `CREATE USER` / `GRANT` / `DROP USER` 权限；不满足条件不可授权。
  - 绑定或修改策略时，网关自动在目标 MySQL 创建/同步专属最小权限账号（`agw_ro_*` 仅授 `SELECT` 且连接级强制 `READ ONLY`，`agw_rw_*` 仅授策略允许的精确表与精确 DML 权限）；解绑或删除实例时自动 `DROP USER`。
  - 叠加 AST 校验（禁多语句、禁危险函数与 `INTO OUTFILE`、禁系统库、强制 `WHERE` 校验、自动 `LIMIT`、敏感列脱敏）。

- **凭证与后台安全**
  - 所有管理密码、SSH 私钥、自动签发的执行密钥与 `agw_*` 账号密码均使用 `AES-256-GCM` + `AAD` 加密存储，主密钥（`GATEWAY_MASTER_KEY` 或独立的 `./secrets/master.key`）与数据库物理分离；前端严格只写不可读。**旧版升级提示**：若已有 `./data/master.key`，请先迁移至 `./secrets/master.key` 或显式设置 `GATEWAY_MASTER_KEY_FILE=/app/data/master.key`（若检测到已有密文或旧密钥文件，网关将拒绝生成新密钥以防数据不可解密）。
  - 首次未配置 `ADMIN_PASSWORD` 时，随机初始密码写入 `./data/initial-admin-password.txt`（`0600`），写入失败会回滚初始管理员创建事务并拒绝启动（可修复权限或设置 `ADMIN_PASSWORD` 后重试），绝不打印明文到标准输出/错误日志。
  - 网关在 SSH 纳管与执行账号复检中统一执行 `id -u` / `id -g` / `id -G` / `sudo -n true` / `doas -n true` 探测：确认违规（退出码 `20`）会立即停止调度；环境无法核实（缺少 `su`/`runuser` 等）或连接超时则单独报错区分，不混同为违规。自定义 SUID 文件、Linux capabilities 或宿主 ACL 等系统级加固仍需主机管理员维护。
  - **直接运行/裸镜像提示**：默认 `GATEWAY_MASTER_KEY_FILE` 为 `./data/master.key`；生产建议通过环境变量 `GATEWAY_MASTER_KEY` 或将 `GATEWAY_MASTER_KEY_FILE` 指向独立目录/密钥挂载卷（如 Compose 中的 `/app/secrets/master.key`）。
  - 生产环境建议前置 Nginx / Caddy 配置 HTTPS 反向代理，并通过 `TRUSTED_PROXIES` 显式配置可信代理地址。
  - 后台支持登录防爆破限流（5 分钟 5 次触发 HTTP `429`）、改密后旧 JWT 立即失效（`token_version`）。
  - 审批流绑定规范化请求 `SHA-256` 指纹且单次有效，支持飞书 / 钉钉 / Telegram / Bark / 通用 Webhook。

## 快速启动

### 方式一：本地运行（单二进制）

```bash
# 1. 交叉编译内置 Landlock runner
mkdir -p runners
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o runners/gw-runner-linux-amd64 ./cmd/gw-runner
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o runners/gw-runner-linux-arm64 ./cmd/gw-runner

# 2. 构建前端
cd web && npm install && npm run build && cd ..

# 3. 编译单二进制（自动嵌入前端与双架构 runner）
go build -o ai-gateway ./cmd/gateway

# 4. 启动（默认 SQLite：./data/gateway.db）
./ai-gateway
```

### 方式二：Docker Compose

```bash
docker compose up -d --build
cat ./data/initial-admin-password.txt   # 若未设置 ADMIN_PASSWORD，查看首次随机密码后请改密并删除该文件
```

### 环境变量

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `PORT` | `8080` | 监听端口 |
| `DB_DRIVER` | `sqlite` | `sqlite` 或 `mysql` |
| `DB_DSN` | `./data/gateway.db` | SQLite 文件路径或 MySQL DSN |
| `GATEWAY_MASTER_KEY` | 自动生成 `./data/master.key` | 32 字节 Base64 或 64 位 Hex 主密钥 |
| `JWT_TTL_HOURS` | `8` | 管理员会话有效期（小时） |
| `TRUSTED_PROXIES` | `127.0.0.1,::1` | 显式可信反向代理列表 |
| `APPROVAL_TTL_MINUTES` | `5` | 审批单有效期（分钟） |

## 接入 AI Agent（MCP 配置示例）

```json
{
  "mcpServers": {
    "ai-infra-gateway": {
      "url": "http://localhost:8080/mcp",
      "headers": {
        "Authorization": "Bearer agw_你的专属Token"
      }
    }
  }
}
```
