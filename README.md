# AI Infra Gateway

通过一个网关，把指定的 SSH 主机和 MySQL 实例授权给 AI Agent。管理员在 Web 控制台配置目标、权限、审批与审计。Agent 通过 MCP 或 HTTP API 使用自己的 Token，无需持有服务器私钥或数据库管理密码。

[镜像发布记录](https://github.com/newwuyu/ai-infra-gateway/actions/workflows/image.yml) · [容器镜像](https://github.com/newwuyu/ai-infra-gateway/pkgs/container/ai-infra-gateway) · [Compose 部署文件](./docker-compose.yml)

| 功能 | 可以配置什么 |
| --- | --- |
| SSH | 多个目录的读、写、删除权限，命令模板或受限命令，需要审批的操作，超时和输出上限 |
| MySQL | 授权数据库、表范围、允许及需审批的语句、写操作条件、查询行数与字节上限、列脱敏 |
| Agent | 绑定目标与策略，轮换 Token，设置调用频率和连续拒绝阈值 |
| 审批与审计 | 单次审批、操作结果、拒绝原因、审计记录，支持飞书、钉钉、Telegram、Bark 和通用 Webhook |

## 使用 Docker Compose 部署

准备一台安装了 Docker Engine 和 Docker Compose v2 的 Linux 主机。镜像支持 `linux/amd64` 和 `linux/arm64`，包含管理前端和两个架构的 SSH Runner。部署机只需 [docker-compose.yml](./docker-compose.yml)，无需下载源码或安装 Go、Node.js。

[GitHub 仓库](https://github.com/newwuyu/ai-infra-gateway) 和 [GHCR 镜像](https://github.com/newwuyu/ai-infra-gateway/pkgs/container/ai-infra-gateway) 均已公开。拉取镜像无需登录 GitHub 或配置个人访问令牌。管理控制台仍需登录，Agent 仍需使用授权 Token。

### 1. 获取部署文件

首次部署时，在 Linux 服务器上创建专用目录并下载 [docker-compose.yml](https://raw.githubusercontent.com/newwuyu/ai-infra-gateway/main/docker-compose.yml)。已有部署请保留现有配置，直接按[更新与回滚](#更新固定版本与回滚)操作。

```bash
mkdir -p "$HOME/ai-infra-gateway"
cd "$HOME/ai-infra-gateway"
curl -fsSL https://raw.githubusercontent.com/newwuyu/ai-infra-gateway/main/docker-compose.yml -o docker-compose.yml
```

### 2. 启动并检查

在同一目录执行以下命令。Compose 会拉取公开镜像 `ghcr.io/newwuyu/ai-infra-gateway:latest`。

```bash
mkdir -p data secrets
chmod 700 data secrets
docker compose pull
docker compose up -d --no-build --wait
docker compose ps
curl -fsS http://127.0.0.1:8080/healthz
```

健康接口应返回 `{"status":"ok"}`。首次随机密码写入 `./data/initial-admin-password.txt`，请在可信终端查看。登录后立即修改密码并删除该文件。

```bash
sudo cat ./data/initial-admin-password.txt
```

默认管理员是 `admin`。Compose 只监听宿主机回环地址。如果网关部署在远程主机，可在本地电脑建立 SSH 隧道。

```bash
ssh -N -L 8080:127.0.0.1:8080 user@gateway-host
```

在本地浏览器打开 [管理控制台](http://127.0.0.1:8080/)。跨网络提供服务时，在反向代理配置 HTTPS 和访问控制，按实际代理地址设置 `TRUSTED_PROXIES`。

### 3. 配置第一个 Agent

1. 在控制台添加 SSH 主机或 MySQL 实例，完成下面对应的纳管检查。
2. 创建 Agent，妥善保存只展示一次的 Token。轮换后要同步更新调用方。
3. 为 Agent 选择一个已就绪的目标。先配置只读授权，明确允许的目录或表，模拟检测后保存。
4. 调用 `list_instances` 确认只返回预期目标，再在测试环境验证允许、拒绝和审批三种结果。

## 目标环境要求

### SSH

网关会通过管理账号自动部署 `gw-runner`，创建或复用独立的低权限执行账号，并管理对应的 SSH 公钥。**纳管会修改目标主机。** 管理账号需要部署权限，首次信任指纹前请通过独立渠道核对。

- 目标为 Linux amd64 或 arm64，须启用 Landlock 且 ABI 至少为 3。建议使用 Linux 6.2 或更新内核，最终以纳管探测为准。CentOS 7 默认 3.10 内核不满足要求。
- 执行账号与管理账号必须不同。网关检查 UID、GID、组成员和非交互 sudo/doas 探测结果。管理员仍需核对宿主机授权、ACL 和 capabilities。
- 子目录不能收窄已从父目录获得的 Landlock 权限。按所需范围选择目录，避免先给过宽的父目录授权。
- 命令先通过策略检查，再由目标机 Runner 应用 Landlock。生产使用前应在目标系统验证实际的读、写、删除和回滚行为。

### MySQL

网关自身默认使用 SQLite。被授权的目标 MySQL 需要另外添加。纳管账号需有目标库所需的建号、改密、授权、撤权和删号能力。

- 实例的数据库范围沿用 `default_db` 字段，多个库用英文逗号分隔，例如 `orders,warehouse`。留空时可从管理账号可见的所有库中选择，保存策略时逐库验证权限。变更实例范围会禁用已有策略，需重新纳管并核对授权。
- Agent 的授权范围由策略 `rules_json` 中的 `database_mode` 控制。三种模式都受实例范围限制，默认排除 `mysql`、`sys`、`information_schema` 和 `performance_schema`。旧单库策略继续使用原库。

| 授权模式 | database_mode | 授权行为 |
| --- | --- | --- |
| 指定数据库 | `selected`（默认） | 必须提交 `allowed_databases`，例如 `["orders","warehouse"]`。 |
| 全选当前数据库 | `current` | 保存时由服务端获取当前可用库。后续编辑保留原清单，点击「保存时重新全选」或提交空数组可更新清单。 |
| 所有数据库（动态） | `dynamic` | 保存、服务启动和每分钟检查可用库，按库同步授权。没有符合条件的库时保留策略，暂不允许访问。 |

- 自动选库只包含管理账号可见且库名符合网关规则的数据库。动态模式不授予全局权限。发现失败时保留原清单，后续自动重试。同步更新清单后，原待审批和已通过的审批作废。删除后在两次检查之间重建的同名库仍按库名授权。
- 首个授权库为连接默认库，动态同步尽量保留原默认库。其他授权库可通过 `warehouse.stock` 访问。表结构查询也支持 `库名.表名`。
- 表规则中的裸表名适用于每个已选库，带库名的规则仅适用于指定库。启用表白名单时，每个已选库都要有可授权的表。动态模式会跳过不匹配任何白名单条目的库。
- 策略同步会在目标 MySQL 上管理 `agw_ro_*`、`agw_rw_*` 专属账号。修改、禁用和解绑会影响真实授权。
- 只读查询使用专用连接并检查只读会话。更新和删除可能需要同表的 SELECT 权限。查询返回上限不限制写操作的影响行数。
- 启用策略至少需要一项允许或需审批的操作。撤销全部权限请禁用策略。表白名单留空可能覆盖所有已选库，请在保存前确认范围。

## 接入 Agent

支持带请求头的 MCP Streamable HTTP 客户端。将配置中的占位值换成客户端安全保存的 Agent Token。远程客户端应使用自己的隧道或 HTTPS 地址。

```json
{
  "mcpServers": {
    "ai-infra-gateway": {
      "url": "http://127.0.0.1:8080/mcp",
      "headers": {
        "Authorization": "Bearer <AGENT_TOKEN>"
      }
    }
  }
}
```

| MCP 工具 | HTTP 接口 |
| --- | --- |
| `list_instances` | `GET /api/v1/agent/instances` |
| `ssh_list_templates` | `POST /api/v1/agent/ssh/templates` |
| `ssh_exec` | `POST /api/v1/agent/ssh/exec` |
| `mysql_schema` | `POST /api/v1/agent/mysql/schema` |
| `mysql_query` | `POST /api/v1/agent/mysql/query` |
| `check_approval` | `GET /api/v1/agent/approvals/{id}` |

HTTP 客户端可以先查询授权目标。示例假设已通过安全方式设置环境变量 `AGENT_TOKEN`。

```bash
curl -fsS -H "Authorization: Bearer ${AGENT_TOKEN}" \
  http://127.0.0.1:8080/api/v1/agent/instances
```

收到 `pending_approval` 时保存 `approval_id`。批准后携带该 ID 重试原请求，审批只能消费一次。审批已消费不代表执行成功，请检查返回状态、退出码和审计结果。

## 更新、固定版本与回滚

仅需拉取镜像时，可直接执行 `docker pull ghcr.io/newwuyu/ai-infra-gateway:latest`。更新已部署的服务时，请在原 Compose 目录执行下面的命令。更新前备份数据和对应密钥，记录当前镜像摘要。

```bash
docker image inspect "$(docker compose images -q ai-gateway)" --format '{{json .RepoDigests}}'
docker compose pull
docker compose up -d --no-build --wait
curl -fsS http://127.0.0.1:8080/healthz
```

需要固定版本时，在部署目录的 `.env` 中设置 `GATEWAY_IMAGE`。可使用发布记录中的 `sha-<完整提交号>` 标签，或用镜像摘要精确指定版本。

```dotenv
GATEWAY_IMAGE=ghcr.io/newwuyu/ai-infra-gateway@sha256:<已验证的镜像摘要>
GATEWAY_PORT=8080
```

回滚时将其改为上次记录的镜像摘要，重新执行拉取和启动命令。网关启动会自动迁移表结构。若旧程序与新库不兼容，请先停机，再恢复同一时间点的数据和密钥。切换镜像不会自动撤销已经执行的远端操作。

## 数据、密钥和恢复

| 宿主机文件 | 用途 |
| --- | --- |
| `./data/gateway.db` | SQLite 管理数据、授权、审批及审计记录 |
| `./secrets/master.key` | 加密管理凭据及专属账号密码的主密钥，必须与数据分开安全备份 |
| `./data/initial-admin-password.txt` | 仅首次随机生成密码时创建，已有同名文件不会被覆盖 |

- 备份 SQLite 前停止网关，备份整个 `data` 目录和对应主密钥，完成后再启动。旧版若使用 `./data/master.key`，升级前先将原密钥迁移到新挂载位置或显式配置原路径，不能用新密钥替代。
- 主机复检或授权变更期间，网关用 `access_holds` 暂停相关调度。策略 `enabled` 表示配置，`dispatch_held` 表示暂停。暂停请求不累计 Agent 拒绝次数。若操作中断后持续暂停，请核对目标，重新纳管 SSH 主机或重新同步 MySQL 策略。
- MySQL 回收失败时，在实例页面核对待清理账号。若提示入队失败，请人工核对远端账号。账号身份无法核实会阻止自动删除。
- 默认使用单个网关实例。资源互斥在单个进程内生效，不要让多个实例并发管理同一组目标。

### 可选配置

部署端的 `GATEWAY_IMAGE` 和 `GATEWAY_PORT` 由 Compose 读取。以下变量需要在服务的 `environment` 中显式传入。

| 变量 | 默认或用途 |
| --- | --- |
| `DB_DRIVER` / `DB_DSN` | Compose 使用 `sqlite` 和 `/app/data/gateway.db`，也可使用外部 MySQL |
| `GATEWAY_MASTER_KEY_FILE` | 容器默认 `/app/secrets/master.key`，直接运行二进制默认 `./data/master.key` |
| `GATEWAY_MASTER_KEY` | 显式提供的主密钥优先，支持 32 字节密钥的 Base64 或 64 位十六进制 |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | 首次初始化管理员，后续修改环境变量不会重置已存在的账号 |
| `JWT_TTL_HOURS` | 管理会话时长，默认 8 小时 |
| `APPROVAL_TTL_MINUTES` | 审批有效期，默认 5 分钟 |
| `TRUSTED_PROXIES` | 逗号分隔的可信反向代理地址或网段，默认仅回环地址 |

## 构建与发布

推送到 `main` 后，[GitHub Actions](./.github/workflows/image.yml) 使用仓库的 `GITHUB_TOKEN` 构建并发布双架构镜像，无需在仓库中保存个人令牌。工作流从 GHCR 拉取本次提交的镜像，以 Compose 启动并检查健康接口、管理页面和初始化文件。验证通过后才更新 `latest`。部署服务器按需拉取，不会自动更新。

本地构建镜像可以执行 `docker build -t ai-infra-gateway:dev .`。直接从源码运行时，先准备 Go 1.26、Node.js 22 和 npm，并生成二进制内嵌的前端和 Runner。

```bash
(cd web && npm ci && npm run build)
mkdir -p runners
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags="-s -w" \
    -o "runners/gw-runner-linux-$arch" ./cmd/gw-runner
done
go test ./...
go build -o ai-gateway ./cmd/gateway
GATEWAY_MASTER_KEY_FILE=./secrets/master.key ./ai-gateway
```
