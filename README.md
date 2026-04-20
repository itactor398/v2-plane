# v2-plane

`v2-plane` 是一个面向企业代理接入场景的自托管控制平面，使用 Go 实现。

它负责统一管理：

- 企业认证与登录入口
- 用户生命周期与权限控制
- 多客户端订阅生成
- 节点登记、配置下发与运行时联动
- 审计、流量和访问记录

它**不负责**重新实现代理运行时本身。实际流量转发仍继续复用 `Xray`、`sing-box`、`hysteria` 等现有生态；当前仓库已经提供了和 `Xray` 联动的最小 `node-agent`。

## 这个项目适合做什么

如果你要解决的是下面这类问题，`v2-plane` 就是这个仓库要做的事：

- 统一接入本地管理员、LDAP、OIDC / SSO 登录
- 按 OU、用户组、用户个人做登录授权
- 给不同客户端输出订阅地址和模板
- 管理节点、向节点下发配置并回传运行状态
- 在后台查看审计、在线数量、流量和节点事件

如果你要的是这些东西，这个仓库暂时**不**是：

- 不是代理协议内核
- 不是节点一键安装脚本集合
- 不是完整的企业级运维平台成品

## 组件关系

| 组件 | 作用 |
| --- | --- |
| `v2-plane` 控制面 | 提供 Web UI、登录、权限、订阅、节点管理、审计与 API |
| `node-agent` | 部署在节点机器上，使用 `AgentToken` 从控制面拉配置并驱动本地运行时 |
| `Xray` | 当前已接入的实际代理运行时，由 `node-agent` 生成配置并拉起 / 重载 |
| 客户端 | 通过控制面生成的订阅地址获取配置 |

典型链路是：

1. 用户在控制面登录。
2. 控制面根据权限规则决定是否允许访问。
3. 控制面为用户生成订阅地址和客户端配置。
4. 节点上的 `node-agent` 定期向控制面同步节点配置和用户数据。
5. `node-agent` 在本地生成 `Xray` 配置，拉起运行时，并回传流量、在线会话和访问审计。

## 当前已具备能力

| 模块 | 当前支持 |
| --- | --- |
| 认证与会话 | 本地管理员、LDAP、OIDC / SSO、会话持久化、登录失败限速 |
| 用户管理 | 当前用户 / 归档用户、搜索、分页、归档 / 恢复 / 删除 |
| 权限控制 | OU / 用户组 / 用户规则、LDAP 目录同步、规则排序、默认拒绝 |
| 订阅中心 | 用户订阅令牌、多客户端订阅地址、模板管理、节点分配 |
| 节点管理 | 节点录入、`AgentToken`、节点 API、`node-agent` 最小联动 |
| 审计与日志 | 流量统计、在线会话、访问域名 / 外部 IP、系统日志、节点事件 |
| 存储 | 默认 `SQLite`，可切换 `PostgreSQL` |
| 安全 | 敏感配置密文存储、本地管理员密码哈希、应急恢复入口 |

更细的模块状态见：

- `./docs/current-status.md`
- `./docs/modules.md`
- `./docs/roadmap.md`

## 快速开始：先在本地跑起来

这是给第一次进入仓库的人准备的最短路径。它会启动一个本地可登录的控制面，不要求你先接 LDAP、OIDC 或 PostgreSQL。

### 前置条件

- `Go 1.26+`
- 能在本机访问 `http://127.0.0.1:9090`

### 启动 Demo

```bash
cd /opt/v2/v2-plane
export V2_PLANE_LOCAL_ADMIN_PASSWORD='ChangeMe-Admin'
bash demo/run.sh
```

Demo 模式会使用：

- 配置文件：`./demo/control-plane.sqlite.yaml`
- 数据文件：`./demo/data/control-plane.db`
- 默认监听：`0.0.0.0:9090`

打开浏览器访问：

```text
http://127.0.0.1:9090/login
```

使用本地管理员登录：

- 用户名：`admin`
- 密码：启动前通过 `V2_PLANE_LOCAL_ADMIN_PASSWORD` 指定

如果你没有显式设置密码，当前 Demo 会回退到内置默认密码 `admin`。这只适合本地体验，不适合对外部署。

### 快速验证

如果你想先确认认证 / 权限控制链路没有问题，可以直接跑仓库内的 smoke test：

```bash
cd /opt/v2/v2-plane
bash demo/verify-auth.sh
```

如果你想把 Demo 数据清空重新来一遍：

```bash
cd /opt/v2/v2-plane
bash demo/reset.sh
```

更详细的本地验证说明见：

- `./demo/README.md`

## 正式使用：控制面怎么部署

下面是控制面的最小部署流程。仓库目前没有提供一键安装器，因此最稳妥的方式是按配置文件和启动命令手动落地。

### 1. 准备配置文件

你可以直接编辑：

- `./config/control-plane.yaml`

也可以参考样例：

- `./config/control-plane.example.yaml`

至少需要确认这些字段：

- `server.listen`
  控制面监听地址，默认是 `0.0.0.0:9090`
- `server.public_base_url`
  控制面对外可访问地址。登录回调、订阅地址和外部访问都依赖它
- `database.driver`
  本地可用 `sqlite`，生产环境建议 `postgres`
- `database.sqlite_path`
  使用 `sqlite` 时的数据库文件路径
- `database.host` / `port` / `database` / `username`
  使用 `postgres` 时的连接参数
- `auth.local_admin_enabled`
  是否启用本地管理员入口
- `auth.demo_directory_enabled`
  生产环境必须保持 `false`
- `auth.ldap_*` / `auth.oidc_*`
  如果需要企业认证，在这里配置

### 2. 注入敏感信息

生产环境建议通过环境变量注入密码和 secret，不要把明文直接写入 YAML：

```bash
export V2_PLANE_LOCAL_ADMIN_PASSWORD='Strong-Admin-Password'
export V2_PLANE_DB_PASSWORD='Replace-With-DB-Password'
export V2_PLANE_LDAP_BIND_PASSWORD='Replace-With-LDAP-Password'
export V2_PLANE_OIDC_CLIENT_SECRET='Replace-With-OIDC-Secret'
export V2_PLANE_SECRET_KEY='Replace-With-Secret-Key'
```

说明：

- `V2_PLANE_LOCAL_ADMIN_PASSWORD` 或 `V2_PLANE_LOCAL_ADMIN_PASSWORD_HASH`
  用来覆盖本地管理员密码
- `V2_PLANE_SECRET_KEY`
  用来加解密数据库、LDAP、OIDC 等敏感配置；如果后台已经保存了密文字段，启动时必须提供它

### 3. 启动控制面

开发态直接运行：

```bash
cd /opt/v2/v2-plane
go run ./cmd/server
```

或者先构建再启动：

```bash
cd /opt/v2/v2-plane
make build
./bin/v2-plane
```

如果你想用自定义配置路径启动：

```bash
cd /opt/v2/v2-plane
export V2_PLANE_CONFIG='/path/to/control-plane.yaml'
go run ./cmd/server
```

### 4. 首次登录后建议按这个顺序配置

1. 先确认本地管理员可以稳定登录。
2. 在后台完成 LDAP 或 OIDC 配置联调。
3. 配置权限规则，确认默认拒绝策略符合预期。
4. 创建订阅模板并分配节点。
5. 新增节点，复制 `AgentToken`，再去部署节点侧 `node-agent`。

### 5. 生产环境注意事项

- 对外部署时，`server.public_base_url` 不应再是本地地址。
- 只要 `public_base_url` 是外部地址，服务启动时就会拒绝以下不安全配置：
  - 仍然依赖默认本地管理员密码
  - `auth.demo_directory_enabled` 仍为 `true`
- 生产环境建议使用 `PostgreSQL`，不要长期使用 Demo 的 `SQLite`
- 建议把控制面放在反向代理之后，由反向代理负责 TLS
- 建议把进程托管给 `systemd`、`supervisord` 或其他进程管理器

## 节点怎么接入：`node-agent`

如果你只想先体验后台、认证、权限和订阅，`node-agent` 不是必需的。

如果你要把节点真正接到控制面，最小流程是：

### 前置条件

- 控制面已经启动并可访问
- 后台节点页已经创建了对应节点
- 你已经从节点页复制到了该节点的 `AgentToken`
- 节点机器上可以执行 `xray`

### 最小启动示例

```bash
cd /opt/v2/v2-plane
export V2_PLAN_API_BASE_URL='http://127.0.0.1:9090'
export V2_PLAN_NODE_TOKEN='替换为节点页里的 AgentToken'
export V2_PLAN_XRAY_BINARY='xray'
go run ./cmd/nodeagent --mode run
```

如果只想做一次同步联调：

```bash
cd /opt/v2/v2-plane
export V2_PLAN_API_BASE_URL='http://127.0.0.1:9090'
export V2_PLAN_NODE_TOKEN='替换为节点页里的 AgentToken'
go run ./cmd/nodeagent --once
```

`node-agent` 当前会负责：

- 使用 `AgentToken` 认领节点
- 拉取节点配置和用户列表
- 在本地生成 `xray.json`
- 拉起 / 重载 / 停止 `Xray`
- 回传流量、在线会话、访问域名 / 外部目标 IP 和节点事件

相关文档：

- `./docs/node-agent.md`
- `./docs/node-agent-logrotate.md`
- `./deploy/logrotate/v2-plane-node-agent.conf`

## 常用命令

```bash
cd /opt/v2/v2-plane
```

```bash
make run
make build
make test
make demo
make demo-reset
make verify-auth
make nodeagent-once
make nodeagent-run
make nodeagent-stop
```

## 环境变量

### 控制面

| 环境变量 | 用途 | 默认值 |
| --- | --- | --- |
| `V2_PLANE_CONFIG` | 指定控制面配置文件路径 | `./config/control-plane.yaml` |
| `V2_PLANE_LOCAL_ADMIN_PASSWORD` | 覆盖本地管理员明文密码 | 无 |
| `V2_PLANE_LOCAL_ADMIN_PASSWORD_HASH` | 覆盖本地管理员密码哈希 | 无 |
| `V2_PLANE_FORCE_LOCAL_ADMIN` | 强制启用本地管理员 | `false` |
| `V2_PLANE_DB_PASSWORD` | 覆盖数据库密码 | 无 |
| `V2_PLANE_LDAP_BIND_PASSWORD` | 覆盖 LDAP bind 密码 | 无 |
| `V2_PLANE_OIDC_CLIENT_SECRET` | 覆盖 OIDC client secret | 无 |
| `V2_PLANE_SESSION_DURATION_HOURS` | 覆盖会话时长 | `12` |
| `V2_PLANE_SECRET_KEY` | 敏感配置加解密主密钥 | 无 |

### `node-agent`

| 环境变量 | 用途 | 默认值 |
| --- | --- | --- |
| `V2_PLAN_API_BASE_URL` | 控制面 API 地址 | `http://127.0.0.1:9090` |
| `V2_PLAN_NODE_TOKEN` | 节点 API token | 无 |
| `V2_PLAN_XRAY_CONFIG` | 生成的 `xray.json` 路径 | `./data/node-agent/xray.json` |
| `V2_PLAN_XRAY_PID` | `xray` PID 文件路径 | `./data/node-agent/xray.pid` |
| `V2_PLAN_XRAY_ACCESS_LOG` | `xray` access 日志路径 | `./data/node-agent/access.log` |
| `V2_PLAN_XRAY_ACCESS_CURSOR` | access 日志游标路径 | `./data/node-agent/access.cursor` |
| `V2_PLAN_XRAY_ERROR_LOG` | `xray` error 日志路径 | `./data/node-agent/error.log` |
| `V2_PLAN_XRAY_LOG_LEVEL` | `xray` 日志级别 | `info` |
| `V2_PLAN_XRAY_BINARY` | `xray` 可执行文件路径 | `xray` |
| `V2_PLAN_XRAY_API_ADDRESS` | `Xray Stats API` 地址 | `127.0.0.1:10085` |
| `V2_PLAN_TLS_CERT_FILE` | TLS 入站本地证书路径 | 无 |
| `V2_PLAN_TLS_KEY_FILE` | TLS 入站本地私钥路径 | 无 |
| `V2_PLAN_REALITY_PRIVATE_KEY` | Reality 本地私钥 | 无 |
| `V2_PLAN_REALITY_DEST` | Reality 本地 `dest` | 无 |
| `V2_PLAN_REALITY_SERVER_NAMES` | Reality 服务名列表，逗号分隔 | 无 |

## 相关文档

- `./demo/README.md`
- `./docs/current-status.md`
- `./docs/modules.md`
- `./docs/roadmap.md`
- `./docs/node-agent.md`
- `./docs/node-agent-logrotate.md`
- `./docs/acceptance/auth-permissions.md`
