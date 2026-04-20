# v2-plane

`v2-plane` 是一个面向企业代理接入场景的自托管控制平面，使用 Go 实现。

> ### **此项目是本人在学习 AI 辅助开发过程中的实践产物，主要用于记录、试验和验证一些想法；如果它刚好对你有帮助，欢迎自行取用。**
>
> ### **本项目在实现过程中借鉴了许多前辈项目的思路与部分实现；如果仍有未充分标注或可能存在侵权的内容，欢迎指出，我会及时核实并更正。**

它负责统一管理：

- 企业认证与登录入口
- 用户生命周期与权限控制
- 多客户端订阅生成
- 节点登记、配置下发与运行时联动
- 审计、流量和访问记录

它**不负责**重新实现代理运行时本身。实际流量转发仍继续复用 `Xray`、`sing-box`、`hysteria` 等现有生态；当前仓库已经提供了和 `Xray` 联动的最小 `node-agent`。

第三方项目引用、运行时依赖和归属说明见：[`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md)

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

## 快速开始：先在本地跑起来

这是给第一次进入仓库的人准备的最短路径。它会启动一个本地可登录的控制面，不要求你先接 LDAP、OIDC 或 PostgreSQL。

下面所有命令都默认在项目根目录执行。

### 前置条件

- `Go 1.26+`
- 能在本机访问 `http://127.0.0.1:9090`

### 启动 Demo

```bash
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

## 正式使用：控制面怎么部署

推荐按 `systemd + env 文件` 的方式部署。

先记住 3 件事：

- 控制面本身不需要 `xray`
- `PostgreSQL` 只会自动建表，不会自动建库和建用户
- 只要 `server.public_base_url` 是外部地址，就必须显式设置 `V2_PLANE_LOCAL_ADMIN_PASSWORD` 或 `V2_PLANE_LOCAL_ADMIN_PASSWORD_HASH`

下面这组步骤默认你已经把项目放到了某个固定目录，例如：

```bash
export PROJECT_DIR=/path/to/v2-plane
```

### 1. 准备 PostgreSQL

先手动创建数据库和账号。项目不会自动创建它们。

### 2. 准备配置文件

编辑：

- `./config/control-plane.yaml`

也可以参考：

- `./config/control-plane.example.yaml`

生产环境至少确认这些字段：

- `server.public_base_url`
- `database.driver=postgres`
- `database.host` / `port` / `database` / `username`
- `auth.local_admin_enabled`
- `auth.demo_directory_enabled=false`

### 3. 准备 env 文件

先准备目录：

```bash
mkdir -p /etc/v2-plane
```

复制环境变量样例：

```bash
cp "$PROJECT_DIR/deploy/systemd/v2-plane.env.example" /etc/v2-plane/v2-plane.env
```

然后编辑：

- `/etc/v2-plane/v2-plane.env`

至少设置这些值：

```bash
V2_PLANE_CONFIG=/path/to/v2-plane/config/control-plane.yaml
V2_PLANE_LOCAL_ADMIN_PASSWORD=Strong-Admin-Password
V2_PLANE_DB_PASSWORD=Replace-With-DB-Password
V2_PLANE_SECRET_KEY=Replace-With-Secret-Key
```

如果你还要接 LDAP / OIDC，再补：

```bash
V2_PLANE_LDAP_BIND_PASSWORD=Replace-With-LDAP-Password
V2_PLANE_OIDC_CLIENT_SECRET=Replace-With-OIDC-Secret
```

### 4. 构建二进制

```bash
make build
```

生成：

- `./bin/v2-plane`

### 5. 安装 systemd 服务

复制服务样例：

```bash
cp "$PROJECT_DIR/deploy/systemd/v2-plane.service" /etc/systemd/system/v2-plane.service
```

然后编辑：

- `/etc/systemd/system/v2-plane.service`

把里面的：

- `WorkingDirectory=/path/to/v2-plane`
- `ExecStart=/path/to/v2-plane/bin/v2-plane`

替换成你的实际部署目录。

### 6. 启动服务

```bash
systemctl daemon-reload
systemctl enable --now v2-plane
```

检查：

```bash
systemctl status v2-plane
journalctl -u v2-plane -f
```

### 7. 部署时最容易卡住的点

- `public_base_url` 是外部地址，但没有显式设置本地管理员密码
- PostgreSQL 库和账号还没提前建好
- `/etc/v2-plane/v2-plane.env` 里的 `V2_PLANE_CONFIG` 仍然指向错误路径
- `v2-plane.service` 里的 `WorkingDirectory` / `ExecStart` 没改成真实部署目录
- 把控制面和 `node-agent` 混在一起部署，误以为控制面也需要 `xray`
- 已有 SQLite 数据时，直接改成 PostgreSQL 连接，期待自动迁移

首次登录后再去后台完成 LDAP / OIDC、权限规则、订阅模板和节点配置。

## 节点怎么接入：`node-agent`

如果你只想先跑后台、认证和订阅，`node-agent` 不是必需的。

只有在你要把真实节点接进来时，才需要部署 `node-agent`。

推荐按 `systemd + env 文件` 的方式部署。

### 前置条件

- 控制面已经启动并可访问
- 后台节点页已经创建了对应节点
- 你已经从节点页复制到了该节点的 `AgentToken`
- 节点机器上可以执行 `xray`，当前仓库接入的 `xray-core` 版本是 `v1.260327.0 (26.3.27)`，节点侧建议优先使用同版本或兼容版本的 `xray` 二进制
- 节点机器上已经准备好 `PROJECT_DIR=/path/to/v2-plane` 这样的固定部署目录

### 1. 准备 env 文件

先准备目录：

```bash
mkdir -p /etc/v2-plane
```

复制环境变量样例：

```bash
cp "$PROJECT_DIR/deploy/systemd/v2-plane-node-agent.env.example" /etc/v2-plane/node-agent.env
```

然后编辑：

- `/etc/v2-plane/node-agent.env`

最少确认这些值：

```bash
V2_PLAN_API_BASE_URL=https://control.example.com
V2_PLAN_NODE_TOKEN=Replace-With-AgentToken
V2_PLAN_XRAY_BINARY=/usr/local/bin/xray
```

如果你要自定义状态和日志目录，再补：

```bash
V2_PLAN_XRAY_CONFIG=/var/lib/v2-plane/node-agent/xray.json
V2_PLAN_XRAY_PID=/var/lib/v2-plane/node-agent/xray.pid
V2_PLAN_XRAY_ACCESS_CURSOR=/var/lib/v2-plane/node-agent/access.cursor
V2_PLAN_XRAY_ACCESS_LOG=/var/log/v2-plane/access.log
V2_PLAN_XRAY_ERROR_LOG=/var/log/v2-plane/error.log
```

### 2. 构建 node-agent

```bash
make build-nodeagent
```

生成：

- `./bin/v2-plane-node-agent`

### 3. 安装 systemd 服务

复制服务样例：

```bash
cp "$PROJECT_DIR/deploy/systemd/v2-plane-node-agent.service" /etc/systemd/system/v2-plane-node-agent.service
```

然后编辑：

- `/etc/systemd/system/v2-plane-node-agent.service`

把里面的：

- `WorkingDirectory=/path/to/v2-plane`
- `ExecStart=/path/to/v2-plane/bin/v2-plane-node-agent --mode run`
- `ExecStop=/path/to/v2-plane/bin/v2-plane-node-agent --mode stop`

替换成你的实际部署目录。

### 4. 启动服务

```bash
systemctl daemon-reload
systemctl enable --now v2-plane-node-agent
```

检查：

```bash
systemctl status v2-plane-node-agent
journalctl -u v2-plane-node-agent -f
```

### 5. 部署时最容易卡住的点

- `V2_PLAN_NODE_TOKEN` 不是后台节点页当前显示的那个值
- `V2_PLAN_API_BASE_URL` 指向了错误地址，或者节点机器访问不到控制面
- `V2_PLAN_XRAY_BINARY` 指向错误路径，机器上没有可执行的 `xray`
- `node-agent.env` 里的日志和状态目录不存在，或者权限不对
- `v2-plane-node-agent.service` 里的 `WorkingDirectory` / `ExecStart` / `ExecStop` 没改成真实目录

`node-agent` 当前会负责：

- 使用 `AgentToken` 认领节点
- 拉取节点配置和用户列表
- 在本地生成 `xray.json`
- 拉起 / 重载 / 停止 `Xray`
- 回传流量、在线会话、访问域名 / 外部目标 IP 和节点事件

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

## 仓库说明

- 贡献指南见 `./CONTRIBUTING.md`
- 安全披露说明见 `./SECURITY.md`
