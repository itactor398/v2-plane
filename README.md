# 企业控制平面

`v2-plane` 是新的自研 Go 控制平面项目。

长期目标：

- 自主管理企业认证与身份体系
- 自主管理本地用户生命周期与权限控制
- 自主管理订阅生成与策略下发
- 自主管理审计与节点控制
- 继续复用 `Xray`、`sing-box`、`hysteria` 等开源节点运行时

本项目**不会**重新实现代理运行时本身。

设计参考：本项目在信息架构、订阅模型和控制面 / 节点执行器分层设计上参考了 `SSPanel` 及 `Xray` / `sing-box` / `hysteria` 等生态。

## 当前已实现内容

| 模块 | 支持能力 |
| --- | --- |
| 认证与会话 | 本地管理员、LDAP、OIDC / SSO、会话持久化 |
| 用户管理 | 本地用户管理与生命周期操作 |
| 权限控制 | OU / 用户组 / 用户规则、LDAP 目录同步 |
| 订阅中心 | 多客户端订阅、模板管理、节点分配 |
| 审计与日志 | 流量统计、访问记录、节点事件、系统日志 |
| 节点与运行时 | 节点管理、`AgentToken`、节点 API、`node-agent` / `Xray` 联动 |
| 设置与安全 | 管理员、LDAP、OIDC、数据库、审计设置与敏感配置安全存储 |
| 后台与用户端界面 | 统一后台导航、用户中心、订阅复制、在线数量 |

## Demo 模式

用于本地隔离验证认证 / 权限控制流程。

```bash
cd /opt/v2/v2-plane
export V2_PLANE_LOCAL_ADMIN_PASSWORD='ChangeMe-Admin'
bash demo/run.sh
```

- 配置文件：`./demo/control-plane.sqlite.yaml`
- 数据库文件：`./demo/data/control-plane.db`
- 默认只保留本地管理员入口，LDAP / OIDC 默认关闭
- 建议显式设置 `V2_PLANE_LOCAL_ADMIN_PASSWORD`
- 如果未显式配置密码，当前版本会回退到内置默认密码：`admin / admin`

自动化验证：

```bash
cd /opt/v2/v2-plane
make verify-auth
```

节点联动验证：

```bash
cd /opt/v2/v2-plane
make nodeagent-once
```

## 正式环境模式

正式环境默认从主配置文件启动：

```bash
source /opt/v2/.tooling/env.sh
cd /opt/v2/v2-plane
go run ./cmd/server
```

主配置文件与默认数据路径：

- 配置文件：`./config/control-plane.yaml`
- 默认数据库：`./data/control-plane.db`
- 默认监听：`0.0.0.0:9090`

正式环境建议：

- 生产环境优先使用 `PostgreSQL`
- 在对外提供服务前，显式设置本地管理员密码或哈希
- 当配置了 `V2_PLANE_SECRET_KEY` 后，敏感配置会以密文写盘
- 需要应急恢复本地管理员时，可使用：
  - `V2_PLANE_FORCE_LOCAL_ADMIN=true`
  - `V2_PLANE_LOCAL_ADMIN_PASSWORD`
  - `V2_PLANE_LOCAL_ADMIN_PASSWORD_HASH`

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

## 构建

```bash
source /opt/v2/.tooling/env.sh
cd /opt/v2/v2-plane
go build -o bin/v2-plane ./cmd/server
```
