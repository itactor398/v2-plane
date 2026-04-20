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

项目已经不是空骨架。

当前已经支持的核心能力：

- `认证与会话`
  支持本地管理员登录、LDAP / OIDC 代码路径、本地会话签发与持久化、密码哈希校验、登录失败限速，以及服务器侧应急恢复本地管理员。
- `用户生命周期`
  支持用户列表、搜索、分页、当前 / 归档切换，以及归档、恢复、硬删除。
- `权限控制`
  支持基于 OU / 用户组 / 用户的规则管理、目录树同步、拖动排序和顺序保存，策略覆盖管理员、允许登录、拒绝登录。
- `订阅中心`
  支持用户订阅令牌、多客户端订阅地址、基于节点模型生成直连订阅、客户端模板管理和节点分配。
  当前 `clash` 支持 `proxy-groups` / `rules`，`singbox` / `v2ray` 不展示 Clash 专属字段。
- `审计与日志`
  支持流量统计、访问记录、最近访问目标、节点运行事件、系统日志，以及结构化存储和 retention。
- `节点与运行时联动`
  支持节点参数管理、`AgentToken` 展示 / 复制 / 重置、节点 API、`node-agent` 拉取配置，并与 `Xray` 最小联动。
- `设置与安全`
  支持本地管理员、LDAP、OIDC、数据库、审计相关设置；本地管理员密码修改需要旧密码；敏感配置支持安全存储。
- `后台与用户端界面`
  后台页已经统一到同一套左侧导航结构和图标语言；用户中心支持固定四类订阅地址复制、在线数量和最近流量 / 最近操作。

## 当前存储模式

当前开发环境默认使用数据库持久化。

本地默认方案：

- `SQLite`
- 配置文件：`./config/control-plane.yaml`
- 数据库文件：`./data/control-plane.db`

隔离验证方案：

- 配置文件：`./demo/control-plane.sqlite.yaml`
- 数据库文件：`./demo/data/control-plane.db`

生产环境可切换为：

- `PostgreSQL`

更多实现细节、接口列表和当前能力边界，见 `./docs/current-status.md` 与 `./docs/modules.md`。

## 运行

```bash
source /opt/v2/.tooling/env.sh
cd /opt/v2/v2-plane
go run ./cmd/server
```

默认监听地址：

- `0.0.0.0:9090`

## 本地 Demo 验证

如果你想隔离验证当前认证 / 权限控制流程，可以直接使用独立 SQLite demo：

```bash
cd /opt/v2/v2-plane
bash demo/run.sh
```

默认本地管理员账号：

- 当前模板建议启动前显式设置：
  - `V2_PLANE_LOCAL_ADMIN_PASSWORD='ChangeMe-Admin'`
- 如果未显式配置密码，当前版本会回退到内置默认密码：
  - 本地管理员：`admin / admin`

说明：

- `demo/control-plane.sqlite.yaml` 已整理为可共享模板，不再携带真实 LDAP / OIDC / DB secret
- demo 默认只保留本地管理员入口，LDAP / OIDC 默认关闭，外部目录字段留空
- 如需联调真实 LDAP / OIDC，需先在 `demo/control-plane.sqlite.yaml` 或后台设置中补齐并启用
- 本地管理员密码也可在后台 `管理员设置` 中通过弹窗修改
- 当 `auth.demo_directory_enabled: true` 时，可验证演示 LDAP / SSO
- 当 `auth.demo_directory_enabled: false` 时，可直接用真实 LDAP 联调
- 如需在服务器上应急恢复本地管理员，请在重启前设置：
  - `V2_PLANE_FORCE_LOCAL_ADMIN=true`
  - `V2_PLANE_LOCAL_ADMIN_PASSWORD='EmergencyReset-2026'`

当前 demo 还支持：

- 在后台节点页手动录入真实节点连接参数
- 在后台订阅页用单入口弹窗新增 / 编辑客户端模板
- Clash / sing-box / v2ray 模板会按客户端类型切换对应表单
- 模板说明为单行输入
- 用一键按钮填充 Clash 示例模板
- 用 `node-agent` 从控制面拉取节点配置并在本地生成 `Xray` 配置

自动化快速验证：

```bash
cd /opt/v2/v2-plane
make verify-auth
```

节点联动本地验证：

```bash
cd /opt/v2/v2-plane
make nodeagent-once
```

说明：

- 需要本机可用的 `xray` 二进制
- `tls` / `reality` 节点需要本地证书或私钥参数
- `V2_PLAN_XRAY_API_ADDRESS` 可指向真实 `Xray Stats API`
- `V2_PLAN_XRAY_ACCESS_LOG` 默认为 `./data/node-agent/access.log`
- `V2_PLAN_XRAY_ACCESS_CURSOR` 用于记录已上报的 access log 偏移，避免重复上报
- `node-agent` 默认按 `60s` 拉取一次控制面节点配置
- 运行模式下如果单次同步失败，会记录错误并按当前重试间隔继续拉取
- 仓库已提供 `node-agent` 日志轮转样例：
  - `./deploy/logrotate/v2-plane-node-agent.conf`
  - 说明：`./docs/node-agent-logrotate.md`

## 构建

```bash
source /opt/v2/.tooling/env.sh
cd /opt/v2/v2-plane
go build -o bin/v2-plane ./cmd/server
```

## 补充文档

- 当前功能状态：`./docs/current-status.md`
- 模块说明：`./docs/modules.md`
- 后续路线图：`./docs/roadmap.md`
