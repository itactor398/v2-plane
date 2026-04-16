# 企业控制平面

`v2-plane` 是新的自研 Go 控制平面项目。

长期目标：

- 自主管理企业认证与身份体系
- 自主管理本地用户生命周期与权限控制
- 自主管理订阅生成与策略下发
- 自主管理审计与节点控制
- 继续复用 `Xray`、`sing-box`、`hysteria` 等开源节点运行时

本项目**不会**重新实现代理运行时本身。

## 与现有项目的关系

当前工作区保留两个项目：

- `/opt/v2/sspanel-auth-bridge`
  - 现有桥接 / 原型项目
  - 保留作为参考实现和 UI 来源
- `/opt/v2/v2-plane`
  - 新的正式项目
  - 当前未来开发主线

## 当前已实现内容

项目已经不是空骨架。

当前可演示模块：

- `auth`
  - 账号密码登录
  - OIDC / SSO 登录演示
  - 本地会话签发
  - 内置本地管理员 `admin / admin`
- `users`
  - 本地用户列表
  - 归档 / 恢复 / 硬删除
- `permissions`
  - LDAP 目录树演示
  - 权限规则管理
  - 匹配类型：
    - OU
    - 用户组
    - 用户
  - 策略：
    - 管理员
    - 允许登录
    - 拒绝登录
- `subscriptions`
  - 用户订阅令牌
  - 多客户端订阅地址生成
  - 基于节点模型生成直连订阅
  - 客户端模板管理
  - Clash 规则模板
- `audit`
  - 流量概览
  - 节点流量排行
  - 最近流量与审计事件
  - 最近访问目标 / 域名审计 MVP
  - 在线 IP 会话
  - 节点运行事件
- `nodes`
  - 节点列表
  - 节点参数录入
  - 节点连接配置管理
  - 节点 API
  - `node-agent` / `Xray` 最小联动
- `settings`
  - LDAP 设置
  - OIDC 设置
  - 数据库设置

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

## 当前演示路由

登录与用户入口：

- `/login`
- `/login/ldap`
- `/login/sso/enterprise`
- `/callback/enterprise`
- `/user`
- `/logout`

管理后台：

- `/admin/dashboard`
- `/admin/users`
- `/admin/permissions`
- `/admin/nodes`
- `/admin/subscriptions`
- `/admin/audit`
- `/admin/settings`
- `/admin/logs`

订阅输出：

- `/sub/{token}`
- `/sub/{token}/clash`
- `/sub/{token}/singbox`
- `/sub/{token}/v2ray`

当前订阅模式：

- 用户客户端直连节点
- 订阅内容包含：
  - 节点列表
  - 用户专属凭证
  - 客户端模板
  - 分流规则

当前节点联动模式：

- 控制平面提供节点 API：
  - `/api/node/config`
  - `/api/node/users`
  - `/api/node/heartbeat`
  - `/api/node/traffic`
  - `/api/node/online`
  - `/api/node/online-ips`
  - `/api/node/audit`
  - `/api/node/access`
- `node-agent` 拉取节点配置和用户列表
- `node-agent` 生成本地 `Xray` 配置并拉起 / 重载 `Xray`
- `node-agent` 通过 `Xray Stats API` 回传：
  - 用户流量
  - 在线用户数
  - 在线 IP 会话
  - 运行时事件
- `node-agent` 通过本地 `Xray access.log` 增量回传：
  - 最近访问目标
  - 域名访问记录

当前还没有做的节点审计：

- 目标 IP 访问明细
- 完整访问日志检索
  - 更完整的域名统计聚合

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

默认演示账号：

- 本地管理员：`admin / admin`
- LDAP 演示用户：`alice / 任意密码`
- LDAP 拒绝示例：`contractor / 任意密码`
- SSO 演示：访问 `/login/sso/enterprise`

当前 demo 还支持：

- 在后台节点页手动录入真实节点连接参数
- 在后台订阅页用弹窗新增 / 编辑 Clash 模板
- 用一键按钮填充 Clash 示例模板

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

## 构建

```bash
source /opt/v2/.tooling/env.sh
cd /opt/v2/v2-plane
go build -o bin/v2-plane ./cmd/server
```

## 当前 UI 约束

当前 UI 方向已经定下，不应每个页面重新发明。

规则：

- 继续复用桥接原型里已经确认过的 UI 结构
- 未经确认不要推翻页面结构重做
- 新页面优先延续成熟开源页面结构和交互方式
- 不要加入营销式文案或无意义装饰

## 下一阶段优先事项

近阶段优先级仍然是：

1. 真实 LDAP 接入
2. 真实 OIDC 接入
3. 节点管理
4. 更完整的订阅策略与模板管理
5. 更丰富的审计统计
