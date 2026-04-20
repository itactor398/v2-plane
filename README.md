# 企业控制平面

`v2-plane` 是新的自研 Go 控制平面项目。

长期目标：

- 自主管理企业认证与身份体系
- 自主管理本地用户生命周期与权限控制
- 自主管理订阅生成与策略下发
- 自主管理审计与节点控制
- 继续复用 `Xray`、`sing-box`、`hysteria` 等开源节点运行时

本项目**不会**重新实现代理运行时本身。

## 借鉴来源

本项目当前主要借鉴了以下实现和思路：

- `SSPanel` / `SSPanel-UIM` 生态
  - 借鉴面板型产品的信息架构和模块划分方式
  - 借鉴用户、订阅、节点、审计等后台页面的成熟交互思路
  - 借鉴这类产品在运营面板和节点管理上的产品经验
- `Xray`、`sing-box`、`hysteria` 等运行时生态
  - 借鉴节点运行时能力和协议组织方式
  - 借鉴客户端订阅格式、节点参数设计和配置模型
  - 借鉴控制面与节点执行器分离的系统设计方向

说明：

- 上述内容强调的是产品思路、实现方向和生态参考
- 本项目不会因写入“借鉴来源”而自动继承第三方项目的名称、品牌或代码归属关系
- 如果后续直接引入第三方源码或组件，仍应按对应项目的许可证单独处理

## 当前已实现内容

项目已经不是空骨架。

当前可以稳定演示的模块和行为：

- `auth`
  - 本地管理员登录
  - 本地管理员启用 / 停用
  - 本地管理员密码修改
    - 后台弹窗修改
    - 需要输入旧密码
  - 真实 LDAP 登录代码路径
  - 真实 OIDC / SSO 授权码登录代码路径
  - 本地会话签发与持久化
  - `auth_sessions` 结构化数据库持久化
  - 本地管理员密码哈希校验
  - 登录失败限速
  - 服务器应急强制启用 / 重置本地管理员
- `users`
  - 本地用户列表
  - 当前用户 / 归档用户切换
  - 当前结果集搜索
  - 底部分页栏
  - 归档 / 恢复 / 硬删除
- `permissions`
  - 真实 LDAP 目录树同步
  - 权限规则管理
  - 规则拖动排序
  - 规则顺序保存
  - OU / 用户组 / 用户目标选择器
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
  - 针对客户端模板手动分配节点
  - 单入口模板弹窗
    - 先选择客户端类型
    - 再显示对应模板表单
  - 当前模板边界：
    - `clash` 支持 `proxy-groups` / `rules`
    - `singbox` / `v2ray` 不再展示 Clash 专属字段
    - 模板说明统一为单行输入
  - 用户侧固定四类订阅地址 + 点击复制
  - 用户侧在线数量卡
  - 用户侧已移除可用节点卡片
- `audit`
  - 用户维度 + 时间维度的审计工作区
  - 流量统计分页
  - 域名访问记录 / 外部目标 IP 访问记录分页
  - 域名访问 / 纯 IP 访问筛选
  - 当前结果集搜索
  - 最近访问目标 / 域名审计 MVP
  - 结构化数据库存储
  - retention
  - 日志页：
    - 系统日志
    - 节点运行时事件
- `nodes`
  - 节点列表
  - 节点参数录入
  - 节点连接配置管理
  - 新增 / 编辑节点分组折叠表单
  - UUID 自动生成
  - 带宽上限默认 `0` 表示不限制
  - `AgentToken` 展示 / 复制 / 重置
  - 节点 API
  - `node-agent` / `Xray` 最小联动
- `settings`
  - 本地管理员设置
    - 启用 / 停用
    - 修改密码
      - 弹窗交互
      - 旧密码校验
  - LDAP 设置
  - OIDC 设置
  - 数据库设置
  - 审计设置
    - 流量审计开关
    - 访问域名 / 外部 IP 审计开关
    - 审计 retention
  - 管理员设置保存确认
- `dashboard`
  - 运行状态动态展示
  - 最近事件和节点流量排行卡片
- `ui`
  - 后台左侧导航已统一为同一套视觉
  - 已补统一小图标和彩色徽标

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

当前核心业务状态存储说明：

- `users`
- `auth_sessions`
- `permissions`
- `nodes`
- `subscriptions`
  已改为结构化表持久化
- 上述模块不再以单个模块 JSON blob 作为主写路径

当前审计存储说明：

- 审计日志、流量记录、在线会话、节点运行时事件、访问记录
  已使用结构化表持久化
- 审计不再依赖整块 JSON 状态作为主存储

当前敏感配置存储说明：

- 本地管理员密码已支持哈希存储
- LDAP `bind_password`、OIDC `client_secret`、数据库密码
  已支持密文存储
- 当设置 `V2_PLANE_SECRET_KEY` 后，保存配置时会自动以密文写盘
- 服务器可通过以下环境变量执行应急恢复：
  - `V2_PLANE_FORCE_LOCAL_ADMIN=true`
  - `V2_PLANE_LOCAL_ADMIN_PASSWORD`
  - `V2_PLANE_LOCAL_ADMIN_PASSWORD_HASH`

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
- 当前输出边界：
  - 所有客户端格式都基于同一份节点记录和用户专属凭证生成
  - `clash` 支持模板级 `proxy-groups` / `rules`
  - `singbox` / `v2ray` 当前不提供 Clash 专属规则编辑
  - 节点管理里的单条记录修改后，客户端刷新订阅即可看到变化

节点记录的生效原理：

- 控制面里的单条节点记录同时服务两条链路：
  - 客户端订阅链路
  - `node-agent` 运行时链路
- 客户端刷新订阅后，会立刻使用节点记录中的：
  - `host`
  - `port`
  - `security`
  - `transport`
  - `sni`
  - `public_key`
  - `short_id`
- `node-agent` 会再通过节点 API 拉取同一条节点记录，在本地生成 `xray.json`
- 因此“节点管理”不是纯展示页，而是客户端配置和节点运行时的共同配置源

节点身份识别方式：

- `node-agent` 不是按 IP 识别自己属于哪台节点
- 控制面和 `node-agent` 的绑定关系靠 `AgentToken`
- IP 只是节点连接参数，不是节点身份主键
- 节点页当前已支持：
  - 查看 `AgentToken`
  - 一键复制 `AgentToken`
  - 一键重置 `AgentToken`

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
- `node-agent` 会同步控制面下发的审计开关
- `node-agent` 通过 `Xray Stats API` 回传：
  - 用户流量
  - 在线用户数
  - 在线 IP 会话
  - 运行时事件
- `node-agent` 通过本地 `Xray access.log` 增量回传：
  - 最近访问目标
  - 域名访问记录
- 当控制面关闭“访问域名 / 外部 IP 审计”后：
  - 控制面会停止接收该类审计入库
  - `node-agent` 会在下一次同步后停止本地 `access.log` 链路
- 当控制面关闭“流量审计”后：
  - 控制面会停止接收流量审计入库
  - `node-agent` 会在下一次同步后停止流量上报

当前协议边界：

- 当前代码已移除 `vless` 支持
- 当前主链路协议以：
  - `vmess`
  - `trojan`
  - `shadowsocks`
  - `hysteria2`
  为主
- 当前 demo 中的 `vmess` 主要用于现代客户端验证
- 后续协议还会继续收敛，但不会再回到 `vless`

当前客户端支持范围：

- 当前主链路优先面向现代客户端测试
- 当节点启用新的配置方式时，例如：
  - `reality-opts`
  - `client-fingerprint`
  - 以及其他 `mihomo` 新字段
  老版本 `Clash for Windows 0.20.x` 不在支持范围
- 如果后续下发的是传统兼容配置，旧客户端仍然可能可用，但这不是当前主路线
- 建议使用：
  - `Clash Verge Rev`
  - `Clash Nyanpasu`
  - `FlClash`
  - `v2rayN`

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

## 当前 UI 约束

当前 UI 方向已经定下，不应每个页面重新发明。

规则：

- 继续复用桥接原型里已经确认过的 UI 结构
- 未经确认不要推翻页面结构重做
- 后台左侧导航保持统一结构、统一样式和统一图标语言
- 用户中心保持当前信息密度：
  - 账户状态
  - 固定四类订阅地址
  - 在线数量
  - 最近流量 / 最近操作
- 不再恢复用户侧可用节点卡片
- 订阅模板保持单入口弹窗 + 客户端类型切换，不再拆成多个新增入口
- 新页面优先延续成熟开源页面结构和交互方式
- 不要加入营销式文案或无意义装饰

## 下一阶段优先事项

近阶段优先级仍然是：

1. 真实 LDAP / OIDC 企业环境联调
2. 更完整的节点运维能力
3. 更完整的订阅策略与模板管理
4. 更丰富的审计统计
5. 更细的管理员权限分级
