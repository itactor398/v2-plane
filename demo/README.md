# Demo 验证说明

这个目录用于本地 SQLite 验证。

## 启动

```bash
cd /opt/v2/v2-plane
bash demo/run.sh
```

服务会使用：

- 配置文件：`./demo/control-plane.sqlite.yaml`
- 数据库文件：`./demo/data/control-plane.db`

## 重置 Demo 数据

```bash
cd /opt/v2/v2-plane
bash demo/reset.sh
```

## 快速自动验证

```bash
cd /opt/v2/v2-plane
bash demo/verify-auth.sh
```

这个脚本会直接跑认证 / 权限控制的自动化 smoke tests，不依赖本地监听端口。

## 人工验证

打开：`http://127.0.0.1:9090/login`

登录方式：

- 本地管理员：
  - 用户名：`admin`
  - 密码：`admin`
- LDAP 演示：
  - 用户名：`alice`
  - 密码：任意值
  - 拒绝示例：`contractor`
- SSO 演示：
  - 使用现有 `/login/sso/enterprise`

节点联动验证：

- 控制面默认监听：`127.0.0.1:9090`
- `node-agent` 会根据 `AgentToken` 拉取自己的节点配置
- demo 中客户端订阅拿到的是控制面节点管理里的实时配置

客户端建议：

- 建议使用现代客户端验证订阅
- 当 demo 节点启用了新的配置方式时，老版本 `Clash for Windows 0.20.x` 不在支持范围
- 新配置方式主要指 `reality-opts`、`client-fingerprint` 等 `mihomo` 新字段

## 说明

- 本地 demo 数据保存在 `./demo/data`
- 生产环境应切换数据库驱动到 `postgres`
