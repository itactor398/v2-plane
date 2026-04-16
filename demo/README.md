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

## 说明

- 本地 demo 数据保存在 `./demo/data`
- 生产环境应切换数据库驱动到 `postgres`
