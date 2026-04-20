# 认证与权限验收说明

## 目标

确认当前认证登录与登录权限控制流程可用，不需要先读代码。

## 快速路径

1. 直接运行自动验证：

```bash
cd /opt/v2/v2-plane
make verify-auth
```

2. 预期结果：

- 命令执行成功退出
- `internal/httpserver`
- `internal/modules/auth`
- `internal/modules/permissions`
- `internal/storage`
  这几组测试全部通过

## 人工验收

如果你想确认实际页面行为，再按下面步骤走。

### 启动

```bash
cd /opt/v2/v2-plane
make demo-reset
export V2_PLANE_LOCAL_ADMIN_PASSWORD='ChangeMe-Admin'
make demo
```

### 验证点

打开 `http://127.0.0.1:9090/login`

1. 本地管理员：`admin / ChangeMe-Admin`
   预期：
   - 登录成功
   - 跳转到 `/admin/dashboard`

2. `admin / 错误密码`
   预期：
   - 登录失败
   - 返回登录页并显示错误

3. 演示目录默认关闭
   预期：
   - 默认共享 demo 只保留本地管理员入口
   - `alice` / `contractor` / SSO 演示账号默认不可直接验证
   - 如需验证演示 LDAP / SSO，需先把 `auth.demo_directory_enabled` 改为 `true`

4. 演示目录启用后：
   预期：
   - `alice / alice-directory` 登录成功并跳转到 `/user`
   - `contractor / contractor-directory` 登录被拒绝并返回登录页

5. SSO demo
   路径：
   - 先启用 `auth.demo_directory_enabled: true`
   - 打开 `/login/sso/enterprise`
   - 使用演示按钮
   预期：
   - 演示用户可以登录
   - 被规则拒绝的用户仍然会被拦截

6. 权限规则验证
   路径：
   - 使用 `admin` 登录
   - 打开 `/admin/permissions`
   - 为 `alice@company.com` 新增一条拒绝登录规则
   - 将该规则拖到最上方并保存顺序
   - 退出后重新尝试 `alice`
   预期：
   - `alice` 被拒绝
   - 删除该规则后，`alice` 可以恢复登录

7. 设置页
   路径：
   - 打开 `/admin/settings`
   预期：
   - LDAP 设置区正常显示
   - SSO 设置区正常显示
   - 数据库设置区正常显示
   - SQLite 文件路径字段存在
   - PostgreSQL 选项存在
   - 审计 retention 字段存在
   - 保存设置时会要求管理员确认
