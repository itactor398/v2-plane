# node-agent 日志轮转

## 推荐路径

建议把 `node-agent` 的状态文件和日志文件拆开放：

- 状态文件：
  - `/var/lib/v2-plane/node-agent/xray.json`
  - `/var/lib/v2-plane/node-agent/xray.pid`
  - `/var/lib/v2-plane/node-agent/access.cursor`
- 日志文件：
  - `/var/log/v2-plane/access.log`
  - `/var/log/v2-plane/error.log`

对应环境变量示例：

```bash
V2_PLAN_XRAY_CONFIG=/var/lib/v2-plane/node-agent/xray.json
V2_PLAN_XRAY_PID=/var/lib/v2-plane/node-agent/xray.pid
V2_PLAN_XRAY_ACCESS_CURSOR=/var/lib/v2-plane/node-agent/access.cursor

V2_PLAN_XRAY_ACCESS_LOG=/var/log/v2-plane/access.log
V2_PLAN_XRAY_ERROR_LOG=/var/log/v2-plane/error.log
```

## 推荐 logrotate 配置

如果希望 `access.log` 和 `error.log` 每到 `200M` 自动轮转一次，可以放一份类似下面的配置到：

- `/etc/logrotate.d/v2-plane-node-agent`
- 仓库内样例文件：`./deploy/logrotate/v2-plane-node-agent.conf`

```conf
/var/log/v2-plane/access.log /var/log/v2-plane/error.log {
    size 200M
    rotate 20
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
    dateext
    create 0640 root root
}
```

## 轮转逻辑

### 触发条件

- `logrotate` 在被系统定时任务执行时检查文件大小
- 如果文件大小大于等于 `200M`，就执行轮转

注意：

- `size 200M` 的含义不是“刚好到 200M 的那一瞬间立即轮转”
- 它的含义是“下一次 `logrotate` 被触发时，如果文件已经达到或超过 `200M`，就进行轮转”

也就是说，真正轮转的时机取决于：

- 你的系统多久执行一次 `logrotate`

## 为什么推荐 copytruncate

当前 `node-agent` / `Xray` 组合更适合用 `copytruncate`：

1. 先把当前日志内容复制到一个轮转文件
2. 再把原文件截断为 `0`
3. `Xray` 继续写原路径下的同一个文件

这样做的原因是：

- `Xray` 当前是直接持续写 `access.log` / `error.log`
- 如果你用“rename 旧文件 + create 新文件”的方式，而运行时没有主动重开日志文件，进程可能仍然写旧 inode
- `copytruncate` 对这种“进程持续占用日志文件”的场景更稳

## access.cursor 和轮转的关系

`access.cursor` 记录的是 `node-agent` 上一次读取 `access.log` 时的字节偏移。

当前代码会在读取时检查：

- 如果 `cursor` 记录的偏移大于当前日志文件大小，就自动把偏移重置成 `0`

所以当 `copytruncate` 把 `access.log` 清空后：

- 旧偏移会大于新文件大小
- 下次采集时会自动从新文件开头重新读

这和当前实现是兼容的。

## 不建议轮转的文件

以下文件不应该参与日志轮转：

- `xray.json`
- `xray.pid`
- `access.cursor`

这些分别是：

- 运行配置
- 进程状态
- 增量采集状态

它们不是日志文件。

## 额外建议

- 如果节点流量非常大，建议让 `logrotate` 执行频率高于默认频率
- 如果控制面临时不可达，`node-agent` 运行模式会保留进程并按重试间隔继续同步
- 如果访问审计关闭：
  - 控制面对访问审计入库会立即停用
  - `node-agent` 会在下一次同步配置后停止本地 `access.log` 链路
- 但已经存在的旧日志文件仍然需要轮转或清理，因此 `logrotate` 规则仍建议保留
