# node-agent 操作说明

## 作用

`node-agent` 是控制面之外的节点执行器。

当前职责：

- 使用 `AgentToken` 向控制面认领节点
- 拉取节点配置和用户列表
- 在本地生成 `xray.json`
- 拉起 / 重载 / 停止本地 `Xray`
- 回传流量、在线会话、节点事件和访问审计数据

## 前置条件

- 控制面服务已可访问
- 节点页已经创建对应节点
- 已从控制面节点页拿到该节点的 `AgentToken`
- 机器上可执行 `xray`
- 如节点使用 `tls` / `reality`，已准备本地证书、私钥或 Reality 参数

## 常用命令

在项目目录下执行：

```bash
cd /opt/v2/v2-plane
```

单次同步：

```bash
make nodeagent-once
```

持续运行：

```bash
make nodeagent-run
```

停止本地 `Xray` 运行时：

```bash
make nodeagent-stop
```

也可以直接运行：

```bash
go run ./cmd/nodeagent --mode run
go run ./cmd/nodeagent --once
go run ./cmd/nodeagent --mode stop
```

## 最小启动示例

```bash
cd /opt/v2/v2-plane
export V2_PLAN_API_BASE_URL='http://127.0.0.1:9090'
export V2_PLAN_NODE_TOKEN='替换为节点页里的 AgentToken'
export V2_PLAN_XRAY_BINARY='xray'
go run ./cmd/nodeagent --mode run
```

如果只想验证控制面联动链路：

```bash
cd /opt/v2/v2-plane
export V2_PLAN_API_BASE_URL='http://127.0.0.1:9090'
export V2_PLAN_NODE_TOKEN='替换为节点页里的 AgentToken'
go run ./cmd/nodeagent --once
```

## 关键环境变量

- `V2_PLAN_API_BASE_URL`
  控制面 API 地址
- `V2_PLAN_NODE_TOKEN`
  节点 API token，也就是控制面节点页里的 `AgentToken`
- `V2_PLAN_XRAY_BINARY`
  本地 `xray` 可执行文件路径
- `V2_PLAN_XRAY_CONFIG`
  生成的 `xray.json` 路径
- `V2_PLAN_XRAY_PID`
  本地 `xray` PID 文件路径
- `V2_PLAN_XRAY_API_ADDRESS`
  本地 `Xray Stats API` 地址
- `V2_PLAN_XRAY_ACCESS_LOG`
  本地 `xray` access 日志路径
- `V2_PLAN_XRAY_ACCESS_CURSOR`
  access 日志游标文件路径
- `V2_PLAN_XRAY_ERROR_LOG`
  本地 `xray` error 日志路径
- `V2_PLAN_TLS_CERT_FILE`
  TLS 节点本地证书路径
- `V2_PLAN_TLS_KEY_FILE`
  TLS 节点本地私钥路径
- `V2_PLAN_REALITY_PRIVATE_KEY`
  Reality 本地私钥
- `V2_PLAN_REALITY_DEST`
  Reality 本地 `dest`
- `V2_PLAN_REALITY_SERVER_NAMES`
  Reality 服务名列表，逗号分隔

更完整的变量说明见 `README.md` 里的环境变量表。

## 运行行为

- `run` 模式会先同步一次，再按拉取间隔持续运行
- 当控制面临时不可达时，`run` 模式会保留进程并继续重试
- `once` 模式执行一次同步，适合联调和排查
- `stop` 模式只负责停止本地 `Xray`

## 联调建议

推荐先按这个顺序确认：

1. 控制面节点页已创建节点，且节点处于启用状态
2. 节点页里的 `AgentToken` 已配置到 `V2_PLAN_NODE_TOKEN`
3. `xray` 可执行文件在本机可用
4. 执行 `make nodeagent-once`
5. 回到控制面检查：
   - 节点心跳
   - 在线用户数
   - 节点运行事件
   - 审计页访问记录

## 日志与轮转

`node-agent` / `Xray` 的日志轮转说明见：

- `./docs/node-agent-logrotate.md`
