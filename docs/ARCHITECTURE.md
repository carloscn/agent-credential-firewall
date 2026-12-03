# 架构说明 (v0.1)

本地 **Credential Broker**：不可信 Agent 只发带 `{{bws:policy_key}}` 的代理请求；Broker 校验策略、JIT 取密、转发、脱敏。

运维步骤见 **[USER_GUIDE.md](USER_GUIDE.md)**。

## 目标

1. **零暴露**：Agent 无业务 Token、无 BWS Machine Token。
2. **最小权限**：占位符与 Host / Method / Path 强绑定。
3. **单信任根**：业务密文在 Bitwarden SM；本机引导 Token 在 `pass`，由 Broker 按次读取。

```
Agent (REE)  --IPC-->  Broker (TEE)  --HTTPS-->  上游 API
              {{bws:*}}     pass+bws JIT
```

## 威胁与对策

| 威胁 | 对策 |
|------|------|
| 反射外泄（httpbin 等） | `allowed_hosts` / method / path → 403 |
| 重定向带 Token | 不跟随 3xx |
| 响应回显 Token | Scrub 明文与 Base64 → `[REDACTED]` |
| 窃取 Broker 引导凭据 | 独立 OS 用户；`pass` 非 export；Agent 无 `pass` |

## 请求路径

1. 解析 Header 中 `{{bws:policy_key}}`（v0.1 仅限 Header）。
2. 对照 `policy.toml` 校验 HTTPS 与白名单。
3. `pass show` → `bws secret get` → 替换占位符 → 上游请求。
4. 脱敏响应后返回 Agent。

## API

| 方法 | 路径 | 用途 |
|------|------|------|
| GET | `/catalog` | Agent 发现 `policy_key` / 白名单（只读 `policy.toml`，不调用 `bws`；无 secret value、无 BWS UUID） |
| POST | `/proxy` | 转发；Body 见 `README` 示例 |

错误码：400 格式/协议；403 策略；502 `bws` 或上游失败（错误信息脱敏）。

## 配置模型

- **`allowlist.toml`**：`match_bws_key` + 白名单（人写）。
- **`cred-broker sync-policy -q`**：`pass` + `bws secret list` → 生成 **`policy.toml`**（含 `bws_id`、`bws_key`）。bws 2.x 的 list 会带出所有 secret 的值：broker 不解析这些值，并清零原始输出；只有 `init` / `sync-policy` 会执行 list。

## 部署演进

| 阶段 | 建议 |
|------|------|
| 个人 /  dev | `127.0.0.1:18443` + `pass` + `_cred_broker` 用户 |
| 生产 Linux | systemd；`LoadCredentialEncrypted` / TPM 替代或补充 `pass` |
| WSL2 | Agent 在 WSL；Broker 在宿主受限账户（见原 v0.1 设计） |

## Roadmap

- **v0.1**：proxy、sync-policy、`/catalog`、scrub、无重定向
- **v0.2**：短 TTL 缓存；写操作确认
- **v0.3**：MCP；可选 BWS SDK