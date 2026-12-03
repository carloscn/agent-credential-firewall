# 部署与最佳实践

Agent 见 Skill `.cursor/skills/cred-broker-agent/`（`cred-broker-proxy` 为别名）。

| 角色 | 做 | 不做 |
|------|----|------|
| 你 | BWS、`pass insert`、**一次** `init`、启动 Broker | Token 给 Agent |
| Broker | `pass show` + `bws` | `export BWS_ACCESS_TOKEN` |
| Agent | `/catalog` → `/proxy`，`{{bws:policy_key}}` | `bws` / `pass` |

```bash
curl https://bws.bitwarden.com/install | sh
cargo build --release && sudo install -m 755 target/release/cred-broker /usr/local/bin/
pass insert cred-broker/bws-access-token
cred-broker init               # 勿 sudo；~/.config/cred-broker/
cred-broker
```

改 allowlist 后：`cred-broker init` → 重启服务。不要用 `sudo init`（root 读不到你的 pass）。

## systemd 服务

单元文件在仓库 `deploy/`。须与 **pass/gpg 同一用户**；勿 `export BWS_ACCESS_TOKEN`。

**用户服务（推荐，桌面 / WSL）：**

```bash
mkdir -p ~/.config/systemd/user
cp deploy/cred-broker.user.service ~/.config/systemd/user/cred-broker.service
systemctl --user daemon-reload
systemctl --user enable --now cred-broker
journalctl --user -u cred-broker -f
```

改 allowlist 后：`cred-broker init && systemctl --user restart cred-broker`

**系统服务：** 编辑 `deploy/cred-broker.service` 里的 `User`、`HOME`、`GNUPGHOME`，再：

```bash
sudo cp deploy/cred-broker.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cred-broker
```

| HTTP | 含义 |
|------|------|
| 403 | 白名单 |
| 400 | 占位符 / 非 HTTPS |
| 502 | pass / bws / Secret |

**示例：** [Cloudflare API](examples/cloudflare.md)