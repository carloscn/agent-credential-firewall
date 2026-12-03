# 示例：经 Broker 访问 Cloudflare API

Agent 不接触 Token；BWS 里存 Cloudflare **API Token 字符串**（非 Bearer 前缀）。

## 1. Allowlist

把 snippet **追加**进 `~/.config/cred-broker/allowlist.toml`（不是只放在仓库里）：

```bash
cat examples/cloudflare/allowlist.snippet.toml >> ~/.config/cred-broker/allowlist.toml
# 确认 match_bws_key 与 BWS 一致后：
cred-broker init
systemctl --user restart cred-broker
curl -sS http://127.0.0.1:18443/catalog | grep cf_api   # 应能看到 policy_key
```

`policy_key` 为 **`cf_api`**，占位符：`Bearer {{bws:cf_api}}`。

## 2. 发现策略

```bash
curl -sS http://127.0.0.1:18443/catalog
```

## 3. 列 Zone（只读）

```bash
chmod +x examples/cloudflare/call.sh
examples/cloudflare/call.sh
```

或手写：

```bash
curl -sS -X POST http://127.0.0.1:18443/proxy \
  -H 'Content-Type: application/json' \
  -d '{
    "method": "GET",
    "url": "https://api.cloudflare.com/client/v4/zones?per_page=5",
    "headers": {
      "Authorization": "Bearer {{bws:cf_api}}",
      "Accept": "application/json"
    }
  }'
```

返回 JSON 含 `status`、`headers`、`body`（`body` 为字符串，需再 `jq` 解析）。

## 4. 常见错误

| 现象 | 处理 |
|------|------|
| 403 | URL 不在 `allowed_path_prefixes` 或 method 不是 GET |
| 502 | `init` 未匹配 BWS key；`pass`/Machine Token |
| Cloudflare 401 | BWS 中 Secret 值应为 API Token 本体，且 Token 权限覆盖该接口 |