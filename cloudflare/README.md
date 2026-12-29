# Cloudflare Worker 接入（既有 v2.3 网关）

独立 Worker 使用 Cloudflare 官方 Workers OAuth Provider 1.5.0 及 jose 进行身份和令牌验证。它通过独立 Cloudflare Tunnel 将 MCP 转发到现有网关的回环 HTTP 端口，网关继续使用自己的 OAuth introspection 和逐角色检查。不需要 OpenAI Secure MCP Tunnel。与其直接公开 VPS 或转换 stdio 为无认证接口，不增加公网监听。部署者必须完成下列前置配置，不能只部署一段代理代码。

## Cloudflare 侧

- 创建独立 Worker 与 KV namespace；用 `npm ci && npm run build` 生成 `worker.bundle.mjs`。使用模块 Worker 部署，启用 `nodejs_compat` 和 `global_fetch_strictly_public`（保留严格公网 fetch 限制）。为 Worker 指定独立 HTTPS 自定义域名；禁用 workers.dev 与预览 URL。
- 公共变量：`ISSUER`（Worker HTTPS origin，不带 /mcp）、`ORIGIN`（独立 Tunnel origin，不带 /mcp）、`ACCESS_ISSUER`（Cloudflare Access team HTTPS issuer）、`ACCESS_AUD`（仅 /authorize 登录应用 audience tag）、`OWNER_EMAIL`（唯一允许的邮箱）、`ENABLED=yes`。KV 绑定名 `OAUTH_KV`。
- Zero Trust Access：只保护 Worker 自定义域名的精确 `/authorize` 路径，且只允许个人指定邮箱；登录由 Access 执行。不能将 MCP discovery 或 token endpoint 一并交互式保护。Worker 还独立校验 Access 的 RS256 JWT issuer、audience、exp 和邮箱。
- 创建独立 Tunnel，origin ingress 指向 `http://127.0.0.1:18787`（默认，可指定其它未占用回环端口）；设置 httpHostHeader 为该 origin 主机名，启用 Access JWT 校验（required=true、正确 teamName、origin app audience）。最后一条 ingress 必须为 http_status:404。为 ingress hostname 配置代理 CNAME 指向 Tunnel。
- 独立 origin Access 应用只允许这一个 Worker 的 Service Auth token（不要设 Bypass 或 Anyone），将 client ID / secret 分别加为 Worker Secrets `CF_ACCESS_CLIENT_ID`、`CF_ACCESS_CLIENT_SECRET`。不得写入代码或 Git。
- 暂时不设置 `INTROSPECTION_SECRET`；未配置时授权、注册、introspection 都拒绝请求。VPS 向导生成该共享 secret，用户只在 Worker Secrets 界面填入。不得写入 Git 或转发到聊天。
- 使用官方包版本锁；不复用其它 MCP 的凭据、KV、Access 应用或 Tunnel。

## VPS 侧

本脚本仅用于已经通过 v2.3 安装向导完成配置的 Debian/Ubuntu 网关。需要已有 cloudflared 2025.4.0+（[官方安装指南](https://developers.cloudflare.com/tunnel/features/locally-managed-tunnels/create-local-tunnel/)），systemd 及可访问 Worker 的出站 HTTPS。先查看脚本再执行：

```bash
sudo bash connect-vps.sh https://your-worker.example.com https://your-origin.example.com 18787
```

向导要求确认 OAuth 权限上限，最多是现有 private 配置的上限；选择 5 需明确输入 ENABLE ROOT。生成随机的独立 introspection secret，将它保存为 Worker Secret，先验收正确和错误的认证请求，再输入新 Tunnel token（隐藏输入）。不要复制 token 到聊天、公开仓库或命令行参数。

向导验证已发布 v2.3 的 gateway.py 完整性后，仅为 Cloudflare 生成独立的 `gateway-cloudflare.py`（改变监听端口）、`cloudflare-gateway.json` 和两个 systemd unit（`tailscale-mcp-cloudflare.service` / `tailscale-mcp-cloudflared.service`）；既有 gateway.json、SSH、Tailscale 不修改。启动时检查 MCP 仅监听 127.0.0.1:18787（或指定的端口）且匿名请求返回 401；如果启动失败会清理本次新增的本地配置，不会删除原安装。Worker Secret 需在 Cloudflare 侧自行清理或轮换。Tunnel token 存储 root-only，通过 systemd LoadCredential 读取。

## MCP 客户端（ChatGPT、其他兼容 Agent）

在客户端添加远程 MCP：填 HTTPS Worker origin + /mcp，选择 OAuth（DCR 动态客户端注册）。OAuth 授权通过 Access 邮箱登录和授权页面。允许注册客户端的 HTTPS 或 HTTP 回环回调地址（由 OAuth Provider 匹配注册信息），强制授权码模式、PKCE S256 和资源受众匹配。动态注册不验证客户端身份；授权前检查回调地址，仅授权信任的客户端。选择 L1 或明确授予 L1–L5；有效权限仍由 gateway.json 的独立 OAuth 角色决定。L5 在项目内部无逐次审批，但 ChatGPT 客户端自身可能有确认措施。Access 邮箱验证不是独立 MFA，保护好邮箱账号，使用强 MFA。OAuth access token 为 60 分钟，refresh grant 与动态客户端注册无固定到期时间，可撤销；此前签发的限期 grant 不会自动延长，需重新注册并授权一次。KV 撤销存在传播延迟。生产端点建议先 L1 测试 list_servers 和 server_health，实际 OAuth 登录、SSH 目标和 root 运维需本人验收。非 ChatGPT 客户端必须支持 DCR；仅支持 CIMD 的客户端暂不支持。

关闭入口：停两个新增服务（保留原安装），Cloudflare 禁用 Worker / 删除路由及 Access Service Token、轮换 Tunnel token，撤销对应 OAuth grants；L5 完整 root 可修改任何系统文件，禁用不撤回已提交操作。若凭据泄露，按 root 凭据泄漏处置。

## 测试

`npm ci && npm test`。Miniflare 测试拒绝无凭据请求、失活配置、错误 introspection 凭据、伪造 Bearer、未登录授权，发现元数据及动态注册。尚未在真实 VPS 模拟 root 任务，也未完成实际 ChatGPT OAuth 登录；真实环境需验收。

模拟 Access JWT/JWKS 后，新增完整 DCR 授权链路测试：授权页面、浏览器 Cookie 绑定、L5 明确授权、PKCE 交换、introspection、受保护资源转发；校验缺失/未知客户端参数和缺失授权 Cookie 时拒绝。不使用真实账户密钥。线上授权失败返回固定 AUTH_ 诊断代码，不公开原始异常、token 或 OAuth 请求内容。

部署端当前使用 **DCR（动态客户端注册）**，不再声明 CIMD 客户端元数据文档支持：生产 Cloudflare 出站读取 ChatGPT CIMD 时曾返回 HTTP 403。此前使用 CIMD 的未完成连接需要移除后重建。Access JWT、PKCE S256 和网关 introspection 均保留；注册回调不再限制为 ChatGPT 域名，但仍强制安全传输并核对客户端的注册回调；不通过伪造或绕过 CIMD 校验来处理失败。

授权确认兼容性：若浏览器没有返还 OAuth Provider 的额外事务 Cookie，Worker 使用 AES-GCM 加密的表单证明（最长 5 分钟、与已验签的完整 Access 应用 JWT 绑定），并将原库生成的绑定凭据传给 OAuth Provider 做事务验证。必须保持同一 Access 登录会话、匹配 Origin，库仍消费授权事务。部署另需独立 Worker Secret `CONSENT_SEAL_KEY`，生成 32 字节随机数的 64 位十六进制编码；不复用 introspection/Service Auth 密钥，无需传到 VPS。模拟测试覆盖缺失/篡改证明、跨登录会话、跨站 POST、不同 handle、重放，均拒绝；正确会话无浏览器 Cookie 时通过。真实 Cloudflare Access/ChatGPT 登录仍需验收。

授权页使用 `Referrer-Policy: same-origin` 和明确的同源 `/authorize` POST action。普通 HTML 表单在 no-referrer 下可能生成 Origin:null；修正页面策略，而不是放宽 Origin 检查。跨源和 null Origin 仍拒绝。

浏览器回调：CSP 的 form-action 除同源外仅允许已经过注册回调校验的当前客户端回调 origin，不使用通配符；普通客户端 POST 确认返回 303；Google Gemini 的已注册 `oauth-redirect*.googleusercontent.com` 专用回调返回无缓存的确认页，以 nonce 限制的本地脚本自动导航，并提供同一已验证回调的手动链接。这使后续导航不再受原表单 CSP 的限制；不重用已消费的授权事务，也不放宽 PKCE、Access、Origin 或 DCR 检查。Chromium 会对表单重定向应用 form-action，旧版仅 self 时能够消费授权事务但会在浏览器阻断 ChatGPT 回调。实际 Chromium 双回环来源测试（`python3 test-browser-csp.py`，需要 Playwright Chromium，可设 CHROMIUM_PATH）复现旧策略拦截并确认新策略完成回调。


通用客户端回归测试覆盖 ChatGPT、独立 HTTPS 客户端、带查询参数的注册回调和本地回环回调；保留 L1 默认、显式 L5 授权，拒绝不安全/不匹配回调、错误 PKCE、错误 resource、未登录、篡改/重放授权和跨源表单。


Google 回归用例使用 `client_secret_post` 的保密 DCR 客户端及实际回调路径形状，覆盖授权确认页、未显式传 resource 的授权码交换、资源访问、重放拒绝、refresh token 轮换和撤销。生产 Gemini 客户端仍需实际验收。Worker 的诊断日志只记录固定事件、回调类别、HTTP 状态及白名单 OAuth 错误代码；生产观测设置关闭 invocation logs 和 traces，并启用 URL query string 脱敏，禁止记录授权码、Cookie、请求正文、令牌及密钥。若首次点击后未返回客户端，请点击确认页中的返回链接，不要再次提交已使用的授权表单。
