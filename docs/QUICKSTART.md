# v2.2 一键安装向导

环境：两台独立的 Debian/Ubuntu Linux（Python 3.11+、systemd），提前加入同一 Tailscale tailnet，目标保留普通 OpenSSH 管理会话；脚本不修改 SSH、Tailscale ACL、防火墙，不安装 Tailscale 或 OpenAI tunnel-client，不覆盖现有安装。首次安装使用；升级按 README。

1. 下载独立 install.sh，核对发布 SHA-256 后在网关运行 `sudo bash install.sh gateway`。输入服务器别名、最高权限 1–5；5 需要一次性输入 ENABLE ROOT（不是命令审批）。脚本安装依赖、创建网关、生成相互独立的 SSH 密钥，输出只有公钥的 JSON。
2. 在目标 VPS 同样下载脚本，运行 `sudo bash install.sh target`，粘贴网关 JSON、输入普通 SSH 端口。若选 5，一次性明确启用 root 后立即拥有免审批的 root 能力。目标输出主机公钥及目标信息 JSON。
3. 回到网关运行 `sudo bash install.sh connect`，粘贴直接从可信目标控制台得到的 JSON。脚本校验目标主机密钥，验证 L1 监控、拒绝 L1 文件和任意 SSH 命令，写入网关配置。
4. 按 README 第 8 节部署官方 Secure MCP Tunnel。在 OpenAI Platform 建立 tunnel，获得 runtime API key，安装官方 tunnel-client，并在 ChatGPT 中添加私有 MCP。需要实际工作区有此功能；脚本不创建 OpenAI 账号、密钥或隧道。L3/L4 默认资源白名单为空，按 README 修改；选 L5 即完整免审批 root。
5. 实机逐级验证以后才用于生产。L5 凭据等同 root 凭据，不受本工具安全边界保护。

脚本必须在交互终端下载后执行，不能 curl | bash（交互标准输入会冲突）。失败即停止；若部分安装，检查而非盲目重跑/删除。

使用已审核版本的固定提交下载地址和发布时提供的 SHA-256。不要将个人密钥、API key、真实服务器地址、配置或日志上传到 GitHub。源码包本身没有个人服务器或凭据。
