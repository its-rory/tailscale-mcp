# v2.3 一键安装向导

系统：Debian / Ubuntu、Python 3.11+、systemd，目标已有普通 OpenSSH 服务与独立管理员登录。安装器不修改 SSH/Tailscale ACL/防火墙，不安装 Tailscale 或 OpenAI tunnel-client，不覆盖现有安装。

## A. 单机

下载并校验 install.sh，在同一台 VPS 执行：

```bash
sudo bash install.sh local
```

输入服务器别名、权限 1–5、已有普通 SSH 端口。普通 OpenSSH 必须在 127.0.0.1 的该端口监听。选 5 输入一次 ENABLE ROOT；无需审批任何后续 root 任务。自动生成角色密钥、安装本机目标、校验基础 SSH 权限、生成网关配置。没有跨机器复制 JSON，亦无需 Tailscale。L5 在基础连接检查通过后启用。单机模式 root 可控制同机网关以及其持有的远程主机密钥。

## B. 双机

两台机器先加入同一 tailnet。

1. 网关执行 `sudo bash install.sh gateway`，输入服务器别名及最高权限，输出只含公钥的 JSON。
2. 目标 VPS 执行 `sudo bash install.sh target`，粘贴网关 JSON、输入普通 SSH 端口。选 5 时需一次性确认 ENABLE ROOT。目标输出主机公钥与目标信息 JSON。
3. 回到网关执行 `sudo bash install.sh connect`，粘贴来自可信目标控制台的 JSON。向导校验 SSH 主机密钥和基础角色权限，写入网关配置。

## C. 接入 ChatGPT

按 [完整部署指南](DEPLOYMENT.md) 第 8 节配置官方 Secure MCP Tunnel，取得 tunnel ID/runtime API key，安装官方 tunnel-client，在 ChatGPT 中添加私有 MCP。L3/L4 默认资源白名单为空，手动配置。选 L5 即完整免审批 root（客户端自己的工具确认仍可能出现）。

使用固定提交下载并核验 SHA-256，在交互终端运行，不能 curl | bash。失败后检查部分安装状态，不盲目重跑或删除。完成真实 VPS 验收之后再用于生产。不要上传真实密钥、服务配置或日志。
