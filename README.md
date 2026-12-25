# Tailscale MCP — Linux VPS 远程运维工具

通过本机 OpenSSH 或 Tailscale 私网将 ChatGPT 等 MCP 客户端连接到自己的 Linux 服务器。支持单机与独立网关部署，使用 SSH 角色密钥和五级权限管理，支持监控、文件操作、受控运维与完整 root 命令执行。

**当前版本：v2.3（开发预览）**。已通过本地自动化测试，尚未完成真实 VPS 端到端验收。

## 部署架构

```mermaid
flowchart LR
    A[ChatGPT / MCP 客户端] -->|Secure MCP Tunnel| B[MCP 网关]
    B -->|127.0.0.1 普通 OpenSSH| C[本机执行角色]
    B -->|Tailscale 私网 + OpenSSH| D[其他 VPS]
```

| 模式 | 服务器数量 | 连接方式 |
|---|---|---|
| 单机 | 1 | 本机回环地址 + OpenSSH，无需 Tailscale |
| 双机 | 2 或更多 | 独立网关 → 目标 Tailscale 私网地址 |
| 混合 | 1 台网关及其他 VPS | 同时管理本机和 Tailscale 目标（手动增加配置） |

默认通过 Secure MCP Tunnel 私有接入，不自动开放公网 MCP 服务；也不改变已有 SSH、防火墙或 Tailscale 网络策略。网关可配置多个目标，首次向导配置一台目标服务器。单机模式使用独立 Unix 角色及 SSH 密钥，不以 root 身份运行网关。

## 五级权限

| 等级 | 功能 | 逐条审批 |
|---|---|---|
| L1 | 系统状态、CPU 负载、内存、磁盘、服务状态 | 否 |
| L2 | 隔离工作区文件读写、Git 与固定开发任务 | 否 |
| L3 | 允许列表中的服务重启、容器重启、软件安装 | 是 |
| L4 | 允许列表中的系统管理、时区设置、重启 | 是 |
| L5 | 真实 UID 0 / GID 0，无命令白名单的 root Bash 执行 | **否** |

L5 默认关闭。管理员首次安装时可选择 L5 并显式启用，此后不再需要本项目内的逐条审批。L5 能执行与 root 权限相同的系统操作（包括修改、删除系统文件和修改本 MCP），没有交互式 SSH 终端。ChatGPT 客户端自身的工具调用确认仍可能存在。

## 快速部署

### 前置条件

- Debian / Ubuntu Linux，Python 3.11+、systemd；保留独立管理员 SSH/控制台。
- 单机：普通 OpenSSH 已在本机 IPv4 回环地址监听（通常 127.0.0.1:22）；不需要安装 Tailscale。
- 双机：两台机器提前加入同一 Tailscale 网络；目标使用普通 OpenSSH，检查 Tailscale grants/ACL 与既有防火墙。
- 安装器不安装或修改 sshd、不改变监听地址/端口；已有部署按升级文档处理，不自动覆盖。
- ChatGPT 工作区需支持自定义 MCP 和 Secure MCP Tunnel。官方接入须在 OpenAI Platform 授权。

### 下载一键安装脚本

单机只需下载一次；双机在网关与目标服务器分别执行：

```bash
curl -fL https://raw.githubusercontent.com/its-rory/tailscale-mcp/main/install.sh -o install.sh
curl -fL https://raw.githubusercontent.com/its-rory/tailscale-mcp/main/SHA256SUMS -o SHA256SUMS
sha256sum -c SHA256SUMS
```

脚本自包含项目源码；安装前审查代码并核验 SHA-256。生产部署优先使用经过审查的固定 Git commit，而非可随时更新的 main。校验和仅验证文件一致性，不能单独证明发布者可信。不要直接以 curl | bash 运行 root 安装脚本。

### 方案 A：单台 VPS（一键安装）

```bash
sudo bash install.sh local
```

输入本机别名、最高权限 1–5 和现有普通 SSH 端口。若选择 L5，输入一次 `ENABLE ROOT`。向导自动安装网关、生成各角色密钥、安装本机目标角色、读取本机可信 SSH 主机公钥、校验连接与基础角色隔离，并写入网关配置。不需要在机器之间复制 JSON，不要求 Tailscale。安装不会实际执行 root 运维命令。

完成后直接进入下方「接入 ChatGPT」。若还要管理其他 VPS，按 [混合模式](docs/DEPLOYMENT.md#3a-单机与混合模式) 增加目标。

### 方案 B：独立网关与目标服务器

#### 1. 安装网关

```bash
sudo bash install.sh gateway
```

输入目标名称与最高权限（1–5）。选择 L5 时明确输入 `ENABLE ROOT`。脚本生成各角色的独立密钥，并输出只包含公钥及连接信息的 JSON。私钥留在网关。

#### 2. 安装目标 VPS

```bash
sudo bash install.sh target
```

粘贴从可信网关终端取得的 JSON，填写实际普通 SSH 端口。安装 L5 时需要一次性确认开启完整 root。脚本输出目标主机的公钥及连接信息 JSON。

#### 3. 连接验证

返回网关：

```bash
sudo bash install.sh connect
```

粘贴从可信目标终端获得的 JSON。向导验证 SSH 主机密钥、L1 监控和越权拒绝，并检查已安装各角色的强制命令及无副作用查询，然后生成网关配置。基础检查不代表实际运维动作已验收，接入 AI 前逐级验收；L3/L4 资源允许列表默认为空。

### 接入 ChatGPT（两种模式相同）

在 OpenAI Platform 创建 Secure MCP Tunnel，安装官方 `tunnel-client`，将以下命令作为 MCP stdio server：

```bash
/opt/tailscale-mcp-v2/venv/bin/python /opt/tailscale-mcp-v2/gateway.py
```

以 [Secure MCP Tunnel 官方文档](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels) 为准。安装向导不代为创建账号、API key、隧道或设置 Tailscale ACL。详细操作、后台服务和可选 OAuth 接入参见 [完整部署文档](docs/DEPLOYMENT.md)。

## 安全说明

**公开源码不等于公开服务器权限。** 本仓库仅发布程序和示例配置；实际 SSH 密钥、API key、Tailscale auth key、服务器清单、known_hosts、授权策略、审计数据库均留在部署环境，不应提交到 GitHub。公开源码便于审查，也可能使攻击者更容易研究缺陷；项目没有经过独立渗透测试。

- 在 Tailscale 中限制访问源与目标端口。不要直接开放公网 MCP 或通过 Funnel 暴露 root 接口。
- 按照实际需要发放权限；L5 密钥不得与低级角色复用。单机仅授权从 127.0.0.1 登录的角色密钥；生产关键服务器优先使用独立网关。
- L5 等同于完整 root。一旦已授权 L5 的网关、凭据或 AI 客户端被控制，目标主机可能完全失陷。**审计不是隔离，root 可以篡改日志。** 单机 L5 还可以直接控制同机网关、修改程序、读取其他目标的网关私钥；如果网关还管理远程主机，应认为它们也可能失陷。 不可信的客户端不能授予 L5。
- 保护 GitHub 账号、开启双重认证（2FA），核验固定提交和安装脚本哈希，避免自动执行未经审查的更新。
- 如果凭据误提交，即使删除文件或改为私有仓库，也不能视为已保密，应立即撤销并轮换。
- 如需禁止 L5 新任务，在目标配置中将 `allow_root_exec_without_approval` 改为 `false`，同时撤销对应 SSH 授权和网关配置。已执行的 root 操作不自动回滚。

更多安全配置及撤销步骤见 [完整部署文档](docs/DEPLOYMENT.md)。

## 使用示例

- 查询 VPS 磁盘空间、内存、运行状态：L1。
- 阅读及修改隔离开发目录中的文件：L2。
- 提出并审批 nginx 服务重启：L3。
- 审批系统重启：L4。
- L5：调用 `run_root_command` 提交 `id -u`，用 `root_command_status` 查看真实结果。实际输出 0 才证明以 UID 0 执行。任务提交成功不等于命令执行成功。

## 开发与测试

```bash
python3 -m pip install -r requirements.txt
python3 -m unittest discover -s tests -v
python3 build-installer.py
bash -n install.sh
bash install.sh --help
```

当前包含 55 项本地自动化测试（包括 16 项新增单机/混合模式测试）；真实 OpenSSH、sudo、systemd、Bubblewrap、OAuth IdP 与 ChatGPT Tunnel 联调仍待验收。初次部署在独立测试 VPS 上，已有版本升级请按完整文档处理，不自动覆盖既有安装。

- [完整部署及安全说明](docs/DEPLOYMENT.md)
- [快速安装说明](docs/QUICKSTART.md)
- [许可证（MIT）](LICENSE)

## Cloudflare Worker 接入（可选）

已安装 v2.3 的网关可通过独立 Cloudflare Worker OAuth + Access + Tunnel 接入 ChatGPT 自定义 MCP。见 [Cloudflare 接入说明](cloudflare/README.md)。现有安装器与权限模型不变，不开放匿名 Root 接口。
