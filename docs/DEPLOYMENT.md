# Tailscale MCP Ops v2.3 — 五级权限 VPS 运维网关

v2.3 增加本机 IPv4 回环 OpenSSH 部署，并保留 v2.2 权限规则。L5 定义为完整 root 权限：启用后直接以 UID 0、GID 0 执行任意非交互式 Bash 脚本，不再逐次申请或审批，不设命令、路径、服务或网络白名单。L1–L4 的原权限规则不变。为防止升级意外扩大权限，L5 仍须由部署管理员一次性显式开启。保留 SSH 身份认证与审计，不提供交互式 root 终端。本版本是待实机验收的开发交付，不是经过渗透测试的生产产品。v2.0/v2.1 文件不变；安装器不会自动覆盖既有代码。

## 1. 架构与权限

```text
ChatGPT / 其他 MCP 客户端
     │ 默认：OpenAI Secure MCP Tunnel（网关主动出站 HTTPS）
     │ 可选：HTTPS + 外部 OAuth 2.1 发行方（另行配置）
     ▼
MCP 网关（固定服务器清单 / 身份 + scope + 权限级别）
     │ 本机 127.0.0.1 或 Tailscale 私网；SSH 主机密钥钉扎；各角色独立密钥
     ▼
       每台目标服务器
       ├── mcp2-l1：只读监控
       ├── mcp2-l2：隔离开发目录 + 固定任务 (Bubblewrap)
       ├── mcp2-l3：只可提出 / 查询 / 执行已获批 L3 动作
       ├── mcp2-l4：只可提出 / 查询 / 执行已获批 L4 动作
       └── mcp2-l5：直接 root 脚本执行（默认关闭）
                         │ 精确 sudo 规则（禁止参数）
                         ▼
                root 执行代理 + SQLite 审计 + systemd 任务
                L3/L4 独立管理员审批；L5 无项目内逐条审批
```

| 等级 | 功能 | 安全边界 |
|---|---|---|
| L1 | 主机、运行时长、负载、内存、磁盘、固定服务状态 | 只读账号 |
| L2 | 列目录、UTF-8 文件读写、新建目录、Git status/diff/log、Python unittest | 独立目录；拒绝隐藏路径、路径穿越、符号链接及硬链接；写入需内容哈希；测试任务只读挂载、无网络 |
| L3 | 重启/重载指定 systemd 服务、重启指定 Docker 容器、安装指定 APT 软件包 | 目标 root 配置白名单 + 目标管理员批准一次 |
| L4 | 设置指定时区、重启服务器 | 默认全禁用；仅目标管理员单次批准、批准有效期 90 秒 |
| L5 | 任意 Bash 脚本以 UID 0 执行，可执行所有 root 能完成的系统操作 | 独立角色、一次性显式启用；随后免审批、无命令白名单；root 能力不可被本项目隔离 |
| 不提供 | 直接/交互式 root SSH 会话、原生 SFTP 子系统 | L5 具备等效 root 执行能力，但不提供上述交互协议 |

L2 文件操作通过 SSH 受控 JSON 协议实现，与 SFTP 的文件读写用途相似，但不是 SFTP 服务。这避免向 AI 开放整个 SFTP 子系统；单文件上限 64 KiB。L2 不允许批量文件编辑、全系统文件访问、任意 Git commit/push 或任意命令；启用后的 L5 则可通过 root 脚本免审批完成这些操作。开发任务只有 4 个，且不允许网络访问或写项目（普通文件编辑是独立工具）。需要其它开发任务时由管理员审查并修改固定任务清单，不能让模型提交自定义命令。
L3/L4/L5 均没有直接 root SSH。独立 Unix 账号只可 sudo 调用无参数 broker 程序。L3/L4 操作仍必须在目标 root 所有权策略中列出。L5 需要新的 allow_root_exec_without_approval 开关为 true；v2.1 的 allow_root_exec 旧开关不再授权任何 L5 执行。默认策略全部空列表、禁止重启、禁止 L5。L3/L4 仍需独立审批；L5 一次性启用后不需要操作审批，且可执行原本 L3/L4 审批范围之外的任意 root 操作。

### 15 个 MCP 工具

| 工具 | 级别 | 作用 |
|---|---|---|
| list_servers | 当前身份 | 查看授权服务器 / 角色 |
| server_health | L1 | 主机、内核、负载、运行时间 |
| disk_usage | L1 | 本地文件系统 |
| memory_usage | L1 | 内存与 swap |
| service_status | L1 | 预定义服务状态 |
| list_files | L2 | 工作区文件/目录 |
| read_file | L2 | 文本内容、SHA-256 |
| write_file | L2 | 新建或原子替换，需旧 SHA-256 |
| create_directory | L2 | 新建一层目录 |
| run_dev_task | L2 | 4 个固定隔离任务 |
| propose_operation | L3/L4 | 创建单个精确操作申请 |
| run_root_command | L5 | 直接提交任意 root Bash 脚本，无逐条审批 |
| root_command_status | L5 | 查询本身份的 root job 及限量日志 |
| approval_status | L3/L4 | 查询审批与 systemd job 状态 |
| execute_approved | L3/L4 | 消费一个已批准请求并提交 job |

## 2. 前置条件

- Debian / Ubuntu Linux，systemd + 普通 OpenSSH。单机支持显式 local 传输，仅允许 127.0.0.1；双机采用独立网关与目标。单机必须已有普通 sshd 在 IPv4 回环端口监听，安装器不变更已有监听或开放新端口。
- 网关 Python 3.11+，正常的软件包安装网络。目标 Python 3.11+、systemd、sudo（L3/L4/L5）、bubblewrap + util-linux/prlimit（L2 固定任务）、git（L2 Git 任务）。建议先在测试 VPS 操作。保持备用管理员 SSH 或控制台。
- 双机或混合模式的远程目标加入同一 Tailscale tailnet，检查 `tailscale ip -4`；远程网关连接只允许 100.64.0.0/10 中登记的精确目标 IPv4；本机目标仅显式 local 允许 127.0.0.1，端口使用目标普通 sshd 实际监听端口，不使用 FRP 外部映射端口。
- 若 Tailscale SSH 接管了内网 22 端口，不能用它接入本产品的强制命令。使用已验证的普通 OpenSSH 监听端口。不要给 mcp2-l1 至 mcp2-l5 设置 Tailscale SSH 登录规则、SSH CA 或额外 shell 登录通道；不要直接停用现有管理 SSH。
- Tailscale 后台对独立网关/目标标签使用最小 grants，仅允许网关到目标的实际 SSH 端口。不覆盖现有策略；宽泛的已有规则可能同时放行，需要检查。参考 https://tailscale.com/docs/reference/examples/grants。
- 默认 Secure MCP Tunnel 工作方式要求 Platform 组织和 ChatGPT 工作区均允许自定义 MCP 和 Tunnel，不能以 Plus 订阅推定已具备权限。

## 2A. 已有 v2.0 / v2.1 / v2.2 的升级（未部署过则跳过）

v2.3 使用与 v2.0/v2.1/v2.2 相同的安装路径、角色前缀和 SSH 协议，便于保留配置与密钥；新包不是覆盖已有服务的自动更新脚本。尚未部署时使用一键安装向导。已经部署 v2.2 的远程目标配置不必添加 transport 字段（默认 tailscale）。不自动将现有双机迁移为单机，也不覆盖已有账号/密钥/配置。已部署时，应由管理员在维护窗口操作：

1. 停止 & 断开网关服务和前台 Tunnel，确保没有新工具调用；通过原目标审批终端撤销旧 pending/approved 请求并核查进行中任务。旧审批因策略摘要变化而失效；旧 L5 审批协议被彻底禁止执行，不能重放。
2. 在网关与每个目标分别备份现有源代码、配置、root-only 审批数据库与审计、systemd 配置及现有密钥（备份文件必须保密）。保持备用独立管理员连接。
3. 解压 v2.3 包，在每台目标的包目录使用管理员权限安装经核验的四个新版文件，保留原配置、账号、SSH 密钥、sudoers 和数据库：

```bash
sudo install -m 0644 -o root -g root common.py workspace.py /usr/local/libexec/tailscale-mcp-v2/
sudo install -m 0755 -o root -g root target.py approvals.py /usr/local/libexec/tailscale-mcp-v2/
```

在网关的 v2.3 包目录，仅更新代码和密钥生成工具，保留 venv（依赖未变）和 gateway.json：

```bash
sudo install -m 0644 -o root -g root common.py gateway.py oauth_support.py requirements.txt /opt/tailscale-mcp-v2/
sudo install -m 0755 -o root -g root new-gateway-key.sh /opt/tailscale-mcp-v2/
```

4. 先保持 L5 禁用，重启网关并重新检查 L1–L4、SSH 强制命令和现有审批功能；实际验收通过后再按 7A 启用 L5。旧配置即使有 allow_root_exec=true，也不会自动启用免审批 root；只有新的 allow_root_exec_without_approval=true 才授权。更新后需刷新 ChatGPT 工具列表，旧 propose_root_command 工具已移除。若需回退，应先撤销 L5 授权、停止并检查 L5 job、确保系统未被 root 脚本修改，再由管理员使用维护前备份恢复代码和配置。不要将回退代码等同于回滚 root 变更。

## 3. 安装网关（双机模式手动步骤）

将 ZIP 上传到独立网关并解压，进入解压后的项目目录。

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv openssh-client
sudo bash install-gateway.sh
```

安装创建新账号 mcp2-gateway、新路径 /opt/tailscale-mcp-v2、/etc/tailscale-mcp-v2 和 /var/lib/mcp2-gateway，不覆盖 v1 或已存在的 v2 账号、路径。每次部署使用不同的角色密钥：

```bash
sudo /opt/tailscale-mcp-v2/new-gateway-key.sh vps-1 1
# 仅在需要时，分别生成每一等级的独立密钥
sudo /opt/tailscale-mcp-v2/new-gateway-key.sh vps-1 2
sudo /opt/tailscale-mcp-v2/new-gateway-key.sh vps-1 3
sudo /opt/tailscale-mcp-v2/new-gateway-key.sh vps-1 4
# L5 默认不需要；确实需要完整 root 能力时才生成此独立密钥：
# sudo /opt/tailscale-mcp-v2/new-gateway-key.sh vps-1 5
tailscale ip -4
```

这些命令输出公钥。把每级对应公钥通过现有可信管理员渠道复制到目标的文件中（例如 /tmp/vps-1-l1.pub）。**私钥只在网关，不能复制到目标或发到聊天。** 不用 root 私钥。不要为未启用的能力生成或安装密钥。

## 3A. 单机与混合模式

**新安装只需在一台 VPS 运行 `sudo bash install.sh local`。** 安装器先检查普通 OpenSSH 回环监听，再安装网关和目标角色。目标 SSH 公钥以 `from="127.0.0.1"` + forced command 方式授权；使用已有 SSH 服务，不开启新的端口。独立角色的家目录、程序目录和目标策略仍由 root 所有，网关私钥留在网关专用账户。共享 /etc/tailscale-mcp-v2 中的网关配置与目标策略使用不同文件，不覆盖现有部署。

单机目标 gateway.json 示例（与现有 JSON 的 targets 对象合并，不覆盖其他配置）：

```json
"localhost-vps": {
  "transport": "local",
  "address": "127.0.0.1",
  "port": 22,
  "keys": {"1": "/var/lib/mcp2-gateway/.ssh/localhost-vps-l1"}
}
```

本机目标必须显式指定 transport=local 且地址为精确的 127.0.0.1；未指定 transport 的旧配置默认为 tailscale，远程目标不能使用公网 IP、其他私网地址或任意主机名。单机端口以已有普通 OpenSSH 实际端口为准；若仅监听其他网络地址，先由管理员核验现有 sshd 配置。本安装器不会自动修改该配置。

已有网关如果需要增加本机角色，必须先停网关服务、备份，并由管理员核验没有已有目标角色、target-policy 或部分安装。按第 3 节的密钥工具生成新别名的各级独立公钥，再使用 `sudo bash install-target.sh --local 127.0.0.1 LEVEL /absolute/path/to/key.pub`（本机）逐级安装；本机目标以 root 所有的 /var/lib/tailscale-mcp-v2/local-mode 标记，本机和远程来源角色不能混装在同一个目标安装中。网关 known_hosts 添加经过可信本机控制台验证的 Ed25519 主机公钥，使用上面的配置片段并调整主体 targets 清单。按第 5、7、7A 节实际验收。未明确授权不得扩大主体 max_level。

混合模式：单机网关也能连接其他 VPS。为每台远程服务器另生成独立角色密钥（第 3 节），将公钥安装到远程服务器（第 4 节），验证并追加其 host key（第 5 节），向 gateway.json 的 targets 增加一个 Tailscale 地址配置，同时在授权主体的 targets 中显式添加别名。保留原有本机 target；不用重复执行首次安装向导。该多目标操作是手动配置，不自动逐步扩大其他目标权限。更改配置前停止网关并备份；逐个验证后重启对应服务。

**单机安全影响**：L5 是完整 root 权限，能够修改同机网关、审计或读取其他远程主机的私钥。拥有本机 L5 的主体可能间接控制该网关管理的所有服务器。生产关键服务器建议使用专用独立网关、分离密钥和信任域。L1–L4 的单机指令仍经过同一强制命令和目标 broker，不允许任意 shell。

## 4. 安装目标角色

在每台目标 VPS 解压同一部署包，然后运行准备命令（按需安装，下面只示范 Debian/Ubuntu）：

```bash
sudo apt-get install -y python3 openssh-server
# L2 固定任务需要：
sudo apt-get install -y bubblewrap git util-linux
# L3/L4/L5 才需要：
sudo apt-get install -y sudo
```

使用真实网关 Tailscale IP 及对应公钥绝对路径。先仅安装 L1：
```bash
sudo bash install-target.sh 100.64.0.10 1 /tmp/vps-1-l1.pub
# 独立启用，其它角色示例：
sudo bash install-target.sh 100.64.0.10 2 /tmp/vps-1-l2.pub
sudo bash install-target.sh 100.64.0.10 3 /tmp/vps-1-l3.pub
sudo bash install-target.sh 100.64.0.10 4 /tmp/vps-1-l4.pub
# L5 按需安装，但安装不等于启用：
# sudo bash install-target.sh 100.64.0.10 5 /tmp/vps-1-l5.pub
```

100.64.0.10 是占位示例。安装器不动已存在的 SSH 账户、密钥、sshd 配置、防火墙或 Tailscale 策略。各角色是不同的 Unix 用户，root 所有的强制命令与 authorized_keys，限制来源网关 Tailscale IP；账号无法添加其它 SSH 公钥。普通 SSH 登录用户必须被现有 sshd 允许。安装器拒绝已存在角色、重复密钥、不同安装代码；若之前安装失败导致部分状态，先人工核验，不应直接删除未知文件。

额外强化（建议）：管理员审查可用的 sshd-match.example.conf，配置专属账号的 AuthenticationMethods、ForceCommand、DisableForwarding、禁用 PTY/密码。**不要直接替换 sshd_config**，正确合并 Match 区块后先以 `sudo sshd -t` 检查、保持当前管理员会话和备用控制台，再 reload。需要通过下面的负面实测才能接入 AI。若账号通过其他未受限认证途径获得 shell，立刻停止使用。

L3/L4/L5 sudoers 规则仅允许相应本地用户执行 root-owned approvals.py（无命令行参数），远程协议不支持 approve。确认：
```bash
sudo visudo -c
sudo -l -U mcp2-l3
sudo -l -U mcp2-l4
# 仅在已安装 L5 时：sudo -l -U mcp2-l5
```
已装角色不应有其它 sudo 权限、docker 组或高权限 Unix 组。

## 5. 配置服务器与验证主机密钥

网关：
```bash
sudo cp /etc/tailscale-mcp-v2/gateway.example.json /etc/tailscale-mcp-v2/gateway.json
sudoedit /etc/tailscale-mcp-v2/gateway.json
sudoedit /etc/tailscale-mcp-v2/known_hosts
```

以下是 L1–L4 均准备后的示例（L5 不默认登记），IP 必须换真实值，未安装的 key 不要填。**默认 max_level=1，测试 L1 成功后逐级启用。**

```json
{
  "targets": {
    "vps-1": {
      "address":"100.64.0.1",
      "port":22,
      "keys": {
        "1":"/var/lib/mcp2-gateway/.ssh/vps-1-l1",
        "2":"/var/lib/mcp2-gateway/.ssh/vps-1-l2",
        "3":"/var/lib/mcp2-gateway/.ssh/vps-1-l3",
        "4":"/var/lib/mcp2-gateway/.ssh/vps-1-l4"
      }
    }
  },
  "known_hosts":"/etc/tailscale-mcp-v2/known_hosts",
  "audit_file":"/var/lib/mcp2-gateway/audit/gateway.log",
  "private":{"max_level":1,"targets":["vps-1"]},
  "oauth_subjects":{},
  "oauth":null
}
```

网关配置和 known_hosts 必须由 root 所有，服务用户只读。根据目标可信控制台输出的 ed25519 公钥写 known_hosts，而不是盲目信任 ssh-keyscan ：

```text
100.64.0.1 ssh-ed25519 AAAA...真实主机公钥...
[100.64.0.2]:2222 ssh-ed25519 AAAA...真实主机公钥...
```

先验证 SSH 目标强制命令。换真实地址、端口；用网关用户的密钥：

```bash
printf '%s' '{"op":"health"}' | sudo -u mcp2-gateway -H ssh -F /dev/null -T \
  -i /var/lib/mcp2-gateway/.ssh/vps-1-l1 -o IdentitiesOnly=yes \
  -o StrictHostKeyChecking=yes -o BatchMode=yes -o GlobalKnownHostsFile=/dev/null \
  -o UserKnownHostsFile=/etc/tailscale-mcp-v2/known_hosts -p 22 mcp2-l1@100.64.0.1 mcp-v2
```

必须返回 JSON 的 ok 和监控信息。把最后一个 mcp-v2 换成 id，必须拒绝，绝不能返回真实 id 命令结果或交互 shell。原样发送 read_file 到 L1 必须拒绝；使用 L2 密钥连接 L1 账号也必须失败。尝试 SFTP/PTY、普通 root 登录路径必须不允许使用这组密钥。对每台目标、每个角色重复验收。

## 6. L2 开发工作区

目标安装 L2 后，固定工作区为 /var/lib/tailscale-mcp-v2/workspace，所有者 mcp2-l2。**只能导入隔离项目副本，不能将生产目录挂载或软链接到此目录。** 在管理员终端将经过审查的项目副本导入、改为 mcp2-l2 所有，禁止凭据、SSH 密钥、生产 .env、连接云平台的配置。隐藏文件不会被文件接口直接访问，但固定任务可能读取工作区中的隐藏文件和项目源码，因此工作区必须没有任何不应发送给 AI 的秘密。
Git 使用工作区的现有仓库；普通文件工具不允许访问 .git 目录。测试可执行任意仓库代码，因此用 Bubblewrap 做额外隔离：unshare-all、清空环境、无网络、只读工作区、临时 /tmp；prlimit 额外设置每进程 256 MiB 地址空间/20 CPU 秒、角色进程数限制 24、32 MiB 临时文件系统（需要支持 --size 的 Bubblewrap 版本）；不是聚合 cgroup 配额。没有 bubblewrap/prlimit 或命名空间不被系统允许时直接失败，不回落到普通命令。系统 /usr、/lib 等运行时只读挂载，管理员不得把秘密放在这些目录。旧内核、插件或额外系统权限仍可能造成逃逸风险。建议专用测试 VM，不在生产系统直接运行不可信代码。

启用前实际运行一个无副作用开发任务测试 sandbox；检查网络不可访问、宿主 home 与 /etc 不可读、项目不可写。当前开发环境限制嵌套网络 namespace（见 TEST-RESULTS），故未通过该真实沙箱运行验收。若沙箱失败，不使用 L2 的 run_dev_task；文件工具仍可独立工作。

修改网关配置 private.max_level=2（或 OAuth 主体最高 2）并重启对应 MCP。示例：
- 「列出 vps-1 工作区目录。」
- 「读取 app.py，并给我改动建议。」
- 「实际修改 app.py。」模型应先读取旧内容和 SHA，再写入；如果 SHA 不一致，停下重新审查。创建文件时 expected_sha256 必须为 new。
- 「运行 python_unittest。」只运行固定任务，25 秒超时；不提供任意 test 命令。
写入是 64 KiB UTF-8 单文件，替换时锁定工作区并验证旧哈希；处理与本 MCP 的并行写入，但外部编辑者不遵循同一锁时仍有 TOCTOU 窗口，请避免共享写入并保留版本管理/备份。禁止软链接和硬链接、特殊文件及隐藏路径，拒绝穿越。未提供批量写事务或自动回滚。

## 7. L3/L4 审批和执行

在目标服务器由管理员修改 root 所有的策略（初始是全部拒绝）：
```bash
sudoedit /etc/tailscale-mcp-v2/target-policy.json
```

下面是可能的允许项示例，不是推荐全面启用。只配置确实需要的非关键、经过核验的服务、容器、软件包、时区。
```json
{
  "services":["nginx.service"],
  "containers":[],
  "packages":[],
  "timezones":["Asia/Shanghai"],
  "allow_reboot":false,
  "allow_root_exec_without_approval":false
}
```

Docker restart 仅允许列入白名单的具体容器名；APT 安装只允许列出的包名，使用系统信任的软件源，可能具有依赖及安装脚本的连带影响。root 必须事先确认软件源、可用空间及维护窗口。root 配置白名单不是执行授权；每次还需单独批准。不要将开发工作区内容用作 systemd、Docker 容器挂载、APT 或 root 会自动执行的生产路径，否则 L2 编辑可能间接提升权限。

网关按需把角色上限改为 3/4。AI 请求示例「申请重启 vps-1 的 nginx.service」，网关返回 request_id 和动作。申请默认 15 分钟有效。管理员通过之前已有的可信登录方式在目标控制台执行：

```bash
sudo /usr/local/libexec/tailscale-mcp-v2/approvals.py pending
sudo /usr/local/libexec/tailscale-mcp-v2/approvals.py show REQUEST_ID
sudo /usr/local/libexec/tailscale-mcp-v2/approvals.py approve REQUEST_ID
# 如果取消：
sudo /usr/local/libexec/tailscale-mcp-v2/approvals.py reject REQUEST_ID
```

将 REQUEST_ID 替换为实际 32 位十六进制 ID。在 approve/reject 时必须交互式输入完整 ID，页面显示实际目标动作及资源、绑定的角色和 actor、时间等。**不要只根据 AI 叙述批准。** L3 批准后最长 5 分钟；L4 最长 90 秒，且不跨越原申请截止期。批准本身不执行任何操作。

再让 ChatGPT 调用 execute_approved，传入相同 server、level、request_id；审批记录以事务方式先消费，再提交固定 systemd job。重复、过期、跨角色、跨认证主体、策略在审批期间改变均拒绝。OAuth 情况下绑定 actor 为 subject 和 client_id 的哈希（网关可信前提）；私有 Tunnel 绑定单一 private-tunnel profile，不支持共享多用户的独立身份。

请求状态 submitted 仅代表提交成功，不代表操作成功，必须调用 approval_status 查看 systemd Job 的 LoadState / ActiveState / SubState / Result / ExecMainStatus。提交失败、超时、断网、网关崩溃时都不得自动重试。submitted/consumed/submission_uncertain 状态保留消费事实，先确认目标实际情况再决定是否建新申请。服务器重启后临时 unit 可能消失，状态未知不能视作成功。特权操作最多允许 systemd job 启动时限 900 秒；APT 等操作超时可能需要人工修复。完成的 transient units 使用 RemainAfterExit 保留结果；管理员可在确认完成后手动清理旧 unit。

## 7A. L5：完整 root 执行权限（显式启用，免审批）

**L5 = root。** 启用后的脚本在目标主机以 UID 0、GID 0 运行，没有命令或文件系统白名单，不使用 Bubblewrap，不经过 propose_operation、approval_status 或 execute_approved。它可读取/写入系统文件，管理软件、Docker、服务、用户、权限、网络、防火墙、磁盘，亦可修改或停用本 MCP 自身；无需 L3/L4 审批。是真实目标 root 执行能力，而非仅模拟管理员权限。

### 一次性启用（不是逐条审批）

1. 生成独立 L5 SSH 密钥；按第 4 节将其公钥安装到目标 mcp2-l5（不需要给 root 新增 SSH 登录密钥）。
2. 由管理员修改目标 /etc/tailscale-mcp-v2/target-policy.json，在完整 JSON 对象中设置：
   ```json
   "allow_root_exec_without_approval": true
   ```
   新安装默认 false。v2.1 的 allow_root_exec 即使为 true 也不生效；可移除旧字段，它仅为兼容配置而保留。
3. 网关 gateway.json 对应服务器 keys 加入 `"5":"/var/lib/mcp2-gateway/.ssh/vps-1-l5"`，private.max_level 改为 5。OAuth 模式则对应主体 max_level=5、mcp:l5 scope、允许该目标。仅重启已验证配置的网关，并刷新 MCP 工具列表。
4. 确认 L5 密钥只能登录 mcp2-l5 的强制命令；`sudo -l -U mcp2-l5` 只允许无参数 root broker。该 broker 已经拥有免审批执行任意 root 脚本的能力，因此 L5 密钥等同于 root 凭据，必须只发给可信网关。认证仍然必要；启用不是匿名授权。

### 操作流程（无副作用示例）

在 ChatGPT 中提出：「以 L5 在 vps-1 执行 id -u」。工具直接调用：

```text
run_root_command(server="vps-1", script="id -u")
```

无审批申请、无逐条人工批准、无审批有效期。目标 broker 检查 L5 角色和启用开关，事务写入唯一任务 ID、身份、精确脚本、SHA-256 和策略摘要，再直接提交 root systemd job。脚本存入 root-only /var/lib/tailscale-mcp-v2/approval/root_scripts/REQUEST_ID.sh（0600）；systemd transient unit 通过 /bin/bash --noprofile --norc SCRIPT_PATH 以 User=root、Group=root 执行。项目没有额外的命令权限白名单。

使用返回的真实 request.id 查询：

```text
root_command_status(server="vps-1", request_id="实际任务ID")
```

该工具读取任务状态和独立 unit 的最近最多 100 行、最多 16 KiB 日志。核验 ExecMainStatus/Result 及输出；本示例中实际输出 0 才证明执行身份。提交成功不等于运行成功；提交超时/状态未知时先检查目标，绝不自动重试（重新调用会新建任务，可能重复副作用）。

执行接口为非交互式 Bash 脚本，单次脚本最多 8192 UTF-8 字节；无 TTY，stdin 为 null。默认 systemd 启动时限 300 秒，非权限限制。需要长时运行的软件可由 root 以其正常服务形式部署运行。SSH/HTTP transport、日志大小限制不降低 UID 0 的实际权限。ChatGPT 客户端自身可能要求工具调用确认，本项目不能关闭客户端平台的确认机制。

### 风险、停用和留存

- L5 可执行破坏性操作，与 root 相同。用户显式启用的是整个 root 能力，而非特定命令；L3/L4 白名单和审批不能约束 L5。网关或 L5 密钥被攻破，即可能导致完整目标主机被控制。目标 root 可以修改系统、创建持久服务和账号、改写或删除审计记录。
- 如需禁止新的 L5 提交，将 allow_root_exec_without_approval 改为 false，并撤销 L5 目标 authorized_keys 中该密钥及对应 sudoers 规则，删去网关 L5 key 配置、调低权限上限并重启网关。已接受、已提交或已执行的任务不受此操作自动回滚；检查目标控制台。若已授予不可信主体 root，不能仅靠禁用开关保证重新获得系统完整性。
- SQLite、脚本和 journal 可能含敏感数据。管理员在核实任务完成并备份审计后按本地保留规则清除历史脚本；本版不自动清理脚本文件。状态查询受角色和 actor 绑定约束，但真正 root 可访问全部本机信息。
- 默认仅私有 Tunnel 和 Tailscale；本项目不新增公网 SSH 或 MCP 监听。仅对信任的管理身份启用 L5。

## 8. 默认私有接入 ChatGPT：Secure MCP Tunnel

以官方指南为准：
- https://developers.openai.com/api/docs/guides/secure-mcp-tunnels
- https://developers.openai.com/plugins/deploy/connect-chatgpt
- https://github.com/openai/tunnel-client/releases/latest

在 OpenAI Platform Tunnel settings 创建 tunnel_id、关联目标 ChatGPT 工作区，授予最小 Tunnels Read + Use 的 runtime key。创建者需要 Read + Manage。下载官方 tunnel-client 并核验，在网关安装为 /usr/local/bin/tunnel-client。在专用账号中核对 CLI：

```bash
sudo -u mcp2-gateway -H bash
tunnel-client help quickstart
read -rsp 'Tunnel runtime API key: ' CONTROL_PLANE_API_KEY
echo
export CONTROL_PLANE_API_KEY
read -rp 'Tunnel ID: ' TUNNEL_ID
tunnel-client init --sample sample_mcp_stdio_local --profile tailscale-mcp-v2 \
  --tunnel-id "$TUNNEL_ID" \
  --mcp-command "/opt/tailscale-mcp-v2/venv/bin/python /opt/tailscale-mcp-v2/gateway.py"
tunnel-client doctor --profile tailscale-mcp-v2 --explain
tunnel-client run --profile tailscale-mcp-v2
```

在 ChatGPT Plugins → Add custom MCP server → Connection: Tunnel，选择该 Tunnel，配置仅本人可信私有工作区、创建私有插件，检查实际显示的 15 项工具。Secure MCP Tunnel 已提供组织/工作区认证；本 stdio 模式没有独立 OAuth，禁止将 stdio 桥接给公网匿名用户。若账号无权限，不要开放无认证公网地址绕过。
先测试 list_servers、健康状态和未授权的 L2 请求。修改权限后重启 tunnel-client/MCP 并刷新插件工具。真实工具成功后再加其它级别。

### 后台运行（前台验证成功后）

```bash
sudo install -m 0644 tailscale-mcp-v2.service /etc/systemd/system/
sudo install -m 0644 gateway.logrotate /etc/logrotate.d/tailscale-mcp-v2
sudo bash -c 'umask 077; read -rsp "Runtime API key: " key; echo; test -n "$key" && printf "%s" "$key" > /etc/tailscale-mcp-v2/tunnel-api-key; unset key'
sudo systemctl daemon-reload
sudo systemctl enable --now tailscale-mcp-v2.service
sudo systemctl status tailscale-mcp-v2.service
```

root-only 持久化密钥文件通过 systemd LoadCredential 注入进程；勿放入聊天或公开配置。也可改用系统加密凭据/密钥管理器。客户端的管理界面保持 loopback-only。系统服务未自动启动、不会打开任何新公网端口。

## 9. 可选：OAuth 2.1 模式（其它 AI 客户端 / 独立用户）

本模块是 **OAuth Resource Server**，不是自行实现的 OAuth 发行方。默认关闭，不开公网。实际部署需要一个现有、可信 OAuth 2.1 授权服务器，支持 MCP discovery、PKCE、CIMD 或 DCR、资源绑定，并提供 HTTPS Token Introspection endpoint。参考 https://developers.openai.com/plugins/build/auth。OAuth 支持依赖真实 IdP 能力，未在真实 ChatGPT/Claude/Gemini 流程完成验证。

在 gateway.json 的 oauth 对象填入 oauth.example.json 结构；另外指定 oauth_subjects：
```json
"oauth_subjects": {
  "your-real-idp-subject": {"max_level":2,"targets":["vps-1"]}
}
```
此片段需合并进完整 JSON。把 IdP 的资源服务器 introspection client secret 存为 root 所有、mcp2-gateway 组可读的 0640 私有文件；路径由 secret_file 指定。不要把密钥作为客户端参数。把 resource 配置为真正 HTTPS MCP URL（路径 /mcp），issuer 为 IdP 的准确 issuer。配置 HTTPS reverse proxy 与 Host allowlist，绑定网关回环端口 8787；不设置任何免密模式。
IdP introspection 必须为**访问令牌**返回 active=true、iss、aud（包含 resource）、sub、client_id、有效 exp、nbf（若有）、scope、token_type=Bearer、token_use=access。token_use 是本项目要求的额外安全声明，若 IdP 不支持需要在受信任 IdP 端配置映射或选择兼容的 IdP；不要放宽验证。scope 至少含 mcp:l1，L2/3/4/5 各需显式 mcp:l2/3/4/5，并受主体角色上限和服务器列表限制。无有效 token，请求失败；IdP 不可用或响应不符，拒绝访问。不在服务本地保存 bearer token。
```bash
sudo -u mcp2-gateway -H /opt/tailscale-mcp-v2/venv/bin/python \
  /opt/tailscale-mcp-v2/gateway.py --transport oauth-http
```
默认只监听 127.0.0.1:8787。公开代理需由管理员部署稳定 HTTPS、禁止绕过认证、限制请求速率、检查真实 OAuth 登录流程与网络安全。没有提供自动开放公网的脚本。实际部署优先使用 Secure MCP Tunnel；若多用户访问，还应针对开发目录采用每个用户的单独工作区/独立网关进程。当前一个目标的 L2 用户共享同一工作区，不适合互不信任的多租户。

## 10. 审计、撤销及限制

```bash
# 网关
sudo tail -n 50 /var/lib/mcp2-gateway/audit/gateway.log
sudo journalctl -u tailscale-mcp-v2.service -n 50 --no-pager
# 目标
sudo journalctl -t mcp2-target -n 50 --no-pager
sudo journalctl -t mcp2-approval -n 50 --no-pager
# 目标某个请求 (使用真实 ID)
sudo journalctl -u mcp2-REQUEST_ID.service --no-pager
```

网关审计记录身份哈希、服务器、角色、工具、结果、已接受的文件路径和哈希/请求 ID；目标记录角色、操作、状态，root SQLite 记录 L3/L4 审批、L5 直接执行记录、提交结果。普通操作审计不记录文件内容、密钥或用户对话。L5 的精确脚本保存在目标 root-only SQLite 及已接受的脚本文件中，stdout/stderr 保存在 systemd journal，因此不要把密码、私钥或凭据直接放入脚本；日志和脚本文件都是敏感数据。L5 脚本哈希也进入普通审计。日志可能涉及项目路径或主机信息，应按敏感数据保护。日志不具备集中式不可篡改能力；网关被攻破可篡改网关本地日志，并可伪造 actor 声明，拥有已启用 L5 密钥的网关可直接执行任意 root 操作，因此其失陷可导致目标主机完全失陷。若多目标共用一台网关，网关失陷仍可访问安装的全部角色权限，包括 L2 工作区；严肃生产系统应考虑按角色/环境分隔网关账号和进程。

撤销步骤：先停服务、撤销/移除 Tunnel 或 OAuth 连接、删除相应目标角色 authorized_keys 中此网关的授权行及相应 sudoers 规则（核验路径）；再撤销网关密钥和 Tailscale 网络规则。删除角色前先备份开发数据和审计。已提交 systemd jobs 不会因断开 ChatGPT 自动取消，由管理员在目标观察/决定处理。不要复用 v1 root 密钥或把现有服务改成 root。

## 11. 验证结果

运行 `python3 -m unittest discover -s tests -v`，详见项目 tests 目录。本地验证包含 MCP stdio 真握手/工具发现、HTTP 无认证 401 与资源元数据、模拟 OAuth introspection / 身份范围、拒绝命令注入、非 Tailscale 地址、文件路径穿越 / symlink / hardlink、哈希冲突和并发编辑、审批身份绑定、策略变化、过期、重复与并发消费、输出/超时限制。新增 16 项单机与多目标测试，验证显式回环、拒绝非法地址、独立密钥、单机向导无 Tailscale 依赖、失败不激活配置及 L5、本机和远程混合路由。合计 55 项本地测试通过。没有执行真实 root 运维动作。本地测试覆盖 L5 直接提交且无批准记录、新开关默认关闭、旧开关不能自动启用、跨角色权限/作用域拒绝、旧 L5 审批协议被拒绝、精确脚本字节、独立密钥与 systemd root 参数、查询身份绑定、关闭开关阻止新的命令。

未完成：真实 VPS 上的 OpenSSH forced-command、sudoers 生效、systemd 任务、Bubblewrap 可用性、真实 OAuth IdP、Secure MCP Tunnel 和 ChatGPT 端到端验证。当前本地环境禁止建立 Bubblewrap 网络 namespace，不能宣称沙箱已实测通过；本版本任务会在沙箱不可用时失败，不会执行未隔离命令。MCP SDK 1.29.0 在测试中有 Pydantic 的 lifespan 字段非致命警告，握手和 HTTP 验证通过。该版本需先在非关键测试 VPS，从 L1 起逐级验收，再考虑生产部署。 
