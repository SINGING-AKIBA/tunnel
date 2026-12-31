# 部署文档

Tunnel 是 Go 实现的内网穿透与 WireGuard VPN 工具。核心控制面采用单二进制部署。
应用代理在用户态运行 WireGuard。全局模式使用 Windows 的 Wintun 或 Linux 内核 WireGuard，Linux 服务端还使用 netlink 和 nftables。
无需数据库或额外常驻运行时。

- 服务端 `tunnel-server` 部署在有公网地址的机器上。控制和工作连接共用 TCP 接入端口（默认 7000）。外部访客使用的端口、域名入口、WireGuard UDP 和公网诊断 HTTPS 按实际用途另外放行。
- 客户端 `tunnel-client` 运行在用户电脑上。首页提供「让应用走代理」和「分享本机服务」两个入口。用户操作见[客户端使用说明](../docs/user-guide/getting-started.md)。

可选的[公网 HTTPS MCP 诊断与批量运维](../docs/user-guide/ai-diagnostics.md)使用独立的 `/mcp` 入口，默认关闭。在管理面板打开「服务端配置 → 公网 MCP」，填写公网地址，选择服务端直接提供 HTTPS 或[本机 Nginx 反向代理](nginx-tunnel-mcp.conf)，点击「保存并应用 MCP」即可生效。批量运维需要两端都升级，每台电脑在客户端「AI 诊断」里临时授权具体任务。永久授权仅限只读。

```
访客 ──> 服务端公网端口 ──> 工作连接 ──> 客户端 ──> 内网服务 (127.0.0.1:8080)
```

---

## 一、编译产物

在开发机上交叉编译，产物全在 `dist/`（已被 git 忽略）：

```bash
go run ./tools/pack                      # 桌面客户端和 Linux 服务端，不生成完整压缩包
go run ./tools/pack -target server       # 只出 Linux 服务端
go run ./tools/pack -arch arm64          # 只出 macOS Apple Silicon 客户端
go run ./tools/pack -out build -version 1.1.0
```

产出：

| 文件 | 说明 |
| --- | --- |
| `tunnel-server-linux-amd64` | 服务端，静态链接单文件，Alpine 等 musl 发行版可直接跑 |
| `tunnel-server-linux-arm64` | 服务端 ARM64 |
| `TunnelClient-windows-amd64.exe` | Windows 客户端，免安装，默认桌面模式 |
| `TunnelClient-macos-arm64.app` | macOS 客户端（Apple Silicon） |
| `TunnelClient-macos-amd64.app` | macOS 客户端（Intel） |
| `tunnel-client-linux-amd64`、`tunnel-client-linux-arm64` | Linux 客户端，桌面启动时添加 `-desktop` |

服务端产物已带 `-s -w` 去符号，客户端额外用 `-H=windowsgui` 隐藏控制台窗口。
macOS 的 `.app` 从 Windows 传输请用 zip/tar，`Compress-Archive` 会丢掉可执行权限。

原生 WireGuard 客户端发布包使用：

```bash
VERSION=dev bash ./tools/package-native-clients.sh
```

该脚本生成 Linux、Windows amd64 和 macOS arm64 完整包。Windows 包含校验过的 Wintun DLL 与 UAC 启动器，Linux 包含网络权限安装脚本与 systemd unit，macOS 提供普通用户启动脚本。推荐分发这些包含用户指南的压缩包。日常使用应用代理无需执行授权脚本。

---

## 二、部署服务端（Linux）

### 使用内置命令管理 systemd 服务

在运行 systemd 的 Linux 上，将对应架构的程序命名为 `tunnel-server`。若已有前台运行的服务，先正常停止旧进程并备份配置和密钥。以下命令可在解压目录中执行。

```bash
chmod +x ./tunnel-server
sudo ./tunnel-server install
sudo ./tunnel-server start
./tunnel-server status
# sudo ./tunnel-server restart
# sudo ./tunnel-server stop
```

安装程序把可执行文件写入 `/opt/tunnel/tunnel-server`，注册 `tunnel-server.service` 并启用开机自启。`install` 不会启动或重启进程。最后两行是按需执行的管理操作。

| 安装方式 | systemd 运行账号 |
| --- | --- |
| 普通用户执行 `sudo ./tunnel-server install` | 调用 sudo 的用户及其主组 |
| 直接登录 root 执行 `./tunnel-server install` | root 及其主组 |

普通用户安装时会通过 `SUDO_UID` 查询系统账号并核对 `SUDO_USER`。请从希望长期运行服务的账号直接执行安装。`start`、`restart` 和开机自启沿用安装时确定的账号。直接用 root 安装意味着服务长期以 root 身份运行。请选择可信的运维账号，妥善保护目录和安装包。[sudo 的调用者信息](https://man7.org/linux/man-pages/man8/sudo.8.html)

默认配置是 `/opt/tunnel/server.json`。安装命令不会导入当前目录里的配置。新部署可直接启动生成默认配置，或在启动前按下文生成 VPN 配置。升级已有服务时请先阅读[升级步骤](#升级)。切换运行账号前必须停服。手动修改的单元和 `/etc/systemd/system/tunnel-server.service.d/*.conf` 会保留，请按安装提示核对实际账号和权限。

管理命令单独使用，`status` 返回 systemctl 的退出码。停止或重启会中断当前客户端连接。无参数运行仍以前台模式启动。下文第 1、2、4 节仅供选择手动部署的管理员使用。内置安装完成后请勿再复制静态单元。

### 1. 手动部署时上传与授权

```bash
sudo useradd -r -s /usr/sbin/nologin tunnel
sudo mkdir -p /opt/tunnel && sudo chown tunnel:tunnel /opt/tunnel
sudo cp tunnel-server-linux-amd64 /opt/tunnel/tunnel-server
sudo chmod +x /opt/tunnel/tunnel-server
```

### 2. 手动部署时生成配置

```bash
cd /opt/tunnel
sudo -u tunnel ./tunnel-server -gen-config -c /opt/tunnel/server.json
```

注意 `-gen-config` 是布尔开关，配置路径必须用 `-c` 指定。多余的位置参数会被拒绝。

显式执行 `-gen-config` 成功后，命令会显示新生成的**面板密码**与**接入令牌**。
请在受信任的终端运行并妥善保管凭据，避免将输出写入系统日志或流水线日志。

```
已生成默认服务端配置: /opt/tunnel/server.json
  面板地址 http://127.0.0.1:7500  用户 admin  密码 xxxxxxxxx
  客户端接入令牌 xxxxxxxxxxxxxxxxxxxxxx
```

> 配置已存在时该命令拒绝覆盖。更换全局令牌后，使用它的反向隧道客户端需要同步更新。普通 VPN 用户通过邀请码注册，无需全局令牌。
>
> **凭据轮换要求：** 仓库历史版本曾提交过运行配置，相关 Token 和面板密码应视为已泄露。
> 旧版本还会将全局令牌写入启动日志。升级部署前必须在服务端重新生成并设置新的接入令牌与面板密码，同时更新使用该令牌的客户端。
> 不要复用旧值。仅从当前分支删除配置文件不能清除 Git 历史中的旧凭据，且本项目不以改写 Git 历史替代凭据轮换。

### 3. 配置文件

`server.json`：

```json
{
  "bindAddr": "0.0.0.0",
  "bindPort": 7000,
  "dashboardAddr": "127.0.0.1",
  "vhostBindAddr": "127.0.0.1",
  "dashboardPort": 7500,
  "dashboardUser": "admin",
  "dashboardPwd": "<随机生成>",
  "token": "<随机生成>",
  "controlTLSCertPath": "control-cert.pem",
  "controlTLSKeyPath": "control-key.pem",
  "subDomainHost": "",
  "allowPorts": "10000-60000",
  "maxPortsPerClient": 0,
  "logLevel": "info",
  "vhostHttpPort": 0,
  "vhostHttpsPort": 0,
  "wireguardEndpoint": "vpn.example.com:51820"
}
```

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `bindAddr` / `bindPort` | `0.0.0.0` / `7000` | 客户端的控制连接和反向隧道工作连接共用此 TCP 端口 |
| `dashboardAddr` | `127.0.0.1` | 面板监听地址。与 `bindAddr` 刻意解耦，别改成 `0.0.0.0` |
| `dashboardPort` | `7500` | 面板端口 |
| `dashboardUser` / `dashboardPwd` | `admin` / 随机 | 面板登录凭据 |
| `token` | 随机 | 既有反向隧道客户端的全局接入令牌；普通 WireGuard 用户不需要获得或填写它 |
| `controlTLSCertPath` / `controlTLSKeyPath` | `control-cert.pem` / `control-key.pem` | 控制连接 TLS 身份；服务端首次启动/签发邀请码时生成，私钥必须保持 0600，邀请码绑定证书 SHA-256 指纹 |
| `allowPorts` | `10000-60000` | 允许申请的远端端口，如 `"2000-3000,4000"`。留空表示不限制 |
| `maxPortsPerClient` | `0` | 单客户端最大隧道数，0 不限 |
| `subDomainHost` | 空 | 域名路由的根域，如 `example.com`。不用域名路由就留空 |
| `vhostHttpPort` / `vhostHttpsPort` | `0`（关闭） | HTTP/HTTPS 域名路由监听端口，见第五节 |
| `vhostBindAddr` | `127.0.0.1` | 域名路由监听地址；默认仅本机 Nginx 可访问 |
| `wireguardInterface` | 空 | WireGuard 服务端接口名；填写后启用 Linux WireGuard backend |
| `wireguardEndpoint` | 空 | 客户端自动注册后使用的公网 WireGuard 地址，格式为 `域名或 IP:端口` |
| `wireguardWANInterface` | 空 | NAT 出口网卡，例如 `eth0`；启用 NAT 时必填 |
| `wireguardEnableForwarding` | `false` | 启用 IPv4/可选 IPv6 转发，并在退出时恢复原值 |
| `wireguardEnableNAT` | `false` | 通过 nftables 为 WireGuard 地址池配置 masquerade；需要 root/CAP_NET_ADMIN |
| `wireguardEnableIPv6` | `false` | 同时启用 IPv6 转发和 IPv6 NAT；必须明确开启，不会默认放行 IPv6 |

配置文件中已经移除的历史字段会被当前版本忽略，不会重新启用旧协议；保存配置后这些字段不会写回。

### 一键生成 WireGuard 服务端配置

在有 WireGuard 内核支持的 Linux 服务器上，安装 `iproute2` 和 `nftables`。面板托管端口放行还需要 `iptables` 和 `iptables-restore`。以下命令适用于已经用 `install` 注册服务且尚未生成配置的服务器。手动部署时，将第一行改为 `run_user=tunnel`，完成第 4 节后再启动服务。域名换成客户端能访问的域名或 IP。

```bash
run_user=$(systemctl show -p User --value tunnel-server)
cd /opt/tunnel
sudo -u "${run_user:?请核对服务运行账号}" ./tunnel-server -gen-config -c /opt/tunnel/server.json -wireguard-host vpn.example.com
sudo systemctl start tunnel-server
```

初始化会识别 IPv4 默认出口，生成 WireGuard 私钥、设备状态文件路径、控制 TLS 证书路径、
接入令牌和管理面板密码，并配置 IPv4 转发及 NAT。控制 TLS 私钥在服务端本地生成并以 0600 保存；
管理员创建的邀请码会包含证书 SHA-256 指纹，普通用户连接前据此验证服务端身份。初始化与
systemd 服务应使用同一账号。服务单元通过 `CAP_NET_ADMIN` 创建 WireGuard 网卡、启用转发和安装 NAT。
默认放行需求为 TCP 7000 和 UDP 51820，请在主机防火墙及云安全组放行这两个端口。
管理面板仅监听本机。已有配置文件时，初始化会拒绝覆盖，可指定新的配置路径单独试用。

### 为已有服务端配置启用 WireGuard

如果服务器已经在运行旧版 Tunnel，且已有 `server.json`，**不要再次执行 `-gen-config`**：
它会拒绝覆盖；另建默认配置再替换也可能改变全局令牌、面板密码或 TLS 身份。

先按[升级](#升级)中的前三步停服备份并核对地址，再在 systemd 的 `WorkingDirectory`（通常是 `/opt/tunnel`）下执行以下命令。已启用 WireGuard 的服务仅升级程序时，无需重复初始化。

```bash
cd /opt/tunnel
run_user=$(systemctl show -p User --value tunnel-server)
sudo -u "${run_user:?请核对服务运行账号}" ./tunnel-server -setup-wireguard -c /opt/tunnel/server.json -wireguard-host vpn.example.com
sudo systemctl start tunnel-server
journalctl -u tunnel-server -n 50 --no-pager
```

该命令补齐 WireGuard 配置，保留现有全局 Token、面板凭据、控制 TLS 证书路径、已配置的设备状态文件路径和已有的服务端私钥。仅当私钥文件不存在时生成新密钥。若此前没有配置私钥路径，会在配置文件旁生成 `server.json.wireguard.key`，权限为 `0600`。

新建 WireGuard 配置时，默认 IPv4 网关为 `10.240.0.1/16`，客户端地址池为 `10.240.1.0/24`。对尚未启用 WireGuard、没有状态文件且仍使用出厂地址的旧配置，初始化也采用这个客户端池并清空未使用的 IPv6 默认值。已有设备不会自动迁移到新池。

如果原配置没有 `wireguardStatePath`，旧版本运行期间创建的邀请码/设备状态没有持久化，重启后需要重新生成邀请码。若原配置已有状态路径，命令会保留它。重启后确认日志没有 WireGuard 初始化错误，并确认云安全组及主机防火墙放行控制 TCP 端口和 `wireguardListenPort` 对应的 UDP 端口。已有邀请码绑定原控制 TLS 证书指纹；保留原 TLS 路径和状态文件时无需重新签发。

### 为分享本机服务准备发布设备

1. 在受信任的服务器上保管生成配置时的接入令牌。建议限制 `allowPorts` 为计划开放的端口范围，并与云安全组、系统防火墙和公网转发端口对应。
2. 管理员登录服务端面板，点击「服务端配置 → 客户端接入 → 查看连接指纹」。首次查看可能在指定路径创建控制证书和私钥。保存好这对文件，升级时沿用。此操作无需配置公网 MCP。
3. 在受信任的客户端选「分享本机服务」，填写可访问的主机、控制端口、接入令牌和 64 位连接指纹。现有发布客户端也可在「客户端配置」中核对指纹。全局令牌会保存在发布设备中，请勿提供给访客或普通 VPN 用户。
4. 选择服务并确认发布。从不同网络验证地址后再交给访客。如果控制地址与访客入口不同，请使用实际公网主机名和访客端口。自动分配的端口在重连后可能改变，固定对外地址时请指定端口。

建议同步升级客户端和服务端。新版服务端会向客户端返回实际分配的端口或完整域名。旧服务端没有回传时，客户端只能推断固定端口或已明确配置的域名。管理员可在「隧道映射」核对结果。

### 客户端自动注册 WireGuard

服务端启动 WireGuard 数据面并配置 `wireguardEndpoint` 后，打开服务端面板的
「WireGuard 设备」页面，在「创建客户端连接」中填写设备名称和有效期，点击「生成连接邀请」。用户和设备 ID 自动生成，也可在高级选项指定已有用户。
请提供服务端地址、TCP 控制端口和一次性邀请码或二维码。普通用户打开「让应用走代理」按提示连接。详细步骤见[WireGuard 快速指南](../docs/user-guide/wireguard-quick-start.md)。
邀请码已绑定用户与设备，并携带服务端 TLS 证书指纹；客户端先校验 TLS 身份，再提交邀请码和本机公钥。
服务端原子消费邀请码、创建设备并签发设备级凭证（服务端只保存哈希）；客户端保存凭证、清除邀请码，
并自动接收服务端公钥、UDP endpoint、带 CIDR 前缀的隧道地址及服务端网关路由。后续重连使用设备级凭证，
不需要重新输入邀请码、复制公钥或执行 ip route。该身份仅有 WireGuard 权限，不能创建反向隧道端口映射。

### 核实设备撤销

撤销已注册设备和撤销未消费的邀请码是两个操作。撤销设备时，服务端先更新注册表，再同步 Linux WireGuard peer。若接口返回 HTTP 503 并提示 `wireguard data plane sync failed`，撤销可能已写入注册表。服务端会关闭相关控制连接，运行中的同步任务每 5 秒检查一次待重试状态，按最新注册表重试。

**内核同步成功前，旧 peer 仍可能转发流量。** 请同时核对设备状态和内核 peer 列表。已安装 `wireguard-tools` 时，可用 `sudo wg show wg-tunnel-srv peers` 在本机核对目标公钥是否已移除，接口名按实际配置替换。若日志持续显示“重试同步 WireGuard peer 失败”，检查网卡、服务权限和内核状态。5 秒是检查间隔，无法保证在 5 秒内撤销完成。

### WireGuard 服务端数据面

要让 WireGuard peer 能访问公网，需要在具备 `CAP_NET_ADMIN` 的 Linux 服务端显式开启转发和 NAT：

```json
{
  "wireguardInterface": "wg0",
  "wireguardWANInterface": "eth0",
  "wireguardEnableForwarding": true,
  "wireguardEnableNAT": true,
  "wireguardEnableIPv6": false
}
```

服务端启动时会检查转发开关，仅在尚未开启时修改相应 sysctl，并安装 nftables masquerade 规则。正常退出时只还原本次改动过的 sysctl，并删除 Tunnel 创建的 NAT 表。NAT backend 使用固定参数和校验后的接口/CIDR，不通过 shell 拼接执行。启用前确认系统已安装 `nft`，服务进程拥有 root 或 `CAP_NET_ADMIN`。IPv6 默认保持关闭，开启前必须同时验证上游路由、DNS 和 Kill Switch。

如果客户端可以访问隧道网关，但指定网站 IPv4 地址和通过域名访问都超时，先在服务端「WireGuard 设备」检查 IPv4 转发、实际 WAN 出口、NAT 和防火墙。确认云侧出站和回程策略后，再按需授权网页和 DNS 访问。

#### 处理已握手但网页打不开

1. 打开服务端「WireGuard 设备 → 服务端自检」，核对 IPv4 转发、出口网卡和 NAT。应用代理与全局模式共用这个出口。若网页已可访问，无需为默认丢弃警告重复添加规则。
2. 启用托管 NAT 后，打开「应用端口放行」查看识别到的防火墙和 VPN 地址池。首次打开未配置的 Linux 服务端时，页面会预填 TCP 80（HTTP）、443（HTTPS）和客户端默认 DNS，UDP 端口留空。已有策略会显示原值和网页访问缺项。需要补齐时点「填入网页访问设置」，原有端口和自定义 DNS 都会保留。例如仅有 TCP 10002 时，补齐后预览会显示 `80,443,10002`。10002 仅为业务端口示例，普通网页访问无需添加。
3. 打开页面或填入建议值不会修改防火墙。只需 HTTPS 时可不填 TCP 80。核对隧道 DNS 与客户端一致且从服务器可达，再点「预览并放行」，检查网卡、出口、地址池、端口和 DNS 后确认。DNS 仅向指定公网 IPv4 地址放行 UDP/TCP 53 及已建立连接的回程。此授权适用于对应地址池中的已授权设备。
4. 在客户端点「通过 VPN 检测微软 HTTPS」，再用实际应用打开页面。应用代理可在目标应用中手动配置，或用遵循系统代理的浏览器验证自动设置或 PAC。全局模式可用无代理的浏览器验证。若网页仍不可用，确认实际 DNS 在服务器网络中可达，并检查云侧出站及其他防火墙规则。

应用代理代为解析域名时，按「隧道 DNS」的配置顺序尝试。每台上游最多等待 1.5 秒，UDP 答复被截断时在同一时限内向该上游重试 TCP。故障上游在接下来 30 秒内排到其他解析器之后，期满后随下一次查询按原顺序重试。域名不存在不会触发切换。若所有上游均失败，客户端返回解析错误，不改用本机 DNS。此策略也用于面板的 HTTPS 检测。全局模式下普通应用的 DNS 切换由操作系统负责。

清空 DNS 一栏并预览确认可移除托管 DNS 放行。「撤销托管放行」会移除整个 Tunnel 托管策略并清空当前表单，其他规则和防火墙默认策略保持不变。刷新页面后再次看到预填值时，仍需确认才会生效。

**firewalld** 运行时，面板使用原生策略对象。服务账号需要通过 D-Bus 管理 firewalld 的权限。确认后会复用只绑定隧道网卡的专用区域，未绑定时自动创建。策略从该区域指向出口所在区域，对整个 IPv4 地址池生效，新增设备无需逐台配置。策略优先拒绝访问出口侧的私网和保留网段，只为确认的应用端口和 DNS 添加允许规则。原有手工策略（如 `tunnelWeb`）和 NAT 保留，撤销时也会保留。

应用或撤销会写入永久配置并重载 firewalld。重载可能影响临时规则，检测到运行区域或策略与永久配置冲突时，面板会停止操作。Tunnel 服务重启会核对已保存的策略，停止服务不会删除永久规则。要换网卡、地址池或防火墙，请先在面板撤销原策略。

**iptables** 模式支持默认丢弃的独立主机空转发链和标准 Docker `DOCKER-USER` 链。服务器需有 `iptables`、`iptables-restore` 和管理相应规则的权限。若同时存在多个过滤层，请核对其他转发限制。

#### 读取 iptables 失败

先核对服务实际生效的账号和权限。登录终端内 root 的权限可能与服务进程不同。

```bash
systemctl show tunnel-server -p User -p Group -p AmbientCapabilities -p CapabilityBoundingSet -p DropInPaths
command -v iptables iptables-restore
```

若自检或预览提示无法打开 ipset 套接字，部分 iptables 版本在读取带 ipset 匹配的规则时会打开原始套接字，需要 `CAP_NET_RAW`。[iptables 的 ipset 实现](https://android.googlesource.com/platform/external/iptables/%2B/refs/heads/main/extensions/libxt_set.h) [Linux 网络能力](https://man7.org/linux/man-pages/man7/capabilities.7.html)

新版内置安装和手动模板都已包含这项权限。旧版标准单元可按[升级步骤](#升级)更新。自定义单元请核对下面两项，保留原有业务所需权限和服务加固设置。更新后执行 `sudo systemctl daemon-reload` 并在维护窗口重启服务，再刷新「WireGuard 设备 → 服务端自检」，重新预览端口放行。[systemd 服务账号与能力设置](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)

```ini
[Service]
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
```

### 4. 手动部署时注册 systemd 服务

仓库的 `deploy/tunnel-server.service` 使用第 1 节创建的专用 `tunnel` 账号。

```bash
sudo cp deploy/tunnel-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now tunnel-server
journalctl -u tunnel-server -n 20
```

服务首次启动时会自动生成缺失的全局令牌和面板密码，保存到 `/opt/tunnel/server.json`。
首次启动及重启日志均不显示凭据。管理员可在受信任的终端查看配置文件中的 `token` 和 `dashboardPwd`，请勿分享整个配置文件。

单元里 `Restart=always` + `RestartSec=3`，崩溃会自动拉起。配置文件解析失败时
程序会把坏文件留档为 `.bad` 并回落默认配置，不会陷入每 3 秒一次的崩溃循环。

### 5. 防火墙

需要放行的端口：

```bash
# 客户端接入（必须）
sudo ufw allow 7000/tcp

# WireGuard VPN 数据面（启用自动注册时必须）
sudo ufw allow 51820/udp

# UFW 启用默认转发拒绝策略时，允许 VPN 地址池经公网网卡出站
# 将 eth0 替换为自动识别到的 wireguardWANInterface
sudo ufw route allow in on wg-tunnel-srv out on eth0 from 10.240.1.0/24

# 你要对外提供的隧道端口（按需）
sudo ufw allow 10000:10010/tcp
sudo ufw allow 10000:10010/udp    # 有 UDP 隧道时

# 面板端口不要对公网开放
# 若使用下方独立 HTTPS 面板入口，额外放行 8444/tcp
sudo ufw allow 8444/tcp
```

用 firewalld 或云厂商安全组时同理。**忘了放行远端端口是最常见的「隧道显示在线但连不上」原因。**

### 6. 面板访问

面板默认只监听 `127.0.0.1:7500`，不对外。远程访问用 SSH 隧道最省事：

```bash
ssh -L 7500:127.0.0.1:7500 user@your-server
# 然后本地浏览器打开 http://127.0.0.1:7500
```

面板需要远程访问时，建议由同机 Nginx 终止 TLS 并反向代理到面板；不要直接把 7500 端口暴露到公网：

将 `deploy/nginx-tunnel-dashboard.conf` 复制到 Nginx 的 `http` 上下文配置目录
（常见为 `/etc/nginx/conf.d/tunnel-dashboard.conf`），修改 `server_name` 和证书路径：

```bash
sudo cp deploy/nginx-tunnel-dashboard.conf /etc/nginx/conf.d/tunnel-dashboard.conf
sudo nginx -t && sudo systemctl reload nginx
```

配置默认使用独立的 `8444/tcp`，避免与下方 `deploy/nginx-tunnel-stream.conf` 占用的
`443/tcp` 冲突。通过 `https://panel.example.com:8444` 打开管理面板；如果 443 未被 Tunnel stream 使用，
可以将配置中的监听端口改成 443，并使用不带端口的 HTTPS URL。

必须让面板直接对外监听时，才考虑把 `dashboardAddr` 改为 `0.0.0.0`，**并且**
仍需在面板前面套一层带 TLS 和认证的反向代理。面板自身是明文 HTTP，直接暴露等于把管理后台挂在公网上。

### 7. Nginx 反向代理与 HTTPS SNI 透传（推荐）

公网 80/443 由 Nginx 监听，Tunnel 只监听内部高位端口，避免端口冲突：

- HTTP 域名路由：Tunnel `vhostHttpPort: 8090`，Nginx HTTP `proxy_pass http://127.0.0.1:8090`。
- HTTPS 域名路由：Tunnel `vhostHttpsPort: 8443`，Nginx 使用 `stream` TCP 透传到 `127.0.0.1:8443`。
- Tunnel 的 HTTPS 入口自行读取 TLS ClientHello 的 SNI 并路由，TLS 在内网服务终止；Nginx 不解密 TLS、不使用普通 HTTP `proxy_pass` 处理 HTTPS 隧道。

服务端配置示例：

```json
{
  "bindAddr": "0.0.0.0",
  "vhostBindAddr": "127.0.0.1",
  "vhostHttpPort": 8090,
  "vhostHttpsPort": 8443
}
```

将 `deploy/nginx-tunnel-http.conf` 放入 Nginx 的 `http {}` 上下文（例如 `/etc/nginx/conf.d/tunnel-http.conf`），
将示例 `server_name *.tunnel.example.com` 替换为实际隧道域名，并按需添加自定义域名。
该文件仅代理 HTTP 隧道到 8090，保留 Host 和 WebSocket 升级头；管理面板继续使用上一节的独立 HTTPS 配置，不通过明文 HTTP 暴露。
将 `deploy/nginx-tunnel-stream.conf` 的 `stream {}` 配置放入 Nginx 主配置上下文
（不能放在 `http {}` 内），并确认 Nginx 已安装 stream 模块。

```nginx
stream {
    server {
        listen 443;
        proxy_connect_timeout 5s;
        proxy_timeout 1h;
        proxy_pass 127.0.0.1:8443;
    }
}
```

默认 `vhostBindAddr` 为 `127.0.0.1`，Nginx 可直接连接本机 8090/8443，公网无法绕过 Nginx 访问内部入口。
防火墙只向公网放行 Nginx 的 80/443 和 Tunnel 客户端接入端口 7000。
只有明确需要远程反向代理时才把 `vhostBindAddr` 改为其他地址；若设为 `0.0.0.0`，必须用防火墙/安全组限制 8090/8443。

---

## 三、部署客户端

### 应用代理与桌面设置

应用代理默认在用户态运行，无需管理员权限或虚拟网卡。客户端只在本机监听 TCP，默认 SOCKS5 地址为 `127.0.0.1:10808`，HTTP 代理地址为 `127.0.0.1:10809`，支持 HTTP 和 HTTPS CONNECT。在「本地端口与直连规则」中将两个端口设为同一空闲值即可共用混合端口。若端口已被占用，先修改端口再连接。

默认不改变系统代理。选择「自动设置系统代理」或「PAC 自动分流」时，客户端会在握手且本地端口就绪后接管桌面代理。若原来启用了代理或自动检测，需确认本次接管。客户端将原设置保存到配置文件旁的 `.proxy-backup` 文件，断开时恢复。如果用户或其他程序已更改代理，保留新设置。异常退出后请用原账户和配置目录重启，以便尝试恢复。保护备份文件并避免随包分发。

Windows 使用当前用户的 WinINet 设置。Linux 需要 GNOME、D-Bus、`/usr/bin/gsettings` 和 `/usr/bin/dconf`。macOS 使用系统提供的 `scutil` 和 `osascript`，要求具有修改当前网络服务的权限。缺少桌面会话、组件或授权时，可手动指定应用代理。

应用层支持直连域名后缀、IPv4 和 CIDR。`.cn` 仅按域名后缀匹配。全局 IPv4 仅在 Windows 和 Linux 提供，独立于自定义应用规则。若在可信网络上允许局域网出站直连，`10.0.0.0/8`、`172.16.0.0/12` 和 `192.168.0.0/16` 可绕过隧道，入站权限保持不变。此例外排除隧道网段、隧道 DNS、控制地址和 WireGuard 端点。详见[客户端使用说明](../docs/user-guide/getting-started.md#本地端口与直连规则)。

### Windows（普通用户 + UAC）

使用原生 WireGuard 发布包 `dist/tunnel-windows-amd64.zip`，完整解压到用户可写目录。
双击 `tunnel-client.exe` 即可使用应用代理和分享服务。切换到全局 IPv4 时需要管理员权限。普通桌面实例选择全局模式后可点「以管理员身份重启客户端」并确认 UAC。此操作会暂时中断分享，未保存的输入会丢失。取消授权时原客户端保留运行。

快捷重启要求同一账户能通过 UAC 提权，且使用默认桌面配置。指定 `-c`、设置 `TUNNEL_HOME` 或无法使用同账户提权时不会提供该按钮。可先在原面板点「退出客户端」，再用同一账户运行 `run-client-as-admin.cmd` 或右键原程序选「以管理员身份运行」。自定义配置须沿用原启动参数和数据目录。换用另一账户时不能直接解密原账户的 Windows DPAPI 私钥。

原生打包脚本校验 Wintun 0.14.1 压缩包后将 `wintun.dll` 放在 EXE 同目录。
客户端配置、日志和私钥默认保存在当前用户的 `%APPDATA%\TunnelClient\`。登录页需要的本机账号、密码和实际面板 URL 可在该目录的 `dashboard-access.txt` 查看，请勿转发。首次从默认桌面配置自动打开浏览器时支持一次性本机登录。

再次启动会检测已有实例并打开现有面板。使用全局 IPv4 时须保留 EXE 同目录的 `wintun.dll`。

#### Windows 全局 IPv4 试用

**仅在能直接操作的测试机上试用，请勿通过远程桌面开启。** 默认模式仍为应用代理。Windows 全局模式对整机生效，局域网、其他 VPN、入站服务和远程管理都可能受阻。需要保持这些连接时使用应用代理。操作与退出步骤见[客户端使用说明](../docs/user-guide/getting-started.md#试用-windows-全局-ipv4)。

- 客户端需要管理员权限、Wintun 和可用的 Windows 基本筛选引擎（BFE）。TCP 控制连接和 WireGuard UDP 端点都须使用可达的 IPv4 地址。域名须能解析到合适的 IPv4。若控制连接实际走 IPv6，当前全局策略会拒绝应用。
- Linux 服务端需具备可用的 IPv4 转发、NAT 或等效出口路由，防火墙允许目标流量与 DNS。客户端 `wireguardDnsServers` 接受 1 至 4 个隧道内可达的 IPv4 DNS 地址，默认 `1.1.1.1` 和 `1.0.0.1`。不要填本机回环、控制服务器或 WireGuard 端点的直连地址。
- 完成 WireGuard 握手后，客户端安装 WFP 动态规则，再配置 Wintun 路由、优先级、MTU 和 DNS。常规 IPv4 经隧道转发，非回环 IPv6 和隧道外的普通连接被阻断。例外包括本机回环、DHCPv4 和 Tunnel 程序到指定控制与 VPN 端点的连接。其他应用直连相同服务器 IP 也可能被阻断。系统防火墙的拒绝规则仍然有效。
- 策略约束常规 TCP/UDP 53 查询。浏览器可能自行选择加密 DNS，上游是否符合要求需另行验证。首次握手前没有全局断线保护。正常断开或退出会按相反顺序清理策略，WFP 动态规则随会话或进程退出释放。进程退出后不提供持续阻断。启用全局模式后，下次以管理员身份启动时还会尝试自动连接。试用结束后先点「断开 VPN」关闭自动连接。实机验收应包括出口、DNS、IPv6、断网、重启、网络切换和退出恢复。

### macOS（应用代理）

Apple Silicon 用户解压 `dist/tunnel-darwin-arm64.tar.gz` 后，在终端进入 `tunnel-darwin-arm64` 目录执行 `./tunnel-client -desktop`。使用 `tools/pack` 生成的 `.app` 时可直接打开。配置位于当前用户的 `~/Library/Application Support/TunnelClient/`。请保持面板仅监听回环地址。

双击 `run-client-macos.command` 即可以普通用户身份启动。退出时使用面板或同目录的 `stop-client-macos.command`。正式分发前应完成 Apple Developer 签名、公证及桌面代理权限、恢复、睡眠唤醒和网络切换的实机验收。

### Linux（普通用户安装）

`dist/tunnel-linux-amd64.tar.gz` 包含客户端、安装脚本和 systemd unit。解压后在普通用户的桌面会话运行以下命令。

```bash
cd tunnel-linux-amd64
./tunnel-client -desktop
```

配置和私钥默认保存在 `~/.config/TunnelClient/`，可用 `TUNNEL_HOME` 覆盖用户数据目录。应用代理无需运行 `install-client-linux.sh`。该脚本会额外授予 `CAP_NET_ADMIN` 和 `CAP_NET_RAW`，仅在已有部署依赖这些权限时使用。全局模式需要 root 权限。

需要后台常驻时，使用仓库提供的 `deploy/tunnel-client.service`。它以专用 `tunnel`
用户运行，并通过 systemd AmbientCapabilities 仅授予 `CAP_NET_ADMIN`：

```bash
sudo useradd --system --home /var/lib/tunnel --create-home --shell /usr/sbin/nologin tunnel
sudo install -D -m 0755 tunnel-client /usr/local/bin/tunnel-client
sudo install -D -m 0644 tunnel-client.service /etc/systemd/system/tunnel-client.service
sudo -u tunnel /usr/local/bin/tunnel-client -gen-config -c /var/lib/tunnel/client.json
# 编辑 /var/lib/tunnel/client.json，填写 serverAddr、serverPort 和 token
sudo systemctl daemon-reload
sudo systemctl enable --now tunnel-client
```

客户端自带断线重连（指数退避 2s→30s + 抖动），不需要额外守护脚本。

### 客户端配置

`client.json`：

```json
{
  "serverAddr": "your-server.com",
  "serverPort": 7000,
  "token": "<与服务端一致>",
  "dashboardPort": 7400,
  "dashboardUser": "admin",
  "dashboardPwd": "<随机>",
  "logLevel": "info",
  "proxies": [
    {
      "name": "web",
      "type": "tcp",
      "localIp": "127.0.0.1",
      "localPort": 8080,
      "remotePort": 10080,
      "enabled": true
    }
  ]
}
```

`remotePort` 填 `0` 表示让服务端在 `allowPorts` 范围内自动分配。

**推荐用面板配置**，改完即热生效（面板保存后客户端自动重连并重新上报全部隧道），
不用重启进程。手改 JSON 需要重启客户端。

### 开机自启

Windows 与 macOS 用内置开关：

```bash
tunnel-client -autostart install     # Windows 写 HKCU\...\Run，macOS 写 LaunchAgent
tunnel-client -autostart uninstall
```

Linux 用上面的 systemd 单元 + `systemctl enable`。

### 退出

桌面模式没有控制台窗口也没有托盘，**面板侧栏的「退出客户端」是唯一退出入口**。

---

## 四、端口映射类型

| 类型 | 说明 | 必要字段 |
| --- | --- | --- |
| `tcp` | 服务端监听远端端口，透传到内网 | `localIp`、`localPort`、`remotePort` |
| `udp` | 同上，按访客地址维护会话，3 分钟空闲回收 | 同上 |
| `http` | 按 HTTP `Host` 头路由，**需要服务端开 `vhostHttpPort`** | `localPort`、`customDomain` 或 `subDomain` |
| `https` | 按 TLS ClientHello 的 SNI 路由，**TLS 透传，服务端不解密** | 同上，**需要服务端开 `vhostHttpsPort`** |

隧道名在同一客户端内不能重复。`localIp` 留空默认 `127.0.0.1`。

UDP 隧道使用 TCP 工作连接上的长度前缀封帧，最大单个 UDP payload 为 **65507 字节**；
零长度数据报也会保留边界。该上限覆盖普通 IPv4 UDP 数据报，不支持 IPv6 jumbogram。
实际可用负载还受网络 MTU、路径分片策略和内网服务限制影响，生产环境建议避免依赖大报文分片。
UDP 会话按访客源地址隔离，单隧道最多 4096 个活动会话，空闲 3 分钟回收。

### 常见应用协议模板

客户端面板中的模板只负责预填应用名称、底层传输类型和默认本地端口；Tunnel 仍只实现通用 TCP/UDP 转发，不会解析或实现这些应用协议。模板端口可按实际部署修改。

| 模板 | 底层传输 | 默认端口 | 说明 |
| --- | --- | ---: | --- |
| 本机网页（HTTP） | TCP | 8080 | 可直接按主机和端口访问，使用网页自身的访问控制 |
| SSH / SFTP | TCP | 22 | SSH 与 SFTP 共用 TCP |
| FTP / FTPS 被动模式 | TCP 端口组 | 21 + 被动范围 | 21 只是控制连接；必须配置被动端口组，详见下节 |
| MySQL | TCP | 3306 | 数据库协议由内网 MySQL 服务处理 |
| PostgreSQL | TCP | 5432 | 数据库协议由内网 PostgreSQL 服务处理 |
| Redis | TCP | 6379 | Redis 服务 |
| MongoDB | TCP | 27017 | MongoDB 服务 |
| RDP | TCP | 3389 | Windows 远程桌面 |
| VNC | TCP | 5900 | VNC 远程桌面 |
| SMTP Relay | TCP | 25 | 服务器间邮件传输 |
| SMTP Submission | TCP | 587 | 客户端邮件提交 |
| IMAP / IMAPS | TCP | 143 / 993 | 普通与 TLS 加密 IMAP |
| MQTT / MQTT TLS | TCP | 1883 / 8883 | 普通与 TLS 加密 MQTT |
| Minecraft Java | TCP | 25565 | Java Edition |
| DNS UDP | UDP | 53 | DNS TCP 53 需另建 TCP 隧道 |
| NTP | UDP | 123 | Network Time Protocol |
| Syslog UDP | UDP | 514 | TCP Syslog 需另建 TCP 隧道 |
| WireGuard | UDP | 51820 | 仅转发 WireGuard UDP 数据，不实现 VPN 协议栈 |

### FTP / FTPS 被动模式

**FTP/FTPS 支持矩阵：**

| 模式 | 支持状态 | 已验证路径 |
| --- | --- | --- |
| FTP 主动模式（PORT/EPRT） | 不支持 | 需要服务端反向连接访客，不属于本适配模型 |
| FTP 被动 PASV | 支持 | curl 真实客户端登录、列目录、上传、下载、重命名、删除 |
| FTP 被动 EPSV | 支持 | curl 真实客户端列目录与数据连接 |
| 显式 FTPS（AUTH TLS） | 支持被动模式 | curl `--ssl-reqd`，TLS 控制/数据连接、登录、列目录、上传、下载；默认 EPSV 路径 |
| 隐式 FTPS | 支持被动 PASV | TLS 控制/数据连接、登录、列目录 |

客户端面板选择 **FTP 控制连接** 模板，填写控制端口（通常 21）和被动端口范围（例如 50000-50100）。
保存后 Tunnel 会创建一条控制 TCP 隧道和每个被动端口对应的一条 TCP 隧道；整个端口组可一起启用、停用和删除。
每个组最多允许 128 个被动端口。

必须同时配置内网 FTP 服务使用完全相同的被动端口范围，并让服务端 allowPorts 与防火墙放行控制端口和被动端口。例如 vsftpd：

```ini
pasv_enable=YES
pasv_min_port=50000
pasv_max_port=50100
pasv_address=<服务端公网 IPv4 地址>
# 若使用域名：
pasv_addr_resolve=YES
pasv_address=ftp.example.com
```

- PASV 响应中的公网地址由内网 FTP 服务端配置；Tunnel 不解析或改写 FTP 控制命令。
- EPSV 不在响应中携带 IP，客户端使用控制连接的对端地址。
- 被动端口必须固定且与 Tunnel 映射范围一致；动态随机端口、FTP 主动模式不在此适配范围。
- FTPS 控制/数据 TLS 可通过 TCP 隧道透明传输，但 Tunnel 不终止 TLS，也无法修正加密控制流中的地址。
- **显式 FTPS（AUTH TLS）已通过 curl 真实客户端验证登录、目录列表、上传和下载；隐式 FTPS 已验证 TLS 控制/数据连接、登录和目录列表。** 具体覆盖范围见上方支持矩阵。
- 显式 FTPS 通常使用控制端口 21；隐式 FTPS 常用 990，需要把模板控制端口改为 990。

服务端 `allowPorts` 示例：

```json
{
  "allowPorts": "21,50000-50100"
}
```

若使用隐式 FTPS，应将控制端口 990 也加入 allowPorts。公网防火墙/安全组同样需要开放对应 TCP 端口范围。
FTP 服务端应限制被动端口范围，不要把整个高位端口段无差别开放。

应用协议模板（SSH、数据库、DNS、NTP、WireGuard 等）只预设传输类型和默认端口，
Tunnel 不解析这些应用协议。DNS 的 UDP 53 与 TCP 53 是两条独立隧道；
Syslog UDP 514 与 TCP Syslog 同理。WireGuard 的 UDP 模板仅转发已有服务的报文。使用内置 VPN 时请走「让应用走代理」的设备注册流程。



---

## 五、域名路由（可选）

HTTP/HTTPS 类型不走远端端口，而是共用服务端的 80/443，按域名分流。默认关闭。

服务端 `server.json`：

```json
{
  "subDomainHost": "example.com",
  "vhostBindAddr": "127.0.0.1",
  "vhostHttpPort": 8090,
  "vhostHttpsPort": 8443
}
```

客户端隧道里二选一：

- `subDomain: "app"` → 自动拼成 `app.example.com`
- `customDomain: "app.example.com"` → 必须落在 `subDomainHost` 之下

> 强制校验域名的原因：路由表只查重、先到先得。不校验的话任意客户端都能抢注别人的域名，
> 抢到之后该域名的访客流量全部透到攻击者的内网。

HTTPS 是 TLS 透传——服务端只读取 ClientHello 里的 SNI 来选路，密文原样转发给内网服务，
**证书配置在内网服务上，不在服务端**。因此服务端不需要任何证书。

DNS 上把 `*.example.com` 解析到服务端公网 IP 即可。

---

## 六、命令行参数

所有参数**覆盖配置文件并回写**，改动会持久化到 JSON。

服务端：

```
-c <path>              配置文件路径（默认 server.json）
-gen-config            生成默认配置后退出（随机口令），已存在则不覆盖
-port <n>              客户端接入端口
-dashboard <n>         面板端口
-dashboard-user <s>    面板用户名
-dashboard-pwd <s>     面板密码
-token <s>             接入令牌
-log-level <s>         debug / info / warn / error
```

客户端：

```
-c <path>              配置文件路径（默认在当前用户数据目录）
-gen-config            生成默认配置后退出
-server <host>         服务端地址
-server-port <n>       服务端接入端口
-token <s>             接入令牌
-dashboard <n>         本地面板端口
-dashboard-user <s>    面板用户名
-dashboard-pwd <s>     面板密码
-log-level <s>         日志级别
-desktop               桌面模式：启动后自动打开面板，已有实例时只打开面板
-autostart install|uninstall   开机自启
```

客户端环境变量：

- `TUNNEL_HOME`：覆盖数据目录（配置、日志、面板端口登记文件）
- `TUNNEL_NO_BROWSER=1`：无头调试，只打印面板地址不拉浏览器

---

## 七、运维

### 升级

安排可中断服务的维护窗口。运行 WireGuard 的服务器按以下顺序操作。

1. 核对 systemd 的工作目录和配置路径，记录现用二进制版本及校验值。用 `sudo systemctl stop tunnel-server` 停服，确认进程退出。
2. 备份原二进制、`server.json` 和实际配置路径指向的文件，包括 `controlTLSCertPath`、`controlTLSKeyPath`、`wireguardPrivateKeyPath`、`wireguardStatePath`。相对路径按服务的工作目录解析。保留属主与权限，限制备份读取权限。若旧配置无持久化状态文件，先评估重新注册设备的影响。
3. 核对 `wireguardIPv4Pool`、`wireguardIPv6Pool`、`wireguardIPv4Address` 和 `wireguardIPv6Address`。分配器会保留服务端网关，排除适用的 IPv4 网络地址和广播地址。已启用 WireGuard 时，如果未撤销设备地址重复、超出相应地址池或占用了网关、保留地址，服务端会在修改内核网卡前拒绝启动。请依据日志中的设备 ID 和地址检查备份与配置，修正错误配置或安排地址迁移。不要删除状态文件或随意替换密钥。
4. 同时备份 `/etc/systemd/system/tunnel-server.service` 和已有的覆盖配置。使用内置安装时，在 `/opt/tunnel` 之外运行新版本的 `install`。以下示例使用 Linux amd64 服务端。直接登录 root 安装时可去掉 `sudo`，服务会以 root 运行。

```bash
chmod +x ./tunnel-server-linux-amd64
sudo ./tunnel-server-linux-amd64 install
systemctl show tunnel-server -p User -p Group -p AmbientCapabilities -p CapabilityBoundingSet
sudo systemctl start tunnel-server
sudo systemctl status tunnel-server --no-pager
```

旧版未修改的标准单元会更新为安装账号和新的网络权限。切换账号时只迁移 `/opt/tunnel` 目录本身及其中已有的 `server.json`、`control-cert.pem`、`control-key.pem`、`wireguard-state.json`、`server.json.wireguard.key` 和 `server.json.wireguard-state.json` 的属主及主组。不会改写文件内容，也不会递归修改其他文件。发现链接或不符合预期的属主时请先核对实际存储位置。自定义路径的证书、密钥及设备状态文件应在启动前确认新账号可以访问。

管理员手动修改过的单元或已有本地覆盖配置时，安装程序仅替换程序，保留服务账号和目录属主。请核对 `ExecStart` 和[服务权限](#读取-iptables-失败)。回退时需同时恢复备份的单元、程序及原属主，执行 `sudo systemctl daemon-reload` 再启动。

确认设备状态、双方近期握手、代理出口、DNS 和服务分享可用。自动分配的分享端口可能改变。若启动失败，停止服务，保留故障现场并核对日志。回退前检查升级后新增的撤销、密钥轮换或注册，避免恢复旧状态重新授权已撤销设备。

客户端先断开 VPN，确认系统代理已恢复并退出进程，保留数据目录再替换完整客户端包。Windows 保留同一账户和全局模式所需的配套 Wintun。Linux 仅在原部署依赖文件能力时重新执行安装脚本。重连时使用已有设备身份。

#### 升级后提示控制连接 TLS 指纹不匹配

先核对控制地址和端口。若未计划更换证书，检查服务端的工作目录、原证书和私钥路径，确认管理面板和客户端连接的是同一台服务器。不要直接接受报错端口提供的证书。

确认管理员已换证后，在可信服务端面板打开「服务端配置 → 客户端接入 → 查看连接指纹」。已注册设备在本机「客户端配置」中仅修改「控制连接 TLS 指纹」，点击「保存并重连」，核对新旧指纹后确认。客户端会先验证同一地址的证书，失败时保留原配置。成功后保留设备身份和映射，绑定旧指纹的 MCP 授权需重新确认。尚未注册完成的设备请取消旧注册，使用新邀请码。

如果随后显示 `invalid wireguard device credential`，请在服务端核对设备列表、设备认证审计和 `wireguardStatePath`。更新 TLS 指纹无法恢复丢失的设备记录。排查期间请保留原客户端密钥和设备凭据。

### 面板改配置

面板里改的 `bindPort` / `dashboardPort` **需要重启进程才生效**（保存时会返回
`needRestart: true` 提示）。其余字段（令牌、日志级别、allowPorts 等）保存即热生效。

### 查看状态

- 面板「客户端」页：在线客户端列表、来源 IP、运行时长、隧道数，可踢下线
- 面板「隧道」页：每条隧道的连接数、上下行流量、远端地址
- 面板「日志」页：最近日志（内存环形缓冲）
- `journalctl -u tunnel-server -f`：服务端完整日志

### 密钥轮换

改 `token` 后，所有客户端要同步更新才能接入。改 `dashboardPwd` 会让已登录的
面板会话在 12 小时后失效。两个值都可以在面板里改，或改 JSON 后重启。

---

## 八、排障

| 现象 | 排查方向 |
| --- | --- |
| 客户端一直「重连中」 | 服务端 7000 是否放行；令牌是否一致（服务端日志有「令牌校验失败 from ...」） |
| 隧道在线但访客连不上 | 远端端口是否在防火墙放行；`remotePort` 是否在 `allowPorts` 范围内 |
| 建隧道报「端口不在允许范围」 | 调整 `allowPorts`，或把 `remotePort` 设 0 让服务端自动分配 |
| 建隧道报「已被其他客户端占用」 | 远端端口被别的客户端占着，换端口或让对方先断 |
| 域名路由 404 | `vhostHttpPort`/`vhostHttpsPort` 是否为 0；DNS 是否解析到服务端；`customDomain` 是否在 `subDomainHost` 之下 |
| 服务端日志「HTTP 域名路由 :80 监听失败」 | 端口被占用（同机 nginx？）或没做 `setcap`。隧道功能不受影响 |
| 双击 exe 没反应 | 桌面产物应为桌面模式。手工 `go build` 的 exe 不带注入值，属正常；传 `-desktop` 即可 |
| 面板打不开 | 桌面模式看数据目录的 `.panel` 文件里登记的实际端口（端口被占会自动往后找 20 个） |
| 客户端连不上内网服务 | `localIp`/`localPort` 是否正确；内网服务是否只监听了 `127.0.0.1` 而客户端在别的机器上 |

日志级别调成 `debug` 能看到更多细节，但服务端与客户端共用同一份 `log.SetLevel`（全局），
生产环境别长期开着。
