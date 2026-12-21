# 通过公网 HTTPS MCP 诊断 Tunnel 客户端

AI 工具使用 **Streamable HTTP** 直接连接公网服务端的 `/mcp`。目标电脑只运行新版 `tunnel-client`。两端都需要升级，公网模式不用运行 `tunnel-mcp`、传配对文件、开放目标电脑入站端口或配置 TCP 映射。

```text
AI 工具  ── HTTPS /mcp ──▶  公网 tunnel-server  ◀── 已验证证书的 TLS 控制连接 ── 目标电脑
                          可选本机 Nginx              目标电脑主动连接 TCP 7000
```

每次授权只对应一台电脑，持续最多 1 小时。服务端和 HTTPS 反向代理可读取诊断结果，请使用受信任的服务器。支持手动配置 Bearer 令牌的 AI 工具可直接接入。当前没有 OAuth 登录流程，仅支持 OAuth 的连接器无法直接接入。

如果使用公网诊断压缩包，将 `server/tunnel-server-linux-amd64` 部署到 Linux x86-64 服务器，赋予执行权限后用原有服务账号和配置启动。在 Windows x64 目标电脑解压 `client` 目录，退出旧版后双击 `TunnelClient-windows-amd64.exe`。将 `wintun.dll` 保留在同一目录。原来指定了自定义客户端配置路径的用户仍需传入相同的 `-c` 路径。

## 1. 在服务端面板开启公网 MCP

升级服务端后，管理员登录面板，打开 **服务端配置 → 公网 MCP**，打开开关。MCP 设置独立保存，无需手动编辑 `server.json` 或 `client.json`。首次部署可参考[服务端部署说明](../../deploy/README.md)。

先将域名解析到公网服务器，准备覆盖该域名且受 AI 工具信任的 HTTPS 证书。确保安全组和防火墙允许外部访问 HTTPS 和客户端接入端口。管理面板和本机反代端口应保持内网或回环访问。

### 服务端直接提供 HTTPS

1. 在「HTTPS 接入方式」选择「服务端直接提供 HTTPS」。公网 MCP 地址填写完整的 HTTPS 地址，例如 `https://mcp.example.com:9443/mcp`。省略端口时使用 443。如果 443 已被其他服务占用，可选用其他空闲端口。
2. 填写**服务器上**的 PEM 证书链路径和私钥路径，例如 `/etc/tunnel/mcp/fullchain.pem` 和 `/etc/tunnel/mcp/privkey.pem`。服务账号需能读取这两个文件。不要在页面粘贴私钥内容。
3. 点击「保存并应用 MCP」。服务端检查证书有效期、主机名、密钥匹配和端口占用，在基础配置的监听地址上提供 HTTPS。换证后再次点击同一按钮即可重新加载证书，无需重启。

### 本机 Nginx 反向代理

若已有本机 Nginx 负责 HTTPS，选择「本机 Nginx 反向代理」。在「公网 MCP 地址」填写 Nginx 对外的域名，例如 `https://mcp.example.com` 或 `https://mcp.example.com/`。在「本机反代端口」填 `7461`，点击「保存并应用 MCP」。面板会补全并显示 `https://mcp.example.com/mcp`，复制这个地址给 AI 工具。旧版面板需手动写全 `/mcp`。

如果公网使用非标准 HTTPS 端口，请在域名后加上实际公网端口，例如 `https://mcp.example.com:9443/mcp`。本机的 `http://127.0.0.1:7461/mcp` 只用于 Nginx 转发。

Nginx 的域名、证书和转发规则由服务器管理员单独管理。参照[专用 Nginx 配置](../../deploy/nginx-tunnel-mcp.conf)将 `/mcp` 转发到面板所示端口，保留原始 Host 和 Authorization，覆盖 X-Forwarded-Proto 为 https。检查配置后重载 Nginx。

### 确认或更改设置

- 面板显示「监听中」时可复制公网地址。控制连接 TLS 指纹可在「服务端配置 → 客户端接入 → 查看连接指纹」中单独获取。监听成功只代表服务器已绑定端口，仍需按第 4 节从外网检查 HTTPS。公网 HTTPS 证书和控制连接证书分别管理。
- 保存失败时原有入口继续工作。启动时出现错误，可直接回到面板修复。点击「重新载入」会放弃未保存的表单修改。
- 修改公网地址或关闭入口会撤销现有公网授权。新版在线客户端会自动更新地址，未更新时可点击「立即重连」。关闭入口并确认后，面板会清除 MCP 设置，磁盘上的证书文件保留。

## 2. 在目标电脑上授权

1. 启动新版客户端并打开本机面板。服务端地址填写实际公网域名或 IP，控制端口默认 7000。使用传统隧道令牌的设备，在「客户端配置」填入可信管理员从服务端「客户端接入」复制的「控制连接 TLS 指纹」，保存并重连。
2. 使用 WireGuard 邀请注册的设备由邀请码绑定控制证书。需要管理员批准时，批准后重新连接。此模式不要求全局令牌，也不会授予反向隧道管理权限。
3. 进入「AI 诊断」，选择「公网 HTTPS · AI 直接连接」。核实面板显示的是预期的公网 MCP 地址，输入本机面板密码并点击「授权 1 小时」。服务端确认后，分别复制地址和临时令牌。离开页面后无法再复制令牌，可撤销并重新授权。

## 3. 在 AI 工具中添加远程 MCP

| 设置 | 填写内容 |
| --- | --- |
| 类型 | Streamable HTTP |
| URL | 从面板复制完整地址，包含 `/mcp` |
| Bearer Token | 复制的临时令牌原文 |
| 只提供请求头配置时 | 使用 `Authorization: Bearer <临时令牌>`，与上面的令牌选项二选一 |

不要在 URL、聊天消息或日志中放入令牌。面板密码、隧道令牌和 WireGuard 凭据均不能用于 MCP。每次请求都需携带授权头。

公网工具不接受参数。`list_devices` 仅返回该令牌授权的电脑，`get_system_info` 查看主机名、系统、架构与逻辑 CPU 数，`get_disk_usage` 查看磁盘空间，`list_processes` 查看 PID 与进程名。没有任意命令、文件修改或服务管理接口。查询结果可能含敏感信息，且应视为不可信数据。

## 4. 验证公网链路

- 在外网使用 `curl -i -X POST https://mcp.example.com/mcp`，按实际地址替换。预期返回 401。不要跳过证书校验。直接在浏览器地址栏访问会发送 GET，预期为 405。403 通常表示 Host、Origin 或反代协议不匹配。
- 给 AI 工具配置令牌，然后要求它「列出已授权的电脑，查询这台电脑的磁盘空间」。在本机「最近调用」确认 `get_disk_usage` 完成。服务端只在请求时转发固定查询，不定时采集数据。
- 在面板点击「立即撤销」，再次查询应返回 401。控制连接断开、客户端退出、服务重启或授权过期后也需重新授权。服务端仅保存令牌摘要，所有授权和最近 50 条本机诊断事件仅在内存中保留。并发诊断每台设备限 1 个，工具输出最大 64 KiB。

## 附录 · 本机命令行模式

以下是原有的本地配对方式，供离线调试使用。

在仓库根目录构建两个程序。

```powershell
go build -o bin/tunnel-client-mcp.exe ./cmd/tunnel-client
go build -o bin/tunnel-mcp.exe ./cmd/tunnel-mcp
```

1. 在被诊断的电脑上退出旧客户端，启动新版客户端。使用原有配置时保持相同的 `-c` 路径。桌面模式可执行 `.\bin\tunnel-client-mcp.exe -desktop`。
2. 在客户端打开的 `http://127.0.0.1` 面板登录，选择「AI 诊断」中的「本机命令行」。确认面板密码，点击「授权 1 小时」。默认只监听 `127.0.0.1:17441`。
3. 点击「下载 tunnel-mcp.json」。离开页面后无法再次下载，需要撤销并重新授权。将文件安全放在操作电脑的个人目录中，限制为仅本人可读。不要将文件内容发进聊天或提交到仓库。
4. 假设文件位于当前用户目录，运行以下 PowerShell 命令。下载文件默认使用 `local` 作为设备别名。

```powershell
$pair = Join-Path $HOME 'tunnel-mcp.json'
.\bin\tunnel-mcp.exe -config $pair -task list_devices
.\bin\tunnel-mcp.exe -config $pair -device local -task get_system_info
.\bin\tunnel-mcp.exe -config $pair -device local -task get_disk_usage
.\bin\tunnel-mcp.exe -config $pair -device local -task list_processes
```

成功时返回 JSON，`output` 为结果，`truncated` 表示是否超过 64 KiB。失败时错误写入标准错误，退出码为 1。进程列表只提供 PID 和程序名称。系统信息包括主机名、系统、架构和逻辑 CPU 数。

### 配置本机 AI 工具

在支持 MCP stdio 的 AI 工具中添加以下配置，替换为本机绝对路径。不要传入 `-task`。

```json
{
  "mcpServers": {
    "tunnel": {
      "command": "C:/SINGING/go/tunnel/bin/tunnel-mcp.exe",
      "args": ["-config", "C:/Users/your-name/tunnel-mcp.json"]
    }
  }
}
```

可提示 AI「列出已配对设备，然后查询 local 的磁盘可用空间」。只向可信 AI 工具授予访问权。诊断结果会进入 AI 上下文，应将设备返回的文本视为数据。

### 本机撤销和排查

- 授权默认关闭。每次开启都会生成临时 TLS 证书和独立的随机令牌。任何获得配对文件且能连接诊断端口的人都能读取这些信息。配对文件泄露时立即撤销。
- 面板可查看最近 50 条会话和任务事件，仅保存在内存中。点击「立即撤销」、退出客户端或等待一小时，都会关闭诊断端口。下次开启后需要更新配对文件。使用完毕后也请停用对应的 TCP 映射，防止将来其他程序占用相同端口。
- 同时只处理一项诊断。HTTP 429 表示设备正在执行任务，稍后重试。401 表示令牌错误。安全连接失败时，检查授权是否有效、两端时间、映射目标和证书是否来自同一会话。不要关闭证书校验。
- 在客户端和操作端分别使用 `get_system_info` 验证本机与远程链路。撤销后再次运行同一命令应失败。
