# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## 项目概述

自研内网穿透（反向代理）工具，frp 的简化实现。纯 Go 标准库，**无任何第三方依赖**（`go.mod` 只有 module 与 go 版本）。代码注释与日志一律中文。

## 常用命令

```bash
go build ./...                      # 仅编译检查，不产出文件（本模块有多个 main 包，go build 会丢弃结果）
go build -o bin/tunnel-server.exe ./cmd/tunnel-server   # 要产出二进制必须带 -o；bin/ 已被 git 忽略
go build -o bin/tunnel-client.exe ./cmd/tunnel-client

go test ./...                       # 全部测试（test/integration 端到端 + 桌面模式与 TLS 解析单测）
go test ./test/integration -run TestTCPTunnelEndToEnd -v    # 单个测试
go test ./cmd/tunnel-client -v      # 只跑桌面模式单测
go test ./internal/server -v        # 只跑服务端单测（畸形 ClientHello 不 panic 等）
go vet ./...

# 运行（配置文件不存在时会自动生成一份默认配置并落盘）
go run ./cmd/tunnel-server -c server.json
go run ./cmd/tunnel-client -c client.json
go run ./cmd/tunnel-server -gen-config -c server.json   # 生成默认配置后退出（随机密码/令牌）
```

命令行参数一律「覆盖配置文件并回写」，因此 `-port`/`-token` 等改动会持久化到 JSON。

单文件面板导出（把面板内联成一个零依赖 HTML）：

```bash
go run ./tools/webexport -out webexport/tunnel-console.html
node tools/webexport/verify.js webexport/tunnel-console.html   # 校验产物（语法/占位符/DOM 挂载点）
```

桌面客户端打包（纯 Go 交叉编译，在 Windows 上就能出 macOS 产物）：

```bash
go run ./tools/pack            # 产出 dist/：Windows 免安装 exe + macOS .app（arm64/amd64）
go run ./tools/pack -arch arm64 -version 1.1.0
```

## 架构

两个二进制 `cmd/tunnel-server`、`cmd/tunnel-client`，逻辑全在 `internal/`；`tools/` 下是两个辅助命令（`webexport` 导出单文件面板、`pack` 打桌面产物），不参与主流程。

### 连接模型（核心，理解这点其他都是细节）

服务端只在 `bindPort` 上开**一个**监听器（`server.acceptLoop`），首包类型决定连接身份：

- `login` → 控制连接，长期存在，注册进 `ControlHub`（`internal/server/hub.go`）；
- `newWorkConn` → 工作连接，按首包里的 reqID 投递给正在等待的 `GetWorkConn` 调用方（`pendingWork` map）。

即「控制连接 + 按需工作连接」两段式：**每条访客连接都会触发一次客户端回连**。服务端收到访客流量 → 通过控制连接发 `reqWorkConn` → 客户端拨回一条工作连接并声明 reqID → 服务端把访客连接与工作连接对拷。工作连接在 `NewWorkConn` 之后即为裸字节透传。

协议封帧见 `internal/msg/msg.go`：`[4 字节大端长度][JSON]`，单条上限 4 MiB。注意 `Message.RunID` 被复用来承载 reqID，`proxies` 字段里有一批 `预留`（Encryption/Compression/BandwidthLimit/Locations）尚未实现。

### 流量路径

- **TCP/UDP**：服务端在远端端口 `net.Listen`（`Proxy.acceptTCP`/`acceptUDP`）→ 工作连接对接客户端；客户端 `handleTCPWorkConn`/`handleUDPWorkConn` 拨内网目标。UDP 按访客地址维护会话，3 分钟空闲回收。
- **HTTP/HTTPS 域名路由**：`vhostHTTPPort`/`vhostHTTPSPort` 上 peek（HTTP 读 Host 头；HTTPS 解析 TLS ClientHello 的 SNI），再按域名查路由表转发。**HTTPS 是 TLS 透传，服务端不终止 TLS**。peek 多读的字节必须经 `bufferedConn` 归还，否则丢数据。

### 状态与热更新

- `internal/config` 的泛型 `Store[T]`：读写锁 + 原子落盘（临时文件 + rename）。服务端/客户端所有运行参数都从这里读，面板改配置即热更新。
- **面板保存隧道后走 `client.Reload()`**：直接关闭控制连接以触发主循环重连并重新上报全部隧道。`internal/client/client.go` 的 `Run()` 负责指数退避重连（2s→30s + 抖动）。
- 客户端身份：`Client.instanceID`（进程内唯一）随登录包上报，`Control.fingerprint()` = `hostname@ip#instanceID`，用于「同主机多客户端进程」与「同一客户端重连」的区分——**去掉 instanceID 会导致同机多客户端互踢循环**。
- 隧道运行态：服务端 `Control.proxies`、客户端 `Client.proxies`（`ProxyStatus`），流量统计用 `atomic.Uint64` 计数。

### Web 面板

`internal/server/dashboard.go` 与 `internal/client/dashboard.go` 各自用 `//go:embed all:web` 内嵌静态资源，Cookie 会话（`tunnel_srv_sess` / `tunnel_cli_sess`，12 小时），密码用 `subtle.ConstantTimeCompare` 比对。均为纯 stdlib `http.ServeMux` + `net/http`，前端是手写 JS（无框架、无构建步骤）。

前端资源存在多份副本，改动时注意同步：`aurora.css`/`aurora.js` 在 `internal/server/web` 与 `internal/client/web` 内容相同；`index.html`/`login.html`/`app.js` 两端各自不同；`webexport/app.js` 与 `webexport/template.html` 是导出单文件用的独立副本（通过 `/*__APP_JS__*/` 等占位符内联）。

### 桌面模式（`-desktop`）

桌面客户端 = 后台常驻 + 内嵌 Web 面板 + 系统默认浏览器，**不用 cgo、不用第三方依赖**。原因是 macOS 的原生窗口与托盘都要 cgo（必须在 Mac 上构建），纯 Go 的 WebView2 绑定又只支持 Windows，所以走「浏览器当 UI」才能一条命令交叉编译出两端产物。详见 `cmd/tunnel-client/desktop.go` 顶部注释。

- `-autostart install|uninstall` 注册开机自启（Windows 写 HKCU Run 键，macOS 写 LaunchAgent）。
- **打包产物必须默认进桌面模式**：`main.defaultDesktop` 由 [tools/pack](tools/pack/main.go) 用 `-ldflags "-X main.defaultDesktop=true"` 注入，决定了 `-desktop` 的出厂默认值。桌面产物是 `-H=windowsgui` 构建的，没有控制台窗口，双击若走非桌面分支就是静默跑在后台——既无窗口也无提示，表现为「点了没反应」。自己手工 `go build` 出的 exe 不带这个注入值，属于正常行为；需要关掉时传 `-desktop=false`。
- 单实例：面板实际端口记在数据目录的 `.panel` 文件里，配合无需登录的 `/api/ping` 判断「已有实例」还是「端口被别的软件占用」。桌面模式下端口被占会自动往后找 20 个，非桌面模式保持原行为（只报错）。
- 数据目录：Windows 是 exe 旁边（绿色版），macOS 是 `~/Library/Application Support/TunnelClient`（`.app` 包内不可写）；`TUNNEL_HOME` 可覆盖。
- 面板侧栏的「退出客户端」=`POST /api/quit`，桌面模式没有控制台窗口也没有托盘，这是唯一退出入口。
- 无头调试用 `TUNNEL_NO_BROWSER=1`，只打印面板地址不拉浏览器。
- macOS 分发需 Apple 签名 + notarization，否则 Gatekeeper 会拦；从 Windows 传输 `.app` 用 zip/tar（`Compress-Archive` 会丢可执行权限）。

### 端口管理

`server.reservePort`/`releasePort`（`internal/server/server.go`）：`allowPorts`（如 `"2000-3000,4000"`）限制可用远端端口；TCP 与 UDP 使用独立的端口占用空间，因此可分别映射相同数字端口。 `remotePort=0` 时在允许范围内自动分配，并按服务端 `BindAddr` 与传输协议临时监听探测可用性；静态端口由隧道创建时的实际监听校验。域名路由表 `vhostHTTPmap`/`vhostHTTPSmap` 同样做冲突检测。

### 服务端的安全默认值（改动前必读）

服务端是直接暴露在公网上的，默认值刻意收紧过，别把它们改回去：

- **`Token` 与 `DashboardPwd` 默认留空**，由 [cmd/tunnel-server](cmd/tunnel-server/main.go) 在启动时随机生成并落盘。原因：`handleLogin` 的令牌校验有 `cfg.Token != ""` 前置条件，空 token 会把校验**整个短路**，服务端沦为任何人可用的开放端口转发器；而写死 `admin/admin` 的面板等于公网管理后台。已有配置里的非空值不会被覆盖。
- **`DashboardAddr` 默认 `127.0.0.1`**，与 `BindAddr` 解耦。面板曾经复用 `BindAddr`（`0.0.0.0`）却把日志写成 `127.0.0.1`，把最危险的暴露面伪装成安全的。
- **`vhostHttpPort`/`vhostHttpsPort` 默认 0（不启用）**，`AllowPorts` 默认 `10000-60000`。
- 面板 `http.Server` 必须带 `ReadHeaderTimeout` 等超时，`/api/login`、`/api/config` 必须套 `http.MaxBytesReader`，登录失败按来源 IP 退避封禁，`/api/kick` 只收 POST。
- 公网入口的解析与转发都要有兜底：`handleNewConn` 与各连接 goroutine 用 `guardConn` 兜 panic（`extractSNI` 曾能被一条 44 字节畸形 ClientHello 越界打死整个进程），首包用 `msg.ReadMsgLimit` 限长（鉴权前不能按 4 MiB 预分配），TCP 转发有空闲超时与并发上限，UDP 会话有上限且 `GetWorkConn` 不在锁内调用。

## 约定

- 端到端测试都在 `test/integration`：真实起服务端 + 客户端 + 内网回显服务，走真实 TCP 端口。辅助函数 `newSrvStore`/`newCliStore` 用 `t.TempDir()` 隔离配置，`freePort`/`waitListen`/`waitStatus`/`waitProxyOnline` 处理端口与异步就绪。
- `cmd/tunnel-client/desktop_test.go` 是桌面模式的单元测试（单实例识别、端口冲突选路、plist 转义），不依赖真实网络与浏览器。
- `internal/server/proxy_test.go` 覆盖公网可达的畸形输入（ClientHello 越界、panic 兜底）。
- 日志用 `internal/log` 的 `Infof/Warnf/...`，会自动写入环形缓冲供面板 `/api/logs` 展示。`log.SetLevel` 是**全局**的，服务端与客户端共用同一包。
- `logLevel: "error"`（测试里）用于静音测试输出。