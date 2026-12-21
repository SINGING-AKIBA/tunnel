# Tunnel

Tunnel 可以让指定的应用通过服务器上网，也可以把本机运行的服务分享给其他人。两种用途都需要一台可连接的 Tunnel 服务器。**只想打开别人分享的网页，直接使用对方发来的网址即可。**

## 第一次使用

在 Windows x64 上完整解压新版 `tunnel-windows-amd64.zip`。已有客户端正在运行时，先在面板中点击「退出客户端」。打开新版后，首页会让你选择用途。

| 想做的事 | 怎样启动 | 需要准备 | 怎样确认完成 |
| --- | --- | --- | --- |
| 让应用走代理 | 双击 `run-client-as-admin.cmd`，同意创建 VPN 网卡 | 管理员提供的服务器地址、控制端口和一次性邀请码或二维码 | VPN 完成握手，按页面提示在应用中设置代理并试用 |
| 分享本机服务 | 双击 `tunnel-client.exe` | 管理员在受信任的发布设备上配置接入令牌和连接指纹，本机已有可分享的服务 | 复制实际分配的访问地址，从另一网络核对内容 |

首次以默认桌面配置启动时，客户端打开本机面板并尝试一次性登录。出现登录页时，按页面提示查找 `dashboard-access.txt`。请把邀请码留到应用代理页使用。

- [客户端操作指南](docs/user-guide/getting-started.md)涵盖启动、设置、验证、停止和常见问题。
- [管理员部署](deploy/README.md)说明服务端安装、端口策略、域名、模板和 FTP 配置。
- [WireGuard 配置与邀请](docs/user-guide/wireguard-quick-start.md)说明设备授权、审批与平台限制。
- [AI 诊断](docs/user-guide/ai-diagnostics.md)说明如何授权和撤销有限的只读诊断。
- [现有功能与改版计划](docs/architecture/client-onboarding.md)列出功能入口、权限、验收方法和后续优先级。

## 从源码运行

使用 [go.mod](go.mod) 指定的 Go 工具链。在仓库根目录执行以下命令。

```sh
go run ./cmd/tunnel-client -desktop
go test ./...
```

新版客户端默认沿用已有配置。建议配套更新服务端，以便管理员独立查看连接指纹、客户端获取自动分配的访问地址。Windows 原生 VPN 还需完整发布包中的 Wintun 驱动。打包方式见[部署文档](deploy/README.md)。
