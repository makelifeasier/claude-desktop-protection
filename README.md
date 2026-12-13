# Claude Desktop Protection

官方永久免费。允许依照 GPLv3 收费再分发，第三方收费不代表官方。另一个独立项目见 [mihomo-kill-switch-windows](https://github.com/makelifeasier/mihomo-kill-switch-windows)。

[下载安装包 v1.0.0](https://github.com/makelifeasier/claude-desktop-protection/releases/download/v1.0.0/Claude-Desktop-Protection-v1.0.0-win-x64-Setup.exe) · [校验值和源码](https://github.com/makelifeasier/claude-desktop-protection/releases/tag/v1.0.0) · [Code signing policy](SIGNING.md) · [GPLv3](LICENSE)

Windows 11 x64 正式版 **v1.0.0**，未签名。用于限制 Claude Desktop、相关辅助进程和可选专用浏览器的网络路径。项目可以单独使用。安装、迁移和卸载均独立于 Clash Kill Switch。

## 先选择需要的功能

| 需求 | 准备工作 |
| --- | --- |
| 只保护桌面版 | 安装当前用户的 Claude Desktop MSIX，准备 ClaudeCage、专用 Mihomo、Node.js 和可核验的代理出口。 |
| 同时保护网页 | 在专项面板中使用受支持的 Mozilla 企业版 MSI 加装专用 Firefox。个人 Firefox 不受管理。网页关联需用户在 Windows 默认应用中另行选择。 |
| 与整机网络保护联动 | 另装 Clash Kill Switch（[下载 v1.3.0](https://github.com/makelifeasier/mihomo-kill-switch-windows/releases/tag/v1.3.0)，联动测试使用 v1.3.0-rc.5），确认受管 Global 或 Rule 已就绪。若在 Clash 中启用严格出口，还须核验通过。联动默认关闭。 |

开启联动后，切换 Global / Rule 时若网络保护暂未就绪，运行中的中继会断开连接并等待。恢复后自动重新核验，核验通过才允许重新连接。手动停止中继会取消等待，不会自动打开 Claude 或 Firefox。

安装包不含上述第三方软件、订阅、登录信息、配置文件或浏览器资料。换电脑需重新选择该设备上的程序、线路和账户。

## 首次使用

1. 对照校验文件核对安装器。在日常使用的 Windows 账户中运行，经系统确认后安装。刚安装时没有启用网络保护。
2. 打开配置向导，确认识别出的应用路径。为本项目选择专用端口，填入预期出口 IP 或国家和地区代码。只填地区时，无法区分同地区的其他 IP。
3. 完全退出 Claude、专用 Firefox 和相关辅助进程，再启用保护。启用过程中已有连接可能继续传输。等面板确认规则、监听和出口都就绪后，使用专项启动入口打开应用。
4. 如果旧版 NativeClaudeGuard 仍在工作，先保留原安装和配置，按[迁移步骤](docs/runtime.md)交接。普通安装不会自动停用旧保护。

检查不通过时先查看面板的具体原因。出口核验是周期性的，线路改变与检测之间存在时间窗口。重启后持久规则可以继续阻断，需重新启动中继并通过检查才能恢复。移除规则会恢复相应应用的原有联网能力。

- [安装、修复、回退和卸载](docs/setup.md)
- [核验频率、恢复条件、旧版交接和故障处理](docs/runtime.md)

## 构建与测试

在仓库根目录使用 64 位 Windows PowerShell 5.1，准备 .NET Framework 4.x 编译器和支持 `node --test` 的 Node.js。输出路径须为新目录。

```powershell
$out = Join-Path $env:TEMP ("cdp-check-" + [guid]::NewGuid().ToString("N"))
.\tests\Verify-Offline.ps1 -OutputDirectory $out
Get-FileHash "$out\*-Setup.exe" -Algorithm SHA256
```

离线套件在临时目录编译并检查安装、运行时、专用浏览器、链接分派和中继。它不会启用本机保护。真实安装测试仅适用于可还原的隔离 Windows 客机，详见安装文档。

## 代码来源

本地工程源于 NativeClaudeGuard。网页分派和注册逻辑改编自 [Mihomo Kill Switch for Windows](https://github.com/makelifeasier/mihomo-kill-switch-windows) 的 dispatcher 组件，其 GPL v3 文本保存在 [licenses](licenses/dispatcher-GPL-3.0.txt)。本目录未包含第三方浏览器或代理二进制文件。
