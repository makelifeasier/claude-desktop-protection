# Claude Desktop Protection v1.0.8 运行时

## 安装与首次启用

面向 Windows 11 x64。安装器把程序放入系统 Program Files 下的 ClaudeDesktopProtection 目录，把机器配置 config.json 和规则清单 protection.json 保存在 ProgramData 下同名目录。面板、Claude、ClaudeCage、Node 和 Firefox 以配置中 OwnerSid 对应的普通账户运行。仅在用户确认后，启用、修复、旧规则交接和移除规则会请求管理员权限。Cowork 系统服务如需停止，Windows 也可能请求管理员确认。

1. 在面板打开配置向导，定位 Claude Desktop 的 MSIX 包、cage.exe、专用 mihomo.exe 和 node.exe。必须另行准备有权使用的代理线路。不要把共享代理服务的端口填为本项目专用端口。
2. **专用 Firefox 可选。** 仅使用 Claude 桌面版、Cowork 限制和辅助程序保护时可以跳过。若要使用专用浏览器或托盘的网页关联功能，请通过向导安装独立的 Mozilla Firefox。运行时检查安装器的归属标记和 Mozilla 签名，专用副本固定在安装目录的 Browser 子目录。首次启动使用当前用户 LocalAppData 下 ClaudeDesktopProtection 的 FirefoxProfile，保留同一账户的普通浏览器资料。
3. 设置预期国家或地区代码、出口 IP 列表，或同时设置两者。两者都有值时必须同时符合。国家或地区单独匹配的范围较宽，不能确认某个具体 IP、运营商或住宅属性。预期地址只接受标准格式。线路名可留空，让第一次启用绑定当前配置，或指定首跳和出口名称，以斜杠分隔。
4. 退出 Claude、已安装的专用 Firefox 和受管辅助程序，点击启用。安装器本身不会启用规则。运行时先检查应用是否已关闭、代理归属和旧规则，再在 WFP 事务中安装保护，写入适用的浏览器策略并启动普通用户中继。
5. 在面板就绪后打开 Claude 或专用 Firefox。重新登录或重启后，既有持久规则仍保留。需要重新启动中继并通过新核验才会放行。已运行的 Claude 主进程会使普通安全启动失败。只有经校验的 claude:// 回调允许交给确实使用当前中继的已有进程。

## 配置和监测

配置版本为 1。机器配置字段包括 SchemaVersion、OwnerSid、CageExe、MihomoExe、NodeExe、ClaudeExe、FirefoxExe、ClashGuardExe、RelayPort、CagePort、RouteName、ExpectedExitIps、ExpectedCountry、Linked、Strict、CheckSeconds、ValidSeconds 和 RecoveryMatches。默认中继端口为 18447，Cage 端口为 17896。两者必须不同且在 1024 到 65535 之间。端口更新需先显式停用，再配置和重新启用。

FirefoxExe 始终指向专用位置。保护清单的 BrowserEnabled 记录启用时是否纳入浏览器。只有专用目录、browser.owner、before-firefox.json 及历史清单均无使用痕迹时，才可按纯桌面安装启用。启用后手工删除专用 Firefox、改动策略或破坏归属记录会使核验失败，监控程序停止中继，原有过滤规则保持不变。修复启动不会静默移除这些规则。需要增加或移除专用 Firefox 时，应先关闭受管程序，按需撤回网页关联，显式停用保护后通过安装向导维护，再重新启用。显式停用时如果原策略目录已被删除，程序会把原策略备份保存在受保护的数据目录中，文件名以 retained-firefox- 开头。

| 参数 | 默认值 | 实际行为 |
|---|---|---|
| Strict | true | 严格模式每次 CONNECT 转发前核验，并发共享在途核验，后台成功后等待 2 秒。普通模式等待两倍间隔，上限取 20 秒和有效期一半中的较小值 |
| CheckSeconds | 15 | 可设 5 至 20 秒，等待时间从上次检查结束起算 |
| ValidSeconds | 60 | 至少为间隔的两倍，最多 3600 秒。严格模式实际有效期上限 6 秒 |
| RecoveryMatches | 2 | 启动或隔离后连续通过 2 至 10 次出口核验，再等待监控进程完整复核。未就绪时每轮结束后等待 2 秒 |
| Linked | false | 开启后同时检查 Clash 模式保护的就绪状态和严格出口状态 |

中继只接收本机 IPv4 回环上的 HTTPS CONNECT，目标端口限定为 443。它只把请求交给已配置的本地 Cage 端口。Cage 认证信息由监控进程经子进程标准输入传递。运行时每次通过同一代理路径请求 Cloudflare 的 https://www.cloudflare.com/cdn-cgi/trace 并校验 TLS 主机、证书、响应结构、IP 与地区。观察站会看到代理出口地址。程序不调用 Claude 服务来验证出口。

严格模式检查截止时间为 3 秒，首次超时立即隔离并断开旧流。普通模式为 7.5 秒。出口不匹配、无效 TLS 或无效结果、明确的上游连接失败会触发隔离，销毁已跟踪的连接和待建立请求。普通模式单次检查超时立即拒绝新连接与安全启动，已有连接最多保留到上次成功验证的有效期结束。隔离中只继续独立出口检查。守护进程约每 1.3 秒检查一次规则和代理身份，约每 10 秒重新计算应用清单和依赖摘要。中继每秒检查配置文件摘要和上游进程。监控管道关闭、心跳丢失超过 15 秒、线路更改或上游进程退出时，中继退出并断开连接。故障排除后需从面板重新启动中继。以上为设计间隔，执行成本、系统休眠和调度会影响实际延迟。

启动和隔离后的恢复都需要一次新的完整复核。连续出口核验达到阈值时，中继通过子进程管道发送带序号的请求，在收到相同序号的确认前保持 Checking 并拒绝新连接。监控进程重新核验应用和依赖、WFP、桌面策略、代理监听、进程启动时间、线路摘要及已启用的联动要求。普通心跳无法确认本次请求。复核期间再次发现不匹配、探测超时或结果过期时，旧请求失效。该机制依赖监控进程的周期检查，无法消除两次检查间的时间窗口。

## 保护范围

- WFP 按 Claude 包身份和已发现的可执行文件路径保护 Claude、辅助程序、Cowork 组件、受支持的本地 CLI 及已安装的专用 Firefox。每个身份只允许连接 IPv4 回环 127.0.0.1 的中继 TCP 端口，阻断外部 IPv4、其他端口、非 TCP 和 IPv6。独立子层标识为 4c61d827-7790-4f48-92ad-6e5f840e8377。
- 额外保护本机两个端口的 IPv4 和 IPv6 监听权限，分别限定 Node 和 Cage 使用的 Mihomo 映像。读取规则时比对层、动作、过滤条件、端口和身份。映像路径不能区分同一 Node 运行的不同脚本。面板另核验中继命令行、监听地址、进程和配置摘要。对本账户恶意进程、管理员或被替换的代理核心没有完整防护保证。
- 首跳依据运行中 Mihomo 的监听进程、启动时间、配置文件、CAGE 单选规则和两段线路摘要核验。默认使用 Hysteria2 到 HTTP。已指定 TUN 网卡且单独设置 CageTcpUpstreamHash 时，专项会核对本机 CageTcpUpstream.json 的哈希，按原首跳服务器地址检查 VLESS REALITY 配置，并校验专用运行配置。校验失败会阻止启动。安装器不含此文件或节点凭据。首条规则须将 cage 用户送至 CAGE，末条必须为默认拒绝。允许其他独立认证用户按各自 IN-USER 规则指向已定义的节点，拒绝重复用户、未配对规则、通用放行和 DIRECT 回退。中继只使用 cage 的认证信息。外部 HTTPS 只能证明观察站看到的出口，无法独立证明 UDP 实际首跳、每个业务目标的出口或代理内存中的全部有效规则。
- 普通 Edge 和 Chrome 写入当前用户的 Claude 域名阻止列表，Cowork 虚拟机功能设置为禁用。专用 Firefox 锁定 HTTP 和 HTTPS 代理，禁用 WebRTC、HTTP/3、DoH 和预取。Windows 系统 DNS 服务、独立虚拟机及未列入清单的新进程没有整机覆盖保证。
- 系统托盘菜单可登记或解除 HTTP 和 HTTPS 网页分派。登记需要专用 Firefox，解除登记允许在浏览器缺失时进行。默认应用由用户在 Windows 设置中选择。专用浏览器仅接收通过检查的 HTTPS 地址。普通网页交给其他浏览器。原生 claude:// 回调由 ClaudeLink.exe 独立处理，纯桌面模式也可使用。变更前请保存任务。「一键退出全部」也会关闭当前会话的受管后台进程和专项中继，保留托盘、启动器和网络限制。重新打开应用时会先连接并核验线路。可在「更多操作」或托盘菜单中另选「退出启动器」。

## 联动接口

| 调用 | 约定 |
|---|---|
| ClaudeDesktopProtection.exe | 普通权限打开面板。关闭窗口后保留托盘 |
| ClaudeDesktopProtection.exe --integration-status | 只读，允许提升令牌。输出一行 JSON，不会启动应用、中继、代理或修改策略 |
| ClaudeDesktopProtection.exe --safe-launch | 普通权限复核状态、身份、线路和规则，要求已有中继且核验时间在 30 秒内。失败时不启动 |
| ClaudeDesktopProtection.exe --browser 或 --relay | 普通权限启动专用 Firefox 或仅启动中继，均需启用保护并通过核验 |
| Open.ps1 -App Browser -ReadLink | 读取标准输入中一行 UTF-8 编码 URL 的 Base64。只允许指定 Claude 域名及子域的 HTTPS 443，成功返回 BROWSER_READY |
| Disable.ps1 -CheckOnly | 管理员只读检查机器规则。未配置且无规则为 0，存在规则或清单为 2，其他错误为 1 |
| UserSetup.ps1 -CheckOnly | 检查执行账户的策略备份和 claude:// 回调。无关联为 0，存在为 2，其他错误为 1 |

只读 JSON 的 SchemaVersion 为整数 1，Product 为 ClaudeDesktopProtection。State 可以是 Disabled、NotRunning、Checking、Ready、Isolated、Fault 或 Unknown。另含 Version、Reason、Enabled、Ready、Linked、RelayPort、ClashCompatible、CheckedUtc、ValidUntilUtc。非就绪时 CheckedUtc 是本次状态检查的 UTC 时间。就绪时两个日期分别是实际成功核验时间和失效时间，均为 ISO 8601 UTC 并以 Z 结尾。接收端须拒绝非零退出码、未知版本、失效或矛盾的状态。不会返回实际 IP、个人路径、认证信息和用户标识。

未开启联动时允许独立使用，不需要安装 Clash。旧版 Clash 无需提供新版联动字段，检测到已管理同一包、程序或专用端口时仍会拒绝重复接管。开启联动需要 Clash Kill Switch v1.3.0-rc.3 的状态接口（已在 v1.3.0-rc.5 上验证），Clash 必须能应答状态查询，处于 Global 或 Rule 模式，ProtectionReady 为真，Held 为假，StrictExit 为布尔值，且已启用的严格策略处于 Ready。高权限查询仅可调用固定 Program Files 路径的 Clash 状态接口。缺失必要字段、查询超时或失联均拒绝联动启动。

联动中继运行期间，如果 Clash 正在切换模式、严格策略隔离或状态查询暂时失败，监控进程会先关闭中继并断开原连接。它会等待 2 秒、4 秒，之后每隔 8 秒重查一次 Clash。联动就绪后，重新检查本机规则、依赖、策略、原 Cage 进程和线路，启动全新的中继。新中继需要连续通过配置的出口核验次数和监控复核，才会放行新连接。旧连接不会续传，应用需要重新连接。

此行为只延续已启动的联动会话。不会自动打开 Claude 或 Firefox，也不会拉起新的 Cage。停止中继会取消等待。配置、规则、线路或 Cage 进程变更，以及联动程序缺失或管理冲突都会阻止恢复，请排查后手动启动。只读状态查询不会启动中继。

中继停止时面板仍检查规则、应用、桌面策略和联动。只有这些检查通过后才显示 NotRunning，提示重新启动中继。可识别的异常显示 Fault，其余无法验证的情况显示 Unknown。配置文件缺失但仍有规则清单时显示异常，避免误判为未配置。

## 修复、迁移和停用

- Claude 升级、更改依赖或配置摘要发生变化后，关闭受管程序，在面板重新启用或修复。先前已保护且仍存在的程序即使未被重新发现，也继续保留其限制。运行时拒绝在不同的线路摘要上静默恢复。需要更换线路时，显式停用并重新配置。若首次启用在备份 Firefox 策略后意外中断，重试仅复用与当前文件内容一致的备份。
- 迁移仅针对已知旧版 NativeClaudeGuard 的规则标识、路径清单和线路摘要。需退出旧中继和应用。交接时先建立新规则，保留旧限制，等待新代理通过连续检查，再请求管理员移除已识别的旧桌面规则。无论新项目是否安装 Firefox，旧版专用 Firefox 的路径规则均原样保留。中断时保留未完成标记，拒绝安全启动。不要自动删除旧安装、旧浏览器资料或未知规则。旧版与新版本地通道若使用不同端口，重叠保护会暂时阻止受管应用，验证程序仍可独立检查新线路。
- 移除旧桌面规则前重新核验受保护路径、依赖摘要、WFP、联动、代理进程及最近 30 秒内的出口记录。只交接已有新规则覆盖的路径。未被新规则接管的历史路径仍保留旧限制。若在旧规则移除后、清单提交前中断，请退出应用并重试迁移，程序会再次完整核验。普通修复不能跳过待完成的迁移。停用新规则前应确认旧规则是否仍在。已完成迁移后，恢复旧版本需要用保存的旧安装重新建立其规则。
- 即使机器配置缺失或损坏，也可从普通用户面板停止当前会话的中继。停用时管理员脚本独立读取受保护的规则清单，确认相关应用已退出且端口无监听后，移除本项目 WFP 规则。清单损坏或规则归属不明时仍会拒绝移除。停用时尝试恢复专用 Firefox 策略及本账户登记的值。已有其他软件修改的注册表值或浏览器策略予以保留，原始 Firefox 策略备份另存至受保护的数据目录。停用后受管应用可能直接联网。卸载前应在系统设置更换默认浏览器，通过托盘解除网页关联。保留个人浏览器资料。

## 离线验证

在项目根目录用 Windows PowerShell 5.1 执行。Scratch 为包含已编译主程序的独立临时目录。若仅有源码，可加 -SkipExe，跳过未安装路径下的状态进程测试。

~~~powershell
powershell.exe -NoProfile -NonInteractive -File .\tests\runtime\runtime.tests.ps1 -Scratch $Scratch
powershell.exe -NoProfile -NonInteractive -File .\tests\runtime\browser.tests.ps1 -Scratch $Scratch
node --check .\src\relay.cjs
node --test .\tests\runtime\relay.test.cjs
~~~

PowerShell 用例用临时合成配置、模拟进程及状态响应验证配置拒绝、线路结构、进程复用、链接来源、联动、时效和单行输出。浏览器专项用例将实际启用和停用脚本中的 WFP 调用替换为内存记录，验证单独桌面、辅助程序、迁移、策略更改及浏览器被删除时的处理。Node 用例以内存替身模拟套接字、证书、时钟、上游和监护管道。所有用例均不访问公网，不修改本机防火墙、浏览器或注册表。本地编译与模拟通过后仍需在隔离 Windows 和另一台设备核验真实 WFP 权限、Firefox 策略、迁移中断、重启、协议和公网对照。

### 用户策略的权限与恢复

日常面板和中继以普通账户运行。点击启用后，已确认的管理员步骤仅向配置账户已加载的注册表配置单元写入 Edge、Chrome 的专项网址列表和 Claude 的 Cowork 开关。不会放宽注册表权限。已有网址条目不重复接管。变更记录位于 ProgramData 下本项目的 owner-policies.json，停用只恢复仍匹配的记录。域策略阻止写入时，请保留网络限制并联系设备管理员。

claude:// 由普通账户登记。修复时只识别标准 Claude MSIX 启动命令，遇到第三方处理程序会停止，保留其选择。更新后需关掉 Claude 和 Cowork，在面板修复，再等到状态就绪。
