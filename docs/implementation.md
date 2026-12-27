# AI 协作实现与二次开发

项目从 [原始需求](requirements.md) 出发，先比较开源候选，随后用目标机原型验证 Windows 防火墙和网络事件采集。项目所有者选择产品行为和验收时机。AI 协助整理需求、比较方案、实现、编写测试、打包及核对交付结果。本页记录决定和可复现的验证入口。

## 选型

采用 .NET Framework 4.8、WinForms、Windows 服务和 Windows 自带防火墙。代码自研，调研对象用于比较，没有引入其 GPL 源码、第三方过滤驱动或 NuGet 运行依赖。选择依据是规则要直接写到 Windows 防火墙，并能在切换、失败或卸载后核对恢复。初始适配和测试只覆盖 Windows 10 专业版 20H2 x64，内部版本 19042.508。[候选比较与管理员原型](../Evidence/选型与原型验证.md)

## 已确认的产品决定

| 场景 | 当前行为 |
| --- | --- |
| 整机模式 | 界面显示“默认允许”和“默认阻止”。前者是全新安装默认值。后者限制未单独配置的应用，包括系统组件。既有允许规则和组织策略可能改变实际结果。持久化标识沿用 `Blacklist`、`Whitelist`。 |
| 应用策略 | 当前模式可选允许联网、禁止联网或仅允许局域网。两套配置独立保存。从组里拆出的 EXE 只继承当前模式的设置，另一模式使用新条目的默认值。 |
| 共享组件 | 确定归属的 EXE 可以按应用统一管理。归属不确定、可能共享或来自更新目录的组件进入待确认列表。软件包粒度的身份和规则规划已有原型证据，真实通断还需验证。 |
| 局域网与 VPN | 局域网按直连网段处理。VPN 仅使用用户确认的网卡和内网 CIDR。默认路由经过某张 VPN 网卡本身不能证明目标属于 VPN 内网。 |
| 冲突规则 | 用户逐项授权临时禁用现有允许规则。工具记录修改对象和原值，在恢复前核对身份和内容。遇到后来发生的外部修改要报告结果。 |
| 流量列表 | 每行显示互联网实时上传、下载和窗口内累计。组行加粗并统计合计。可以确认属于 EXE 的流量显示在组件行，其余组内流量显示在“未细分流量”。局域网和无法识别的流量保留在下方详情。 |
| 安装与卸载 | 通过普通 MSI 和图形启动器分发。全新安装可以选目录，覆盖升级沿用已登记路径。卸载可选择清理并尝试恢复，或保留配置和规则。 |

## 源码入口

| 要改的内容 | 从哪里开始 |
| --- | --- |
| 分组、拆分、默认值、配置兼容 | [Core/PolicyCatalog.cs](../Core/PolicyCatalog.cs)、[Core/Storage.cs](../Core/Storage.cs) |
| 规则计划、冲突、读回与恢复 | [Windows/Firewall.cs](../Windows/Firewall.cs)、[Windows/Firewall.ps1](../Windows/Firewall.ps1)、[Windows/Recovery.ps1](../Windows/Recovery.ps1) |
| 应用和组件识别、路由、VPN | [Windows/Inventory.cs](../Windows/Inventory.cs)、[Windows/NetworkRoutes.cs](../Windows/NetworkRoutes.cs)、[Core/VpnNetwork.cs](../Core/VpnNetwork.cs) |
| 流量采集、提醒、后台通信 | [Service/MonitorService.cs](../Service/MonitorService.cs)、[Windows/NetworkTrace.cs](../Windows/NetworkTrace.cs)、[Windows/BlockedEvents.cs](../Windows/BlockedEvents.cs)、[Core/TrafficWindow.cs](../Core/TrafficWindow.cs)、[Windows/MonitorPipe.cs](../Windows/MonitorPipe.cs) |
| 桌面列表、详情和托盘 | [Desktop/MainForm.cs](../Desktop/MainForm.cs)、[Desktop/Program.cs](../Desktop/Program.cs) |
| 安装向导、系统文件夹选择、目录权限 | [Setup/InstallLauncher.cs](../Setup/InstallLauncher.cs)、[Setup/SystemFolderPicker.cs](../Setup/SystemFolderPicker.cs)、[Setup/AuthorMsi.cs](../Setup/AuthorMsi.cs)、[Setup/InstallFolderGuard.cs](../Setup/InstallFolderGuard.cs) |

## 维护约束

- 策略生效以系统读回和真实通断证据为准。配置写入成功只说明目标状态已保存。未知归属和外部策略冲突需要在界面中单独表达。
- 两种模式在存储和测试里保持独立。若改变持久化格式，需覆盖已有配置的读取和升级。
- 流量按确定的应用和组件归属计入一次。组总量包含当前可细分的流量和组内剩余流量。组件移组后，已采集的历史保留在原组。
- 安装位置由安装包登记。管理入口、卸载和验收应使用同一位置。后台以系统权限运行，安装路径必须避免普通账户替换程序或重定向目录。
- 自动回归与实际防火墙切换结合时，要明确当前修改的是测试输入还是真实系统。首次整机默认阻止由操作者在本地启动，以便中断联网后仍能恢复。

## 可复用的协作任务说明

以下简短说明可以交给新的开发者或 AI 工具，作为后续任务的上下文。

> 先读原始需求、当前版本的使用说明和验证记录。按代码入口确认行为。修改模式或规则时覆盖旧配置、组织策略冲突和回滚。修改归组或统计时验证未知归属和组总数。用 `Build.cmd` 构建并执行回归，区分隔离测试和现场验收。若真实整机网络切换尚未取得操作者确认，先验证可以安全完成的部分。

下一步可从 [根目录构建说明](../README.md#从源码构建) 和 [版本与验证记录](validation.md) 开始。
