# 手机安全情报平台 · Mobile Security Brief

Windows x64 桌面应用，汇总 Android、iOS 等移动平台的公开安全公告、新闻与研究，跟踪漏洞更新和 AI 相关研究线索。当前版本为 0.1.0，处于本机试用阶段。

## 下载与启动

**首次使用推荐下载安装包。** 两个文件任选一个即可，无需安装开发工具、Codex 或其他 AI Agent。查看资讯和生成每日简报无需 API Key。

| 文件 | 大小 | 使用方法 |
| --- | ---: | --- |
| [Mobile Security Brief_0.1.0_x64-setup.exe](release/Mobile%20Security%20Brief_0.1.0_x64-setup.exe) | 3.11 MiB | 双击安装，完成后从 Windows 开始菜单打开 **Mobile Security Brief**。如果缺少 WebView2，安装程序需要联网下载运行时。 |
| [mobile-brief.exe](release/mobile-brief.exe) | 11.75 MiB | 已有 WebView2 运行时的电脑可直接运行。先保存到固定目录再双击，开启登录自启后请保留文件位置。 |

在 GitHub 点击上表文件名，再点击文件页右上方的 **Download raw file** 下载。已克隆仓库的用户可直接打开 `SecurityVisualizationPlatform\release\` 目录。安装版的默认程序路径为 `%LOCALAPPDATA%\Mobile Security Brief\mobile-brief.exe`。

两个文件均未签名，Windows 可能显示未知发布者提示。请确认下载来源，必要时对照下方校验值。

<details>
<summary>查看 0.1.0 版 SHA-256 校验值</summary>

在下载目录打开 PowerShell，对下载的文件执行对应命令。

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath '.\Mobile Security Brief_0.1.0_x64-setup.exe'
Get-FileHash -Algorithm SHA256 -LiteralPath '.\mobile-brief.exe'
```

- 安装包 `3FE4B2C49991BF422EC05C37ABD36CDF0E0C35DFBAAED47ECE724EA988D3EEEA`
- 运行程序 `87F1365C6B985EDF51CF0F4BDD461CFEEAF511F28A74282820CB8479D7581A47`

</details>

## 首次使用

1. 联网打开应用，在「来源状态」查看首次同步结果。回到「情报概览」点击事件查看详情和原文。右上角可手动刷新，按 `Ctrl + K` 搜索。
2. 默认每 15 分钟检查新闻，每小时检查厂商目录和 CISA KEV。想在北京时间 09:00 收到每日简报，可在「设置」中开启登录自启和系统通知。首次启动若已过当天 09:00，第一期简报将于次日生成。
3. 关闭窗口后应用继续在系统托盘运行。再次打开程序会唤回窗口，右键托盘图标选择「退出」可停止采集。电脑关机、休眠或程序退出时无法准时通知，恢复运行后会补采。

安装版和直接运行版在同一 Windows 用户下共用本地数据，资讯和收藏保存在 `%LOCALAPPDATA%\com.mobilebrief.desktop\brief.sqlite3`。单独复制程序到另一台电脑不会带走这些数据或 API Key。

![手机安全情报平台概览](Docs_md/手机安全情报平台_本机实况.png)

## 可选的 AI 解读

在「设置 → AI 服务」填写兼容 Chat Completions 的 HTTPS Base URL、模型名和自己的 API Key。测试连接后，选择允许向服务商发送标题和必要短摘录的来源。调用可能产生费用。密钥保存在当前用户的 Windows 凭据管理器中，每台设备单独配置。

## 从源码启动

以下步骤仅供开发者使用。请先安装 Node.js（本机验证版本为 22.16.0）、Rust 稳定版 MSVC 工具链、Visual Studio C++ 构建工具、Windows SDK 和 WebView2 运行时。

从仓库根目录打开 PowerShell。如果已运行安装版，先从托盘退出，再执行以下命令。

```powershell
Set-Location .\SecurityVisualizationPlatform
npm ci
npm run dev
```

## 检查与打包

在 `SecurityVisualizationPlatform` 目录执行以下命令，依次检查并构建前端、运行 Rust 测试、生成 Windows 安装包。

```powershell
npm run build
npm test
npm run desktop
```

安装包生成在 `src-tauri/target/release/bundle/nsis/`，独立运行程序生成在 `src-tauri/target/release/mobile-brief.exe`。构建不会自动更新仓库中的 `release/` 目录。

## 文档

- [使用说明与本机验证记录](Docs_md/本机使用与验证.md)
- [产品需求与技术方案](Docs_md/手机安全情报平台_产品需求与技术方案.md)
- [交互版技术方案，下载后用浏览器打开](Docs_md/手机安全情报平台_产品需求与技术方案.html)
