# 手机安全情报平台 · Mobile Security Brief

Windows x64 桌面应用，汇总 Android、iOS 等移动平台的公开安全公告、新闻与研究，跟踪漏洞更新和 AI 相关研究线索。当前版本为 0.1.0，处于本机试用阶段。

![手机安全情报平台概览](Docs_md/手机安全情报平台_本机实况.png)

## 运行方式

采集、去重、分类和每日简报由本机程序完成，无需安装 Codex 或其他 AI Agent，也无需 API Key。Rust 后台定时访问公开来源，将结果保存在本机 SQLite 数据库中。默认每 15 分钟检查新闻，每小时检查厂商目录和 CISA KEV。可在「来源状态」查看每个来源的同步结果。

每日简报按北京时间 09:00 生成。关闭窗口后程序留在系统托盘，彻底退出后停止采集。电脑休眠或关机时无法准时通知，恢复运行后会补采。可在「设置」开启登录自启和系统通知。

## 从源码启动

本目录提供源码。请先安装 Node.js（本机验证版本为 22.16.0）、Rust 稳定版 MSVC 工具链、Visual Studio C++ 构建工具、Windows SDK 和 WebView2 运行时。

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

安装包生成在 `src-tauri/target/release/bundle/nsis/`。普通用户只需运行生成的 `*-setup.exe`，无需安装开发工具。

## 可选的 AI 解读

在「设置 → AI 服务」填写兼容 Chat Completions 的 HTTPS Base URL、模型名和自己的 API Key。测试连接后，选择允许向服务商发送标题和必要短摘录的来源。调用可能产生费用。密钥保存在当前用户的 Windows 凭据管理器中，每台设备单独配置。

## 文档

- [使用说明与本机验证记录](Docs_md/本机使用与验证.md)
- [产品需求与技术方案](Docs_md/手机安全情报平台_产品需求与技术方案.md)
- [交互版技术方案，下载后用浏览器打开](Docs_md/手机安全情报平台_产品需求与技术方案.html)
