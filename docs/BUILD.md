# 在 GitHub 生成和发布插件

仓库包含直接 APK 构建脚本和 `.github/workflows/build-release.yml` 工作流。无需旁路由参与构建，也不用在 GitHub 保存路由器口令、DNS Token 或服务器证书私钥。当前输出四个 noarch APK，目标为支持 APK3 的 OpenWrt；四包中包含 Socat、简体中文、通用 HAProxy 与 H3C 证书部署插件，不生成整机固件或旧版 IPK。

## 手动构建 / 发布

1. 在本仓库 **Actions → Build and release OpenWrt plugins → Run workflow** 选择 `main`。
2. 仅构建时保留默认值。成功后在该次任务的 Artifacts 下载 `openwrt-plugins-apk`。
3. 要发布到 Releases，勾选 `publish`，填写新标签，例如 `plugins-v20261208-1`。已存在的 Release 不覆盖，更新时使用新标签。
4. 也可推送 `plugins-v*` 标签自动构建发布。PR 会构建和验证，但不会发布。

以下版本以 2026-12-11 核验到的最新稳定版为准：GitHub Actions（checkout v7.0.1、setup-node v7.2.0、setup-python v7.1.0、upload-artifact v7.0.2、download-artifact v8.0.2；均按提交 SHA 固定）、Ubuntu 26.04、Node.js 26.15.0（当前稳定 LTS，供构建脚本使用）、Python 3.15.3、pip 26.3.1、cryptography 51.0.1、Paramiko 5.1.0、Meson 1.12.1、Ninja 1.13.2 和 apk-tools 3.0.12。GitHub 的 JavaScript Actions 按其官方 action.yml 声明使用受支持的 Node 24 action runtime；这是 Actions 内部运行时，与 workflow 安装供脚本调用的 Node 26.15.0 工具链分开。工作流先检查源码和部署回归用例，再下载固定 apk-tools 源码、核对 SHA-256 并编译，随后构建四个 APK，验证签名并解包检查，最后生成下载包。发布任务只能在构建成功后运行。

## 下载和安装

优先下载 Release 中的 **`openwrt-software-apk.tar.gz`**，完整解压。归档中有 `dist/`、`keys/`、安装脚本和恢复说明。在旁路由上进入解压目录：

```sh
apk add luci-app-acme luci-i18n-acme-zh-cn
sh scripts/install.sh
```

安装脚本验证校验值和签名后安装。不要只取单个 APK 再跳过验签。公开安装包没有私密配置；重装后按 [恢复说明](RECOVERY.md) 恢复自己保存的备份，核对设备身份后再启用部署。这里不会自动升级已安装的插件。

## 签名公钥与私钥

默认不要求任何 Secret。每次构建在临时目录生成独立签名私钥；只把公钥放入本次下载包。私钥在生成下载附件前删除，失败时也通过退出清理删除。**不同构建的公钥可能不同，必须使用同一次下载包内的公钥**。`BUILD-INFO.json` 和 Release 说明记录签名模式、公钥指纹、包校验值及源码提交。此模式适合本仓库当前“手动下载整包安装”的流程，不提供固定公钥的自动软件源。

若需要所有版本使用固定签名身份，在仓库 **Settings → Secrets and variables → Actions → New repository secret** 添加 `APK_SIGNING_KEY_PEM`，值为自己的 EC P-256 签名私钥 PEM 全文。对应公钥必须与仓库 `keys/unit-socat-local.pem` 匹配，否则构建失败。GitHub Secret 不是代码文件；不要把值填进 YAML、Issue、命令参数或提交记录。没有配置时，默认临时密钥模式仍可完整构建和发布。本项目未自动上传原本地签名私钥。

仓库 `keys/` 中的初始公钥用于初次手动发布的四个包。公钥可以公开，见 [公钥说明](../keys/README.md)。

## 本地重新构建

现有 `scripts/build-apk.sh` 继续支持自己指定 `SIGNING_KEY` 和 `APK_BUILDER`。`scripts/bootstrap-apk.sh` 用于 Linux 构建机准备工具，需安装工作流列出的编译依赖。`scripts/ci-build.sh` 还会生成完整安装归档。

构建内容取自仓库源码。构建时间、临时密钥和签名可能不同，不能将不同构建的 SHA-256 不同视为失败；使用对应构建的 `SHA256SUMS`。初次包 `dist/` 不会被 Actions 自动覆盖，新的成品从 Releases 或 Artifacts 下载。
