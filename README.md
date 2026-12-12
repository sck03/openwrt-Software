# OpenWrt 软件与恢复材料

保存本网络使用的 Socat 中文界面、通用 HAProxy 代理、H3C 证书部署界面及可重新构建的源码。GitHub Actions 可构建上述四个 noarch APK。实测平台：N1，OpenWrt 25.12-SNAPSHOT，APK 3.0.5，aarch64；H3C R1/R2 为 Comware 7.1.064 R6749P43。插件界面与脚本为 noarch，但依赖包必须与目标固件匹配。

| 组件 | 成品 | 来源与用途 |
|---|---|---|
| Socat界面 | `dist/luci-app-socat-20260322-r1.apk` | 固定版本的 Lienol 开源源码，本地打包，默认不开启转发 |
| Socat简体中文 | `dist/luci-i18n-socat-zh-cn-20260322-r1.apk` | 同一源码的翻译，附PO到LMO转换脚本 |
| 通用 HAProxy 代理 | Actions 本次构建的 `luci-app-haproxy-manager` APK | **服务 → HAProxy 代理**；多条 HTTP/HTTPS 反向代理与 TCP 转发，独立管理实例，不接管固件已有 HAProxy；新装默认关闭。详见 [HAProxy 管理说明](docs/HAPROXY.md) |
| H3C证书部署 | Actions 本次构建的 `luci-app-h3c-acme` APK | 本仓库自定义扩展；可配置多个目标，当前仅支持经核验的 Comware SSL-VPN 适配器 |
| ACME签发界面 | 从固件软件源安装 `luci-app-acme` / `luci-i18n-acme-zh-cn` | 使用OpenWrt现有组件，不重复实现证书签发 |

H3C扩展**不是H3C官方插件，也不承诺兼容任意 H3C 型号/Comware 版本**。部署目标可配置设备地址、域名、SSH固定公钥、证书路径、网关和端口；新增目标默认暂停，必须先只读核对。当前部署命令仍基于受约束的 Comware SSL-VPN 配置模型，不允许任意CLI。详见[通用目标与适配范围](docs/H3C-GENERIC.md)。

当前源码将 H3C 与 HAProxy 插件升级为 **20261212-r2**：HAProxy 支持独立 IPv4/IPv6 监听及 IPv6 后端；H3C 包增加按线路读取动态 IPv6 服务地址的 DDNS 辅助程序和 Dynu IPv6 成功响应修复。证书继续按域名及 SAN 校验，SSH 固定指纹与现有 IPv4 管理路径保持有效。双栈部署条件及验收边界见 [IPv6 部署说明](docs/IPV6.md)。安装包以对应 Actions 构建产物为准。

## 重新安装

先阅读[恢复步骤](docs/RECOVERY.md)。Actions 当前生成四个适用于 APK3 的 noarch 插件包；优先下载同次构建的完整安装归档，解压到旁路由后执行：

```sh
apk add luci-app-acme luci-i18n-acme-zh-cn
sh scripts/install.sh
```

不要通过`--allow-untrusted`跳过验签。`keys/unit-socat-local.pem`是公钥，签名私钥不公开。下载后先核对`dist/SHA256SUMS`。此仓库没有配置自动在线软件源；更新需下载并验证新包。

软件安装完成不等于私密配置已恢复。全新安装默认关闭自动部署，`/etc/h3c-acme/routers.example.json`只有占位符。必须恢复自己的私密备份，检查设备主机密钥及证书，再启用。私密备份生成脚本见`scripts/backup-private.sh`；生成文件不得提交到Git。

动态 DDNS 的常用服务商列表精简脚本及重装、恢复方法见 [DDNS 服务商列表](docs/DDNS-PROVIDERS.md)。该脚本可独立安装，不额外运行常驻服务。

## 页面和自动化行为

LuCI“服务 → H3C 证书部署”显示签发时间、旁路由证书到期时间、H3C上次成功部署时间与证书、下次续期窗口、失败原因和SHA-256指纹。提供全局/目标级暂停开关、目标编辑、只读核对与待部署证书检查。不额外运行常驻服务。新增或修改目标后必须先只读核对，确认无误再启用；参见[通用目标与适配范围](docs/H3C-GENERIC.md)。

- ACME仍每天00:00检查是否到续期时间。检查不等于签发。
- 续期成功事件触发部署检查；每小时第17分钟补查本地指纹。
- **指纹未变时零SSH、零导入、零重启、零save。** 每天06:23另做只读在线核对。
- 新证书验证、切换成功后保存；旧对象清理完成后若配置有变化，再保存一次。没有新证书和清理任务时零保存。失败时可能保存必要的回退结果。
- 有在线VPN会话、未保存配置或待人工核查状态时停止自动变更。
- 成功部署后自动删除不再引用的旧服务器证书、专用私钥与 TLS 证书策略，不设6代停止上限。新域携带完整链，清理后回读所有剩余CA、在线证书和保存配置。仍被其他功能使用的CA保留；未知对象不自动删除。
- 旁路由 `state/<target>/versions/` 归档在部署及H3C清理成功后**每入口只保留最近一次成功部署**，四入口正常共4份。中断或待核查时暂留相关归档，未知文件或符号链接不删除。归档含配置、证书和私钥，仅供本地恢复，不得上传GitHub。这一步不连接H3C、不执行save；普通无变化检查不重写持久状态。
- TLS证书策略是`ssl server-policy`，只指定HTTPS/SSL VPN的证书和TLS参数。续期不修改路由、分流、NAT、ACL、拨号或用户权限。
- 每天只读核对全部PKI域的CA有效期，45天内显示警告；新证书链的任一CA不足7天时拒绝部署。CA链由签发机构更新，系统根信任库由官方软件包维护。旧DDNS信任域不在本插件自动替换范围。

ACME中的“找到 DDNS 域名”功能保留。补丁使用`lookup_host`作为候选，排除`vpn1@example.com`这样的DDNS参数，并排除已经配置的域名。没有候选时显示“没有待导入的域名”。修改不删除DDNS服务、不更改DNS记录。升级ACME后可再运行：

```sh
python3 /usr/libexec/unit-h3c-patch-acme-ui.py
```

补丁只支持已识别的页面结构，遇到不同版本会退出并保留原文件。浏览器可能需强制刷新才能看到新内容。

## 重新构建成品

已提供 **GitHub Actions 自动构建及 Release 发布**。在 Actions 选择 `Build and release OpenWrt plugins`，点击 `Run workflow` 即可打包；勾选 `publish` 并填写新标签可发布到 Releases。详细步骤见 [GitHub 构建与发布](docs/BUILD.md)。默认不需要配置 Secret，临时签名私钥不会进入公开下载包；安装时使用该次发布归档自带的公钥。

`keys/` 目录是公开验签材料，见 [公钥说明](keys/README.md)，没有服务器证书私钥。源码归档内 `dist/` 是初次发布的成品，Actions 新构建请从 Releases 或 Artifacts 下载完整安装归档。

要求Linux/OpenWrt、Python3，以及提供`mkpkg`且支持APK3兼容输出的`apk`构建工具。Actions 当前改用 apk-tools 3.0.12，并以`--compat 3.0.0_pre1`生成兼容输出；每次构建均会验签和解包检查。原 N1 APK3.0.5 实测记录来自 apk-tools 3.0.11，升级后的包仍须按新构建归档和现场维护步骤逐次验收。**无需升级旁路由上的系统apk**；builder可放在独立目录，设置`APK_BUILDER`。

```sh
# 私钥放在仓库以外；不要覆盖已有密钥。
umask 077
openssl ecparam -name prime256v1 -genkey -noout -out /safe/path/package-key.pem
openssl pkey -in /safe/path/package-key.pem -pubout -out /safe/path/package-public.pem
SIGNING_KEY=/safe/path/package-key.pem APK_BUILDER=/path/to/apk.static sh scripts/build-apk.sh
```

重建后的包由你的新密钥签名，安装前要信任你自己的公钥。仓库公钥只能验证此处发布的包。脚本保留源码版本与依赖信息；构建时间和签名会使成品SHA-256不同，不承诺逐字节可复现。

`packages/*/Makefile`同时保留LuCI SDK包装入口；本次实际验收的是直接APK构建路径。未验证旧版opkg/IPK固件，不能把APK改后缀后安装。

## 测试与范围

```sh
python3 -B -m unittest discover -s tests -v
```

离线测试覆盖信任链、密钥匹配、SAN错误、在线会话延后、未保存配置保护、意外配置变化、回退、幂等、H3C提示符、本地无变化路径、四目标隔离、单目标失败继续处理、原生ACME补丁和脱敏失败分类。2026-12-08完成四证书部署，2026-12-09将备用端口改为12443，并按各入口验证443/11443/12443完整链、六个域名和保存一致性；主任务持锁时其余三组原生ACME检查独立完成。实际桌面/移动iNode隧道仍需在对应客户端验证；不把TLS握手等同于终端VPN验收。

完整版权和来源见[NOTICE](NOTICE.md)。本仓库不包含用户口令、Cloudflare Token、证书私钥或私密恢复包。

## HAProxy 通用代理

仓库提供 luci-app-haproxy-manager：进入 **服务 → HAProxy 代理**，可配置多条 HTTP/HTTPS 反向代理及 TCP 转发规则；每条规则有独立的监听地址/端口、后端、启用状态和健康检查，可关联 ACME 证书。插件运行自己的 HAProxy 实例，不接管或覆盖固件已有服务；新装默认关闭，也不会自动生成上级 H3C 的 NAT 映射。

保存时会检查规则、监听端口冲突、证书和 HAProxy 配置；应用失败会回退上一份配置。首次配置、证书格式、故障处理、已知限制和 NAT 配置边界见 [HAProxy 管理说明](docs/HAPROXY.md)。公网入口仍需在上级路由器单独配置对应的 NAT/防火墙映射。
