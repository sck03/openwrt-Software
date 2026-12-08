# 来源与许可证

- `packages/luci-app-socat`：Lienol/openwrt-package 的 luci-app-socat，固定提交 `33de45e71201007c8501ea9e9f26f02543d666f5`。版权与维护者信息保留在 Makefile；许可证 GPL-3.0-only。逐文件原始 Git blob/SHA-256 见 `provenance/socat-upstream.json`。本地改动仅将出厂全局转发开关设为关闭。
- `packages/luci-app-h3c-acme` 及本仓库新增构建/恢复脚本：GPL-3.0-only。针对本仓库所列设备版本编写与验收；并非 H3C 官方插件。
- `scripts/po-to-lmo.py`：参考 OpenWrt LuCI `lmo.c`、`po2lmo.c` 的文件格式与 SuperFastHash 算法，GPL-2.0-or-later；保留独立标识。Socat 中文翻译来自上述固定源码。
- `luci-app-acme`、`acme.sh`、`socat`、Python 和加密库由用户的 OpenWrt 软件源提供，不在本仓库伪装成自研组件。ACME 的 DDNS 候选过滤通过带结构检查的本地补丁应用。

上游来源：

- https://github.com/Lienol/openwrt-package/tree/33de45e71201007c8501ea9e9f26f02543d666f5/luci-app-socat
- https://github.com/openwrt/luci
- https://github.com/acmesh-official/acme.sh

签名公钥可公开；签名私钥不在仓库中。重新构建时请生成自己的密钥，不能从公钥还原原签名私钥。
