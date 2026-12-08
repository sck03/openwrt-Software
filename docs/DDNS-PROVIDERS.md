# DDNS 服务商列表精简

本脚本把 LuCI“动态 DNS”的服务商下拉框限制为常用服务商，并自动保留配置文件中已经使用的服务商。“自定义”入口继续可用。已有六条 DDNS 规则、更新程序和证书签发驱动不受影响。

默认保留：Cloudflare、Dynu、阿里云、DNSPod、花生壳、3322、No-IP、DuckDNS、dynv6、HE、Namecheap、FreeDNS 的 v2 Token 接口。只显示本机服务商目录或可用列表中存在的选项。

在旁路由安装可重复执行的脚本：

```sh
cp scripts/ddns-provider-list.py /usr/libexec/unit-ddns-provider-list.py
chmod 755 /usr/libexec/unit-ddns-provider-list.py
python3 /usr/libexec/unit-ddns-provider-list.py
```

依赖 Python3。脚本只修改已识别的 LuCI 页面结构，结构不同会停止；遇到并发修改也会停止。它不运行常驻进程，不改 UCI，不启动或停止 DDNS，不向服务商发送 IP 更新。

阿里云、DNSPod、No-IP 需要相应的官方驱动包；使用这些服务时可从匹配固件的软件源安装：

```sh
apk add ddns-scripts-aliyun ddns-scripts-dnspod ddns-scripts-noip
```

精简不会删除系统包内的服务商定义，因此“更新 DDNS 服务商列表”仍可正常使用，更新列表后界面仍按常用名单显示。升级或重装 `luci-app-ddns` 会覆盖页面，可再次运行脚本。若要恢复全部服务商：

```sh
python3 /usr/libexec/unit-ddns-provider-list.py --restore
```

浏览器中强制刷新页面后查看结果。此脚本与 ACME 的 DNS 服务商列表互相独立，不影响 `dns_dynu` 签发或 Cloudflare 证书续期。
