# IPv6 入口、DDNS 与证书

版本 20261212-r1。软件支持和站点路由配置应分别验收。

## HAProxy

监听地址和后端地址可填写 IPv4 或 IPv6 字面量。IPv6 监听显式使用 `v6only`，因此同一端口可以各有一条 IPv4、IPv6 规则，例如 `0.0.0.0:18443` 与 `[::]:18443`。同一地址族内的通配监听与具体地址监听仍会判定为冲突。界面、后端服务器和 HTTP 健康检查 Host 都正确使用方括号表示 IPv6 地址；不接受带作用域后缀或 IPv4 映射形式的 IPv6。

IPv6 HTTPS 应直接在 HAProxy 终结 TLS，以便 X-Real-IP 保留客户端 IPv6。仅做 TCP6 到 TCP4 转发会使后端看到转发器地址。现有 HTTPS 域名、严格 SNI/Host 校验、道闸隐藏路径、认证和视频限制保持原规则。

## A 和 AAAA 独立更新

为同一域名保留独立的 IPv4 与 IPv6 DDNS service；每项 IPv6 更新必须读取自己线路的动态地址。包内 `/usr/libexec/unit-wan-ipv6-address 1`（或 2、3）从 `unit_wan1_v6` 等接口读取有效的全球地址，接口未就绪或地址失效时返回失败，不发布 ULA、链路本地地址或其他线路的地址。该脚本不会创建接口。

Dynu IPv4 URL 必须保留 `myipv6=no`，IPv6 URL 使用 `myip=no&myipv6=[IP]`，避免一次更新清除另一种地址记录。`unit-ddns-ipv6-fix.py` 只修复既有 custom/dynu.com.json 的 IPv6 success regex，不改 URL 或凭据；识别 `good IPv6`、`nochg IPv6` 与单独 `nochg`。安装时幂等执行。

Cloudflare 既有 v4 provider 同时支持 `use_ipv6=1`；AAAA 记录需事先在 DNS only 模式创建。复制 service 时不可复用 A 记录的 `dns_record_id`。API 传输可继续使用 IPv4，不需要强制 `force_ipversion=1`；更新记录类型与 API 连接地址族是不同的设置。

## 证书签发与 H3C 部署

DNS 名称证书由 SAN 确认身份，可用于同一名称的 IPv4 和 IPv6。增加 AAAA 不要求重新签发；DNS-01 验证和原四目标独立 ACME 订单也不需要新增端口。既有 ACME curl IPv4 配置可以保留，避免把控制面依赖转移到刚启用的 IPv6。

H3C 部署仍通过固定 SSH 密钥的管理地址连接；本地验证使用配置中的目标主机与正确 SNI，`socket.create_connection()` 已支持两种地址族。部署不自动增加公网管理地址或开放管理端口。证书未变化时不为增加 AAAA 重复导入、绑定或 save。必须另验每条公网 IPv6 的 TLS 链、域名、指纹和业务入口。

## 单网口、多条宽带的站点配置

单网口设备可保留 untagged IPv4 桥接，用三个隔离的 tagged VLAN 分别接收运营商 PD 派生的 /64。核心只在对应路由器上联和 N1 端口放行这些 VLAN，办公口不加入；不向办公 LAN 下发 RA/DHCPv6。特殊终端继续只用 IPv4，N1 的代理出口可按既有规则选择 IPv4 或 IPv6；这不是通用 NAT64。

每个 IPv6 源地址必须由对应线路返回：N1 使用源地址路由表；拥有两条 IPv6 WAN 的路由器还需对各服务 VLAN 配置 IPv6 策略路由。仅新增 AAAA 而没有回程策略不能认为部署成功。控制协议、PMTU 和 VPN UDP 必须通过正确的 IPv6 防火墙，公网 IPv6 不应直接转发到办公 LAN。

## 验收范围

依次核对 DHCPv6-PD、N1 地址与源路由、公共 A/AAAA、各线路外部 TLS，以及实际应用。端口连通或受信证书不等于 VPN 已登录、视频可播放或设备已通过冷恢复。VPN 应分别测试 TCP/CSTP、UDP/DTLS、OA 数据和管理隔离；保留 IPv4 业务回归。公共探针若强制使用不带端口的 Host，严格 Host 校验返回 403 是预期行为，不能为探针放宽规则。
