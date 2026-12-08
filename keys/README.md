# 这里是安装包验签公钥

`unit-socat-local.pem` 的内容以 `BEGIN PUBLIC KEY` 开头。它用于验证本仓库初次发布的三个 APK，**可以公开，不是登录密码，也不是服务器证书私钥**。文件名保留了首次为 Socat 打包时的名称，H3C 插件也使用同一个发布公钥。

当前公钥文件 SHA-256：

```text
c423efb3cd78d56c90d8dc07db970a8d1b0cad04a258845b7e2454336ad90732
```

签名私钥只在原本地签名环境保存，没有提交到 Git。公钥不能用于给修改后的安装包签名，不能据此登录旁路由或 H3C。

GitHub Actions 默认每次构建生成一个临时签名密钥，只把对应公钥放进该次发布的安装归档；私钥在任务结束前删除。**新构建应使用同一次发布归档内的公钥验签**，不能假定这里的初始公钥可以验证所有后续构建。需要长期固定签名身份时，可按 [构建说明](../docs/BUILD.md) 配置 GitHub 加密 Secret。

不要提交 `BEGIN PRIVATE KEY`、`BEGIN EC PRIVATE KEY`、证书私钥、Cloudflare Token 或路由器恢复归档。
