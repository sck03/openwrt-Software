#!/bin/sh
# Produces installable APKs plus their public verification key, never a private key.
set -eu
umask 077
REPO="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
: "${APK_BUILDER:?Set APK_BUILDER to the builder from bootstrap-apk.sh}"
: "${OUTPUT_DIR:?Set OUTPUT_DIR to a new output directory}"
[ ! -e "$OUTPUT_DIR" ] || { echo 'Output directory must be new' >&2; exit 1; }
work=$(mktemp -d "${TMPDIR:-/tmp}/openwrt-ci.XXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
key="$work/signing-private.pem"
bundle="$work/openwrt-software"
mkdir -p "$bundle/keys" "$bundle/scripts" "$bundle/docs" "$OUTPUT_DIR"
if [ -n "${APK_SIGNING_KEY_PEM:-}" ]; then
 printf '%s\n' "$APK_SIGNING_KEY_PEM" > "$key"
 unset APK_SIGNING_KEY_PEM
 mode=fixed-secret
else
 openssl ecparam -name prime256v1 -genkey -noout -out "$key"
 mode=temporary-per-build
fi
openssl pkey -in "$key" -pubout -out "$bundle/keys/unit-socat-local.pem"
if [ "$mode" = fixed-secret ]; then
 openssl pkey -pubin -in "$REPO/keys/unit-socat-local.pem" -outform DER -out "$work/expected.der"
 openssl pkey -pubin -in "$bundle/keys/unit-socat-local.pem" -outform DER -out "$work/actual.der"
 cmp "$work/expected.der" "$work/actual.der" || { echo 'Signing Secret does not match the tracked public key' >&2; exit 1; }
fi
SIGNING_KEY="$key" BUILD_DIR="$work/build" OUTPUT_DIR="$bundle/dist" sh "$REPO/scripts/build-apk.sh"
"$APK_BUILDER" --keys-dir "$bundle/keys" verify "$bundle"/dist/*.apk
for package in "$bundle"/dist/*.apk; do
 name=$(basename "$package" .apk)
 mkdir "$work/$name"
 "$APK_BUILDER" --keys-dir "$bundle/keys" extract --destination "$work/$name" "$package"
done
cp "$REPO/scripts/install.sh" "$bundle/scripts/"
cp "$REPO/docs/BUILD.md" "$REPO/docs/RECOVERY.md" "$REPO/docs/HAPROXY.md" "$REPO/docs/H3C-GENERIC.md" "$bundle/docs/"
cp "$REPO/LICENSE" "$REPO/NOTICE.md" "$bundle/"
cp -R "$REPO/LICENSES" "$bundle/"
commit=$(git -C "$REPO" rev-parse HEAD)
python3 - "$bundle" "$work" "$mode" "$commit" <<'PY'
import datetime, hashlib, json, re, sys
from pathlib import Path
bundle, work = map(Path, sys.argv[1:3])
for path in work.rglob('*'):
    if not path.is_file() or path.name == 'signing-private.pem':
        continue
    if re.search(rb'(?m)^-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----', path.read_bytes()):
        raise SystemExit('Private PEM unexpectedly included in build payload: ' + str(path.relative_to(work)))
key = bundle / 'keys/unit-socat-local.pem'
info = {'source_commit': sys.argv[4], 'built_at_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'apk_tools': '3.0.12', 'apk_compatibility': '3.0.0_pre1', 'architecture': 'noarch',
        'signing_mode': sys.argv[3], 'public_key_sha256': hashlib.sha256(key.read_bytes()).hexdigest(),
        'packages': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((bundle/'dist').glob('*.apk'))}}
(bundle/'BUILD-INFO.json').write_text(json.dumps(info, indent=2)+'\n', encoding='utf-8')
(bundle/'README.txt').write_text('OpenWrt APK3 plugin install bundle\n\nExtract this complete archive on the router and run: sh scripts/install.sh\nUse the public key included in THIS archive. See docs/BUILD.md and docs/RECOVERY.md.\nInstallation does not restore private configuration or enable H3C deployment.\nSource: https://github.com/sck03/openwrt-Software/tree/'+sys.argv[4]+'\n', encoding='utf-8')
notes = '''由本仓库源码自动构建的四个 APK，适用于支持 APK3 的 OpenWrt。未验证旧版 opkg/IPK。

下载 `openwrt-software-apk.tar.gz`，将完整目录解压到旁路由，执行 `sh scripts/install.sh`。
归档含 APK、安装脚本、对应验签公钥、校验值和恢复说明，不含签名私钥或设备凭据。
软件安装不会自动恢复私密配置，也不会自动启用 H3C 部署。

'''
notes += '源码提交：`'+sys.argv[4]+'`\n\n签名模式：`'+sys.argv[3]+'`\n\n公钥文件 SHA-256：`'+info['public_key_sha256']+'`\n\n'
if sys.argv[3] == 'temporary-per-build':
    notes += '本次使用独立临时签名密钥；私钥已删除。必须使用本次归档内的公钥，初始仓库公钥不能验证本次构建。\n'
(bundle/'RELEASE-NOTES.md').write_text(notes, encoding='utf-8')
PY
# Delete the private signing material before collecting any public artifact.
rm -f -- "$key"
tar -czf "$OUTPUT_DIR/openwrt-software-apk.tar.gz" -C "$work" openwrt-software
cp "$bundle"/dist/*.apk "$bundle/BUILD-INFO.json" "$bundle/RELEASE-NOTES.md" "$OUTPUT_DIR/"
cp "$bundle/keys/unit-socat-local.pem" "$OUTPUT_DIR/package-signing-public.pem"
(cd "$OUTPUT_DIR" && sha256sum ./*.apk ./*.tar.gz ./*.pem BUILD-INFO.json RELEASE-NOTES.md > SHA256SUMS)
printf '%s\n' "Public artifacts: $OUTPUT_DIR; signing mode: $mode"
