'use strict';
'require view';
'require rpc';
'require ui';
'require poll';
'require dom';

const object = 'luci.h3c-acme';
function method(name, params) {
	return rpc.declare({ object: object, method: name, params: params, expect: { '': {} } });
}
const getStatus = method('status');
const audit = method('audit', ['target']);
const retry = method('retry');
const saveTarget = method('save_target', ['target', 'entry']);
const enableTarget = method('set_target_enabled', ['target', 'enabled']);
const setEnabled = method('set_enabled', ['enabled']);
const keyTypes = ['ssh-rsa', 'ssh-ed25519', 'ecdsa-sha2-nistp256'];
const states = {
	'audit-ok': '只读核对通过', 'audit-failed': '核对失败', 'check-failed': '本地检查失败',
	'not-configured': '尚未配置', 'adapter-review-required': '需先确认适配器',
	'deployed-and-saved': '已部署并保存', 'unchanged': '证书一致',
	'unchanged-local-no-ssh-no-save': '指纹未变，未登录设备', 'not-deployed': '尚未部署',
	'deployment-finished': '部署完成', 'deployment-deferred-or-failed': '部署延后或失败',
	'requires-review': '需要人工核查', 'disabled': '目标已暂停', 'paused': '全局已暂停'
};

function flag(value) { return value ? '' : null; }
function message(text, kind) { ui.addNotification(null, E('p', {}, text), kind || 'info'); }
function formatTime(value) {
	if (!value || !Number.isFinite(Date.parse(value))) return '暂无';
	return new Date(value).toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai', hour12: false });
}
function stateName(value) { return states[value] || value || '暂无'; }
function line(label, value) {
	return E('div', { class: 'cbi-value' }, [E('strong', {}, label + '：'), String(value ?? '暂无')]);
}
function button(label, handler, disabled, kind) {
	return E('button', { type: 'button', class: 'cbi-button ' + (kind || 'cbi-button-action'),
		disabled: flag(disabled), click: handler }, label);
}
function field(name, label, value, options) {
	const opts = options || {};
	const attrs = Object.assign({ name: name, id: 'h3c-input-' + name }, opts.attrs);
	let input;
	if (opts.choices) input = E('select', attrs, opts.choices.map(v => E('option', { value: v }, v)));
	else if (opts.rows) input = E('textarea', Object.assign(attrs, { rows: opts.rows }));
	else input = E('input', Object.assign(attrs, { type: opts.type || 'text' }));
	if (opts.type === 'checkbox') input.checked = value === true;
	else input.value = String(value ?? '');
	const node = E('div', { class: 'cbi-value' }, [
		E('label', { class: 'cbi-value-title', for: attrs.id }, label),
		E('div', { class: 'cbi-value-field' }, [input, opts.help ? E('div', { class: 'cbi-value-description' }, opts.help) : null])
	]);
	return { node: node, input: input };
}
function section(title, fields) {
	return E('fieldset', { class: 'cbi-section' }, [E('legend', {}, title), ...fields.map(f => f.node)]);
}
function parseDomains(value) {
	return value.trim().toLowerCase().split(/[\s,，;；]+/).filter(Boolean).map(s => s.replace(/\.$/, ''));
}
function parseKey(raw, fallbackType) {
	const text = raw.trim();
	if (!text) return { type: fallbackType, base64: '' };
	if (/[\r\n]/.test(text)) throw new Error('请粘贴一条已独立核验的 SSH 主机公钥');
	const pieces = text.split(/\s+/);
	const index = keyTypes.includes(pieces[0]) ? 0 : keyTypes.includes(pieces[1]) ? 1 : -1;
	if (pieces.length === 1 && index < 0) return { type: fallbackType, base64: pieces[0] };
	if (index >= 0 && pieces[index + 1]) return { type: pieces[index], base64: pieces[index + 1] };
	throw new Error('公钥应为 Base64 或一整行 OpenSSH 公钥');
}
function readPort(input, label) {
	const number = Number(input.value);
	if (!/^\d+$/.test(input.value) || !Number.isInteger(number) || number < 1 || number > 65535)
		throw new Error(label + '端口须为 1–65535');
	return number;
}

function openEditor(owner, row) {
	const r = row || {};
	const existing = Boolean(r.router);
	const id = field('target', '目标编号', r.router, { attrs: { readonly: flag(existing), placeholder: '例如 branch-a' },
		help: '1–8 位，字母开头；保存后编号固定。' });
	const label = field('label', '显示名称', r.label, { attrs: { placeholder: '例如 分部 VPN' } });
	const host = field('host', 'SSH 管理地址', r.host, { attrs: { placeholder: 'IP 地址或 DNS 名称' } });
	const sshPort = field('ssh_port', 'SSH 端口', r.ssh_port ?? 22, { type: 'number', attrs: { min: 1, max: 65535 } });
	const user = field('username', 'SSH 用户名', r.username, { attrs: { autocomplete: 'off' } });
	const password = field('password', 'SSH 密码', '', { type: 'password', attrs: { autocomplete: 'new-password' },
		help: existing ? '留空保留已保存密码；不会回填。' : '新目标必填。' });
	const keyType = field('key_type', '仅粘贴 Base64 时的算法', r.host_key_type || 'ssh-ed25519', { choices: keyTypes });
	const key = field('host_key', '经核验的 SSH 主机公钥', '', { rows: 2,
		help: '可粘贴完整 OpenSSH 公钥或 Base64。先经可信控制台核验；修改地址或端口必须重新填写。' });
	const gateway = field('gateway', '已有 SSL-VPN 网关名', r.gateway, { attrs: { placeholder: '按设备现有配置填写' } });
	const vpnPort = field('vpn_port', 'SSL-VPN 监听端口', r.vpn_port, { type: 'number', attrs: { min: 1, max: 65535 } });
	const https = field('manage_https', '同时管理设备的 HTTPS 443 证书', r.manage_https === true, { type: 'checkbox',
		help: '新目标默认只管理 SSL-VPN，不改 HTTPS 管理入口。' });
	const domains = field('domains', 'ACME 证书域名', (r.domains || []).join('\n'), { rows: 3,
		help: '每行一个，首项为订单首域名；必须与证书 DNS SAN 完全一致。使用 RSA 2048 位或以上。' });
	const cert = field('certificate', '叶证书路径', r.certificate);
	const chain = field('fullchain', '完整链路径', r.fullchain);
	const priv = field('private_key', '私钥文件路径', r.private_key);
	const acme = field('acme_config', 'ACME 订单配置路径', r.acme_config);
	const provider = field('dns_provider', 'DNS 服务商标识（可选）', r.dns_provider);
	const reviewed = field('adapter_reviewed', '已核实设备适配器、网关、端口和主机公钥', r.adapter_reviewed, { type: 'checkbox',
		help: '仅保存人工确认，仍需通过只读核对。' });
	const submit = ui.createHandlerFn(owner, function () {
		try {
			const target = id.input.value.trim();
			if (!/^[a-z][a-z0-9_-]{0,7}$/.test(target) || target === 'all') throw new Error('请填写有效的目标编号');
			const names = parseDomains(domains.input.value);
			if (!names.length) throw new Error('请填写 ACME 证书域名');
			const entry = { adapter: 'comware-sslvpn-v1', adapter_reviewed: reviewed.input.checked,
				label: label.input.value.trim(), host: host.input.value.trim(), ssh_port: readPort(sshPort.input, 'SSH '),
				username: user.input.value.trim(), password: password.input.value, host_key: parseKey(key.input.value, keyType.input.value),
				domains: names, certificate: cert.input.value.trim(), fullchain: chain.input.value.trim(),
				private_key: priv.input.value.trim(), acme_config: acme.input.value.trim(), dns_provider: provider.input.value.trim(),
				gateway: gateway.input.value.trim(), vpn_port: readPort(vpnPort.input, 'SSL-VPN '), manage_https: https.input.checked };
			if (!entry.host || !entry.username || !entry.gateway) throw new Error('请填写管理地址、SSH 用户名和已有网关名称');
			return owner.perform(() => saveTarget(target, entry), result => result.enabled
				? '目标已保存，启用状态未改变。' : '目标已保存并保持暂停；请执行只读核对。', () => {
				password.input.value = '';
				key.input.value = '';
				ui.hideModal();
			});
		} catch (error) {
			message(error.message, 'error');
			return Promise.resolve();
		}
	});
	ui.showModal(existing ? '编辑目标 ' + r.router : '添加 H3C 目标', [
		E('p', {}, '仅保存到本机，不登录设备。新增或改动连接、证书、网关配置后，目标会保持暂停。'),
		section('1. 设备与受信任的 SSH', [id, label, host, sshPort, user, password, key, keyType]),
		section('2. 已有 Comware SSL-VPN 与证书', [gateway, vpnPort, https, domains, reviewed]),
		E('details', {}, [E('summary', {}, '高级：自定义 ACME 路径'),
			E('p', {}, '路径留空时按首域名使用 /etc/ssl/acme 和 /etc/acme 的默认布局；如订单使用其他文件名，请显式填写。'),
			section('证书与订单路径', [cert, chain, priv, acme, provider])]),
		E('div', { class: 'right' }, [button('取消', () => ui.hideModal()), ' ', button('保存目标', submit, false, 'cbi-button-positive')])
	]);
}

function targetCard(owner, row, canWrite, busy) {
	const r = row;
	const a = r.audit || {};
	const name = r.label || r.router;
	if (r.state === 'invalid-target-config') return E('p', { class: 'alert-message warning' }, '有一个目标配置格式无效，请通过受信任的备份恢复。');
	const disable = !canWrite || busy;
	const preview = a.state === 'audit-ok' && typeof a.live_matches_certificate === 'boolean'
		? (a.live_matches_certificate ? '在线证书与本地一致' : '在线证书受信任，和本地待部署证书不同') : '';
	return E('section', { class: 'cbi-section' }, [
		E('h3', {}, name + ' · ' + r.router),
		line('SSH 管理地址 / 端口', r.host + ' / ' + (r.ssh_port ?? '—')),
		line('证书入口', (r.gateway || '') + ' · TCP ' + r.vpn_port + (r.manage_https ? ' · 同时管理 HTTPS 443' : ' · 仅 SSL-VPN')),
		line('证书域名', (r.domains || []).join('、') || '未配置'),
		line('目标自动部署', r.enabled ? '已启用' : '已暂停'),
		line('最近只读核对', stateName(a.state) + (a.checked_at ? ' · ' + formatTime(a.checked_at) : '') + (preview ? ' · ' + preview : '')),
		!r.enabled && r.audit_blocker ? E('p', { class: 'alert-message info' }, r.audit_blocker) : null,
		!r.configured ? E('p', { class: 'alert-message warning' }, '缺少可用的 SSH 密码或已固定公钥。') : null,
		E('div', { class: 'cbi-page-actions' }, [
			button('编辑目标', () => openEditor(owner, r), disable), ' ',
			button('只读核对此目标', () => owner.perform(() => audit(r.router), '已启动只读核对；刷新查看结果。'), disable || !r.configured || !r.adapter_reviewed), ' ',
			button(r.enabled ? '暂停此目标' : '启用此目标',
				() => owner.perform(() => enableTarget(r.router, !r.enabled), r.enabled ? '目标已暂停。' : '目标已启用。'),
				disable || (!r.enabled && !r.audit_matches_config), 'cbi-button-apply')
		]),
		E('details', {}, [E('summary', {}, '证书、最近部署和详细记录'),
			line('适配器', (r.adapter || '—') + (r.adapter_reviewed ? '（已确认）' : '（未确认）')),
			line('SSH 主机密钥指纹', r.host_key_fingerprint ? r.host_key_type + ' · SHA-256 ' + r.host_key_fingerprint : '未配置'),
			line('DNS 服务商', r.dns_provider || '由 ACME 配置决定'),
			line('最近 ACME 事件', r.acme?.event ? formatTime(r.acme.checked_at) + ' · ' + (r.acme.success ? '成功' : r.acme.reason) : '暂无'),
			line('本地证书到期', formatTime(r.issued_expires)), line('下次续期检查估计', formatTime(r.next_renewal)),
			line('H3C 已部署证书到期', formatTime(r.expires)), line('上次成功部署', formatTime(r.deployed_at)),
			line('最近本地检查', formatTime(r.runtime?.checked_at) + ' · ' + stateName(r.runtime?.state)),
			line('本地证书 SHA-256', r.certificate_sha256), line('已部署 SHA-256', r.deployed_sha256),
			E('pre', { style: 'white-space:pre-wrap;overflow-wrap:anywhere' }, JSON.stringify({ deployment: r.state,
				requires_review: r.requires_review, cleanup: r.cleanup, runtime: r.runtime, audit: a }, null, 2))])
	]);
}

return view.extend({
	load: getStatus,
	render(data) {
		this.root = E('div');
		this.refresh = () => getStatus().then(status => this.draw(status));
		this.draw(data);
		poll.add(this.refresh, 60);
		return this.root;
	},
	perform(action, success, done) {
		if (this.actionPending) return Promise.resolve();
		this.actionPending = true;
		return Promise.resolve().then(action).then(result => {
			if (!result || !Object.keys(result).length || result.error) throw new Error(result?.error || '操作未完成');
			if (result.busy && result.started === false) throw new Error('另一个任务正在运行，请稍后重试。');
			if (done) done(result);
			message(typeof success === 'function' ? success(result) : success);
			return this.refresh();
		}).catch(error => message(error.message || String(error), 'error')).finally(() => { this.actionPending = false; });
	},
	draw(data) {
		if (data.error) throw new Error(data.error);
		const targets = data.routers || [];
		const canWrite = L.hasViewPermission() === true;
		const blocked = !canWrite || Boolean(data.busy);
		const enabledTargets = targets.some(row => row.enabled);
		const children = [E('h2', {}, 'H3C 证书部署'),
			E('p', {}, '兼容已核对的 Comware SSL-VPN 配置。证书切换可能短暂影响目标 HTTPS 或 VPN 入口；其他型号或配置不可直接套用。'),
			E('p', { class: 'alert-message info' }, '在 ACME 签发 → 添加暂停目标 → 只读核对 → 启用目标 → 启用全局自动部署。核对不会导入证书或保存设备。'),
			line('全局自动部署', data.enabled ? '已启用' : '已暂停'), line('后台任务', data.busy ? '运行中' : '空闲'),
			E('div', { class: 'cbi-page-actions' }, [
				button('添加目标', () => openEditor(this), blocked || targets.length >= 32), ' ',
				button('刷新状态', () => this.refresh().catch(error => message(error.message, 'error'))), ' ',
				button('核对已启用目标', () => this.perform(() => audit(''), '已启动只读核对。'), blocked || !enabledTargets), ' ',
				button('检查待部署证书', () => this.perform(retry, '已启动待部署证书检查。'), blocked || !data.enabled || !enabledTargets, 'cbi-button-apply'), ' ',
				button(data.enabled ? '暂停全局自动部署' : '启用全局自动部署', () => this.perform(() => setEnabled(!data.enabled),
					data.enabled ? '全局自动部署已暂停。' : '全局自动部署已启用。'), blocked || (!data.enabled && !enabledTargets))
			])
		];
		if (!targets.length) children.push(E('p', {}, '还没有目标。签发证书后，可添加第一台设备。'));
		if (data.isolated_acme_runtime === false) children.push(E('p', { class: 'alert-message warning' }, '未检测到 ACME 订单隔离入口。如果使用独立订单，请检查插件安装状态或按文档重新运行 setup。'));
		if (data.schedule) children.push(E('details', {}, [E('summary', {}, '本机计划任务（北京时间）'),
			line('ACME', data.schedule.acme), line('部署重试', data.schedule.retry), line('只读核对', data.schedule.audit)]));
		for (const row of targets) children.push(targetCard(this, row, canWrite, Boolean(data.busy)));
		dom.content(this.root, children);
	},
	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
