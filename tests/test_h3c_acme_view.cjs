const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');

const source = readFileSync(join(__dirname, '../packages/luci-app-h3c-acme/htdocs/luci-static/resources/view/h3c-acme.js'), 'utf8');
const load = new Function('E', 'L', 'view', 'rpc', 'ui', 'poll', 'dom', source);
function E(tag, attrs = {}, content = []) {
 const attributes = Object.fromEntries(Object.entries(attrs).filter(([, value]) => value != null));
 return { tag, attributes, children: Array.isArray(content) ? content : [content] };
}
function nodes(list, predicate) {
 return list.flatMap(item => item && typeof item === 'object'
  ? [...(predicate(item) ? [item] : []), ...nodes(item.children, predicate)] : []);
}
function button(list, title) { return nodes(list, n => n.tag === 'button' && n.children[0] === title)[0]; }
function disabled(node) { return 'disabled' in node.attributes; }
function fixture(data, permission = true, answers = {}) {
 let modal;
 const calls = [];
 const notices = [];
 const page = load(E, { hasViewPermission: () => permission }, { extend: value => value },
  { declare: ({ method }) => (...args) => { calls.push([method, ...args]); return Promise.resolve(answers[method] ?? data); } },
  { addNotification: (_, p, kind) => notices.push([p.children[0], kind]), createHandlerFn: (o, fn) => fn.bind(o),
    showModal: (_, children) => { modal = children; }, hideModal: () => { modal = null; } },
  { add() {} }, { content: (root, children) => { root.children = children; } });
 return { page, root: [page.render(data)], modal: () => modal, calls, notices };
}

test('new target starts VPN-only, accepts an OpenSSH pin, and delegates blank paths to the backend', async () => {
 const { root, modal, calls } = fixture({ routers: [] }, true, { save_target: { saved: true, enabled: false } });
 const add = button(root, '添加目标');
 assert.equal(disabled(add), false);
 add.attributes.click();
 const inputs = Object.fromEntries(nodes(modal(), n => Boolean(n.attributes.name)).map(n => [n.attributes.name, n]));
 assert.equal(inputs.manage_https.checked, false);
 assert.equal(inputs.adapter_reviewed.checked, false);
 assert.equal(inputs.ssh_port.value, '22');
 assert.equal(inputs.gateway.value, '');
 inputs.target.value = 'branch-a';
 inputs.host.value = '192.0.2.20';
 inputs.ssh_port.value = '2222';
 inputs.username.value = 'operator';
 inputs.host_key.value = '[router.example.com]:2222 ssh-ed25519 YWJj';
 inputs.gateway.value = 'REMOTE_VPN';
 inputs.vpn_port.value = '10443';
 inputs.domains.value = 'VPN.Example.COM.，vpn2.example.com';
 await button(modal(), '保存目标').attributes.click();
 const [rpc, target, entry] = calls[0];
 assert.equal(rpc, 'save_target');
 assert.equal(target, 'branch-a');
 assert.deepEqual(entry.domains, ['vpn.example.com', 'vpn2.example.com']);
 assert.deepEqual(entry.host_key, { type: 'ssh-ed25519', base64: 'YWJj' });
 assert.equal(entry.ssh_port, 2222);
 assert.equal(entry.certificate, '');
 assert.equal(entry.manage_https, false);
 assert.equal(modal(), null);
});

test('edit preserves identity, hides secret values, and only a fresh audit enables a target', () => {
 const row = { router: 'branch-a', host: '192.0.2.20', configured: true, adapter_reviewed: true, audit_matches_config: false, enabled: false };
 const { root, modal } = fixture({ routers: [row] });
 assert.equal(disabled(button(root, '启用此目标')), true);
 assert.equal(disabled(button(root, '只读核对此目标')), false);
 button(root, '编辑目标').attributes.click();
 const fields = Object.fromEntries(nodes(modal(), n => Boolean(n.attributes.name)).map(n => [n.attributes.name, n]));
 assert.equal(fields.target.attributes.readonly, '');
 assert.equal(fields.password.value, '');
 assert.equal(fields.host_key.value, '');
 const readOnly = fixture({ routers: [{ ...row, audit_matches_config: true }] }, false).root;
 assert.equal(disabled(button(readOnly, '编辑目标')), true);
 assert.equal(disabled(button(readOnly, '启用此目标')), true);
 assert.equal(disabled(button(readOnly, '刷新状态')), false);
 assert.equal(disabled(button(fixture({ routers: [{ ...row, audit_matches_config: true }] }).root, '启用此目标')), false);
});

test('a busy backend is not shown as having launched a job', async () => {
 const row = { router: 'branch-a', host: '192.0.2.20', configured: true, adapter_reviewed: true, enabled: true };
 const { root, notices, calls } = fixture({ routers: [row] }, true, { audit: { started: false, busy: true } });
 await button(root, '只读核对此目标').attributes.click();
 assert.deepEqual(calls, [['audit', 'branch-a']]);
 assert.equal(notices[0][1], 'error');
});
