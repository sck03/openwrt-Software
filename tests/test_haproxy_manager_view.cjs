const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');

const source = readFileSync(join(__dirname, '../packages/luci-app-haproxy-manager/htdocs/luci-static/resources/view/haproxy-manager.js'), 'utf8');
const load = new Function('E', 'L', 'view', 'rpc', 'ui', 'dom', source);
const writeButtons = ['编辑', '移除', '添加规则', '校验并应用', '重新加载证书'];

function element(tag, props = {}, children = []) {
 const attributes = new Map();
 const handlers = {};
 // LuCI's E skips null, not false. HTML boolean attributes depend on presence.
 for (const [name, value] of Object.entries(props)) {
  if (value == null) continue;
  if (typeof value === 'function') handlers[name] = value;
  else attributes.set(name, String(value));
 }
 return {
  tag, handlers, children: Array.isArray(children) ? children : [children],
  hasAttribute: name => attributes.has(name),
  appendChild(child) { this.children.push(child); }
 };
}

function all(nodes, matches) {
 return nodes.flatMap(node => typeof node === 'object'
  ? [...(matches(node) ? [node] : []), ...all(node.children, matches)] : []);
}

function render(permission, certificates = []) {
 let modal;
 const calls = [];
 const page = load(element, { hasViewPermission: () => permission }, { extend: methods => methods },
  { declare: ({ method }) => () => { calls.push(method); } },
  { createHandlerFn: (scope, fn) => fn.bind(scope), showModal: (_, children) => { modal = children; }, hideModal() {} },
  { content: (node, children) => { node.children = children; } });
 const root = page.render({
  config: { enabled: false, revision: 1, listeners: [
   { id: 'sample', enabled: false, gatePolicy: false, mode: 'tcp', bind: '127.0.0.1', port: 18443,
     backendHost: '192.0.2.10', backendPort: 18443, healthPath: '', certificates: [] }
  ] },
  rules: [], certificates
 });
 const buttons = new Map(all([root], node => node.tag === 'button').map(node => [node.children[0], node]));
 return { page, root, buttons, calls, modal: () => modal };
}

test('admin can edit controls and checkbox changes remain pending', () => {
 const { page, root, buttons, calls, modal } = render(true);
 const [toggle] = all([root], node => node.tag === 'input');
 assert.equal(toggle.hasAttribute('disabled'), false);
 assert.equal(toggle.hasAttribute('checked'), false);
 for (const label of writeButtons) assert.equal(buttons.get(label).hasAttribute('disabled'), false, label);
 toggle.handlers.change.call({ checked: true });
 assert.equal(page.config.enabled, true);
 assert.equal(page.data.config.enabled, false);
 buttons.get('编辑').handlers.click();
 const boxes = all(modal(), node => node.tag === 'input' && node.hasAttribute('checked'));
 assert.equal(boxes.length, 0, 'disabled rule and gate policy start unchecked');
 assert.deepEqual(calls, []);
});

test('read-only sessions cannot edit or apply', () => {
 for (const permission of [false, null]) {
  const { root, buttons } = render(permission);
  const [toggle] = all([root], node => node.tag === 'input');
  assert.equal(toggle.hasAttribute('disabled'), true);
  for (const label of writeButtons) assert.equal(buttons.get(label).hasAttribute('disabled'), true, label);
  assert.equal(buttons.get('放弃修改并刷新').hasAttribute('disabled'), false);
 }
});

test('a shared certificate lists both DNS names; older status remains usable', () => {
 const { root } = render(true, [
  { domain: 'primary.example.com', dnsNames: ['primary.example.com', 'backup.example.com'], details: 'shared' },
  { domain: 'other.example.net', details: 'legacy' }
 ]);
 const captions = all([root], node => node.tag === 'summary').map(node => node.children[0]);
 assert.equal(captions.length, 2);
 assert.match(captions[0], /primary\.example\.com.*backup\.example\.com/);
 assert.equal(captions[1], 'other.example.net');
});
