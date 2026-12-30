'use strict';
// Exercise the real LuCI selector and its polling callback without a browser or a router.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const src = fs.readFileSync(process.argv[2] || path.resolve(__dirname,
	'../../package/zte/luci-app-zte-iptv/htdocs/luci-static/resources/view/zte-iptv/main.js'), 'utf8');
const checkbox = 'input[type="checkbox"][data-port]';
function E(tag, attrs, children = []) {
	const el = {
		tagName: tag.toUpperCase(), className: attrs.class || '', style: {}, checked: !!attrs.checked,
		change: attrs.change, getAttribute: k => attrs[k] ?? null, hasAttribute: k => k in attrs,
		textContent: typeof children === 'string' ? children : '',
		children: Array.isArray(children) ? children : [],
		querySelectorAll(sel) {
			return this.children.flatMap(child => {
				const [tag, cls] = sel.split('.');
				const matches = sel === checkbox
					? child.tagName === 'INPUT' && child.hasAttribute('data-port')
					: (!tag || child.tagName === tag.toUpperCase()) && (!cls || child.className.split(' ').includes(cls));
				return [...(matches ? [child] : []), ...child.querySelectorAll(sel)];
			});
		},
		querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
	};
	return el;
}
let widget, selector;
let mode = 'ipoe_bridge';
const writes = [];
const document = { hidden: false, activeElement: null, getElementById: () => widget };
const context = {
	document, E, _: text => text, L: { toArray: x => Array.isArray(x) ? x : x ? [x] : [] },
	uci: {
		get: (pkg, section, key) => key === 'mode' ? mode : ['lan5'],
		set: (...args) => writes.push(args), unset: () => assert.fail('unexpected UCI unset')
	},
	rpc: { declare: () => () => assert.fail('unexpected RPC') },
	view: { extend: obj => obj }, form: { Value: { extend: obj => (selector = obj) } }
};
const page = vm.runInNewContext(
	'String.prototype.format=function(...v){return this.replace(/%[sd]/g,()=>v.shift());};\n' +
	'(function(){\n' + src + '\n})();', context);
const ports = [
	{ name: 'lan5', present: true, carrier: 0, speed: 1000 },
	{ name: 'lan2', present: true, carrier: 1, speed: 100, duplex: 'full' },
	{ name: 'lan1', present: false, carrier: 0 }
];
Object.assign(selector, { option: 'lan_ports', cbid: () => 'lan_ports', portMetaList: ports });
page.lanPortsOpt = selector;
widget = selector.renderWidget('main', 0, ['lan5']);
const labels = widget.querySelectorAll('label.ziptv-port-check');
const [lan5, lan2, lan1] = widget.querySelectorAll(checkbox);
const feedback = widget.querySelector('.ziptv-port-feedback');
const selected = () => Array.from(selector.formvalue('main'));
const status = index => labels[index].querySelector('small').textContent;
const check = (el, val) => { el.checked = val; el.change(); };
assert.match(feedback.textContent, /lan5.*未接线或选错口/);
assert.ok(selector.isValid('main'), 'carrier warning must not block preconfiguration');
assert.match(status(0), /未连接/);
assert.match(status(1), /已连接.*100 Mbps FD/);
assert.match(status(2), /状态未知/);
assert.match(src, /实时连接状态.*插拔机顶盒网线/);
check(lan5, false);
assert.match(feedback.textContent, /未勾选/);
check(lan2, true);
assert.equal(feedback.textContent, '');
assert.deepEqual(selected(), ['lan2']);

(async () => {
	let snapshots = 0;
	let next = [ports[0], { ...ports[1], carrier: '0' }, ports[2]];
	page.fetchStatus = async () => { ++snapshots; return { br_lan: { all_ports: next } }; };
	document.activeElement = lan2;
	await page.refreshStatus(true);
	assert.match(feedback.textContent, /lan2.*未接线或选错口/);
	assert.doesNotMatch(feedback.textContent, /lan5/);
	assert.deepEqual(selected(), ['lan2']);
	assert.equal(widget.querySelectorAll(checkbox)[1], lan2, 'poll must preserve focused control');
	next = [ports[0], { name: 'lan2', carrier: true, speed: 2500 }, ports[2]];
	await page.refreshStatus(true);
	assert.equal(feedback.textContent, '');
	assert.match(status(1), /2\.5 Gbps/);
	assert.doesNotMatch(status(1), /FD/);
	next = [];
	await page.refreshStatus(true);
	assert.match(status(1), /状态未知/);
	assert.deepEqual(selected(), ['lan2']);
	assert.equal(feedback.textContent, '');
	check(lan5, true);
	check(lan1, true);
	assert.equal(selector.isValid('main'), false);
	assert.match(feedback.textContent, /防锁死保护/);
	next = ports;
	await page.refreshStatus(true);
	assert.match(feedback.textContent, /防锁死保护/, 'last-port safety must outrank carrier hints');
	check(lan1, false);
	assert.match(feedback.textContent, /lan5.*选错口/);
	mode = 'ipoe_wan_only';
	await page.refreshStatus(true);
	assert.equal(feedback.textContent, '');
	mode = 'ipoe_route';
	await page.refreshStatus(true);
	assert.match(feedback.textContent, /lan5.*选错口/);
	check(lan5, false);
	const before = snapshots;
	document.hidden = true;
	await page.refreshStatus(true);
	document.hidden = false;
	document.activeElement = E('input', { type: 'text' });
	await page.refreshStatus(true);
	page.busyAction = true;
	document.activeElement = lan2;
	await page.refreshStatus(true);
	assert.equal(snapshots, before, 'no poll while hidden, editing text or applying');
	assert.equal(writes.length, 0);
	selector.write('main', selected());
	assert.deepEqual(writes, [['zte_iptv', 'main', 'lan_ports', ['lan2']]]);
	console.log('PASS LuCI IPTV: live carrier/speed, warning, draft, bridge guard and explicit lan2 write');
})().catch(err => { console.error(err); process.exitCode = 1; });
