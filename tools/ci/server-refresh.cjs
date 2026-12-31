// Node.js + playwright-core，读取仓库中的真实服务端页面，所有 API 均在浏览器内模拟。
'use strict';
const { chromium } = require('playwright-core');
const { join } = require('node:path');
const { strict: assert } = require('node:assert');

async function testNewEgress(page) {
  await page.goto('http://server.test/index.html');
  await page.evaluate(() => {
    window.hold = 'egress-ports';
    window.fixture['egress-ports'].policy = { tcp: '', udp: '', wireguard: '' };
    window.fixture['egress-ports'].defaultDNS = ['9.9.9.9'];
    Object.assign(window.fixture['egress-ports'], { backend: 'firewalld', pool: '10.240.1.0/24', detail: 'tunnelwg → public' });
    document.querySelector('[data-view="wireguard"]').click();
  });
  const form = page.locator('#wgEgressForm');
  await page.waitForFunction(() => window.waiters.length === 1);
  assert.equal(await form.locator('input:enabled').count(), 0);
  await page.evaluate(() => {
    window.hold = '';
    window.waiters.splice(0).forEach(resolve => resolve());
  });
  await form.locator('button[type="submit"]:enabled').waitFor();
  assert.equal(await form.locator('input:enabled').count(), 3);
  assert.deepEqual(await form.evaluate(f => [f.elements.tcp.value, f.elements.udp.value, f.elements.dns.value]),
    ['80,443', '', '9.9.9.9']);
  assert.match(await form.innerText(), /已预填/);
  assert.equal(await form.locator('#wgEgressBackend').innerText(), 'firewalld');
  assert.match(await form.locator('#wgEgressScope').innerText(), /10\.240\.1\.0\/24.*新增设备.*tunnelwg → public/);
  assert.equal(await form.locator('#wgEgressRevoke').isDisabled(), true);
  const warning = form.locator('#wgEgressWarning');
  assert.equal(await warning.isVisible(), false);
  await form.locator('[name="tcp"]').fill('80,8443');
  assert.equal(await warning.isVisible(), true);
  assert.match(await warning.innerText(), /HTTPS（TCP 443）/);
  assert.doesNotMatch(await warning.innerText(), /DNS|TCP 80/);
  await form.locator('[name="tcp"]').fill('443');
  assert.match(await warning.innerText(), /仅使用 HTTPS 时可忽略/);
  await form.locator('[name="tcp"]').fill('80,443');
  await form.locator('[name="dns"]').fill('');
  assert.match(await warning.innerText(), /缺少 DNS/);
  await form.locator('#wgEgressWeb').click();
  assert.equal(await warning.isVisible(), false);
  assert.equal(await form.locator('[name="dns"]').inputValue(), '9.9.9.9');
  assert.deepEqual(await page.evaluate(() => window.writes), []);
}

async function test(page) {
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.route('**/*', route => {
    const url = new URL(route.request().url());
    if (url.host !== 'server.test' || !/^\/(index\.html|app\.js|aurora\.(css|js)|qrcode\.js)$/.test(url.pathname)) {
      return route.abort();
    }
    return route.fulfill({ path: join(__dirname, '../../internal/server/web', url.pathname.slice(1)) });
  });
  await page.addInitScript(() => {
    const interval = window.setInterval;
    window.setInterval = (callback, ms) => {
      if (ms !== 5000) return interval(callback, ms);
      window.tick = callback;
    };
    window.waiters = [];
    window.confirm = () => true;
    window.writes = [];
    const data = window.fixture = {
      stats: { clients: 1, proxies: 2, conns: 1, trafficOut: 100, uptime: '1m', bindAddr: 'localhost:7000' },
      clients: { clients: [{ hostname: 'qa', runId: 'sample', ip: '127.0.0.1', proxies: 2, onlineDur: '1m' }] },
      proxies: { proxies: ['one', 'two'].map(name => ({
        clientRunId: 'sample', name, clientHost: 'qa', type: 'tcp', remotePort: 80, remoteAddr: 'localhost:80', onlineDur: '1m',
      })) },
      diagnostics: { checkedAt: '2026-01-01T00:00:00Z', checks: Array.from({ length: 9 }, (_, i) => ({ state: 'ok', message: '测试 ' + i })) },
      'egress-ports': { policy: { tcp: '10002', udp: '443', wireguard: 'wg-tunnel-srv' },
        linux: true, lastApplied: true, defaultDNS: ['1.1.1.1', '1.0.0.1'] },
      devices: ['a', 'b'].map(id => ({ id, userId: 'qa', enabled: true, publicKey: 'test'.repeat(12) })),
      enrollments: [{ id: 'i', deviceName: 'qa' }],
      audit: [{ action: '登记', success: true }],
      logs: { logs: [{ time: 100, level: 'INFO', msg: 'ready' }] },
    };
    window.fetch = async (url, init) => {
      const writing = init.method !== 'GET';
      const key = writing ? init.method + ' ' + url : url.split('?')[0].split('/').pop();
      if (writing) window.writes.push(key);
      else if (!(key in data)) throw Error('未模拟的 API ' + key);
      const response = window.fail === key ? Response.json({ error: '操作失败' }, { status: 409 })
        : Response.json(writing ? {} : data[key]);
      if (window.hold === key) await new Promise((resolve, reject) => {
        window.waiters.push(resolve);
        init.signal?.addEventListener('abort', () => {
          window.aborted = key;
          reject(init.signal.reason);
        }, { once: true });
      });
      return response;
    };
  });
  await testNewEgress(page);
  await page.goto('http://server.test/index.html');
  await page.waitForSelector('#statGrid .stat__value');
  const measurements = await page.evaluate(async () => {
    const $ = selector => document.querySelector(selector);
    const submittedOnce = () => window.writes.filter(key => key === window.hold).length === 1;
    const settle = () => new Promise(resolve => setTimeout(resolve, 10));
    const visit = async view => {
      $('[data-view="' + view + '"]').click();
      await settle();
    };
    const refresh = async () => { window.tick(); await settle(); };
    const release = async () => {
      window.hold = '';
      window.waiters.splice(0).forEach(resolve => resolve());
      await settle();
    };
    const results = {};
    const stat = $('#statGrid .stat__value');
    window.fixture.stats.clients++;
    await refresh();
    results.liveCount = stat.isConnected && stat.textContent === '2';
    window.hold = 'stats';
    $('[data-refresh="overview"]').click();
    results.manual = !!$('.topbar-progress.is-active');
    window.fixture.stats.clients++;
    $('[data-refresh="overview"]').click();
    await release();
    results.manual &&= !$('.topbar-progress.is-active') && stat.textContent === '3';
    await visit('clients');
    const kick = $('[data-kick]');
    kick.focus();
    window.fixture.clients.clients[0].onlineDur = '2m';
    await refresh();
    results.liveClient = document.activeElement === kick && $('#clientsBody').textContent.includes('2m');
    window.hold = window.fail = 'POST /api/kick?runId=sample';
    kick.click();
    await refresh();
    $('[data-kick]').click();
    results.kickLocked = kick.isConnected && kick.disabled && submittedOnce();
    await release();
    results.kickRecovered = kick.isConnected && !kick.disabled && !kick.hasAttribute('aria-busy');
    window.fail = '';
    $('#autoRefreshClients').checked = false;
    window.fixture.clients.clients = [];
    await refresh();
    results.paused = kick.isConnected;
    $('#autoRefreshClients').checked = true;
    await refresh();
    const empty = $('#clientsBody .empty');
    await refresh();
    results.empty = empty?.isConnected;
    await visit('proxies');
    const copy = $('[data-copy]');
    copy.focus();
    window.fixture.proxies.proxies.reverse();
    await refresh();
    results.stableTunnel = document.activeElement === copy && $('#proxiesBody [data-copy]') === copy;
    window.fixture.proxies.proxies.push({ clientRunId: 'sample', name: 'zero', type: 'tcp' });
    await refresh();
    results.inserted = $('#proxiesBody tbody').rows.length === 3;
    window.fixture.proxies.proxies.pop();
    await refresh();
    results.removed = $('#proxiesBody tbody').rows.length === 2;
    await visit('logs');
    const line = $('#logViewer .log-line');
    await refresh();
    window.fixture.logs.logs.push({ time: 200, level: 'INFO', msg: 'second' });
    await refresh();
    const last = $('#logViewer').lastElementChild;
    results.stableLog = line.isConnected && last.textContent.includes('second');
    window.fixture.logs.logs.shift();
    window.fixture.logs.logs.push({ time: 300, level: 'INFO', msg: '<input>' });
    await refresh();
    results.rolled = last === $('#logViewer').firstElementChild && !$('#logViewer input') &&
      $('#logViewer').lastElementChild.textContent.includes('<input>');
    const viewer = $('#logViewer');
    window.fixture.logs.logs = Array.from({ length: 100 }, (_, i) => ({ time: i, level: 'INFO', msg: 'line ' + i }));
    await refresh();
    $('#autoScrollLogs').click();
    viewer.scrollTop = 0;
    await refresh();
    results.scrollPaused = viewer.scrollHeight > viewer.clientHeight && viewer.scrollTop === 0;
    $('#autoScrollLogs').click();
    results.scrollResumed = Math.abs(viewer.scrollHeight - viewer.clientHeight - viewer.scrollTop) < 1;
    await visit('wireguard');
    const form = $('#wgEgressForm');
    const warning = () => $('#wgEgressWarning').innerText;
    results.incompleteWeb = form.elements.tcp.value === '10002' && !form.elements.dns.value &&
      $('#wgEgressWarning').offsetHeight > 0 &&
      ['HTTP（TCP 80）', 'HTTPS（TCP 443）', 'DNS'].every(part => warning().includes(part));
    $('#wgEgressWeb').click();
    results.webDefaults = form.elements.tcp.value === '10002,80,443' && form.elements.udp.value === '443' &&
      form.elements.dns.value === '1.1.1.1,1.0.0.1' && $('#wgEgressWarning').offsetHeight === 0;
    form.elements.tcp.value = '8443,443';
    form.elements.dns.value = '9.9.9.9';
    form.elements.tcp.dispatchEvent(new Event('input', { bubbles: true }));
    $('#wgEgressWeb').click();
    await refresh();
    results.webPreservesCustom = form.elements.tcp.value === '8443,443,80' && form.elements.udp.value === '443' &&
      form.elements.dns.value === '9.9.9.9' && !window.writes.includes('POST /api/wireguard/egress-ports');
    const device = $('[data-wg-action="toggle"]');
    const invite = $('[data-wg-enrollment-revoke]');
    const table = $('#wireguardBody .table-wrap');
    device.focus();
    table.scrollLeft = 60;
    const x = table.scrollLeft;
    const height = $('#wireguardDiagnosticsBody').offsetHeight;
    window.hold = 'diagnostics';
    window.fixture.devices.reverse();
    window.fixture.diagnostics.checkedAt = '2026-01-01T00:00:05Z';
    window.fixture.diagnostics.checks[0].message = 'changed';
    window.tick();
    results.progress = !!$('.topbar-progress.is-active');
    results.heightShift = Math.abs($('#wireguardDiagnosticsBody').offsetHeight - height);
    await refresh();
    results.inFlight = window.waiters.length;
    // 诊断接口较慢时，设备表的自动和手动刷新仍须生效。
    window.fixture.devices[0].enabled = false;
    await refresh();
    const toggleB = () => $('[data-wg-id="b"][data-wg-action="toggle"]');
    results.independent = toggleB().textContent === '启用';
    window.fixture.devices[0].enabled = true;
    $('[data-refresh="wireguard"]').click();
    await settle();
    results.manualDuringDiagnostics = toggleB().textContent === '停用';
    await release();
    results.stableDevice = document.activeElement === device && invite.isConnected && table.scrollLeft === x;
    results.updated = $('#wireguardDiagnosticsBody').textContent.includes('changed');
    window.fixture.devices.unshift({ id: '0', userId: 'new' });
    await refresh();
    results.focusInserted = document.activeElement === device && device.closest('tr').rowIndex === 2;
    window.fixture.devices.shift();
    await refresh();
    results.focusRemoved = document.activeElement === device && device.closest('tr').rowIndex === 1;
    // 写操作期间轮询不可恢复按钮，提交成功后必须展示最新状态。
    window.hold = 'DELETE /api/wireguard/enrollments/i';
    invite.click();
    await refresh();
    $('[data-wg-enrollment-revoke]').click();
    results.inviteLocked = invite.isConnected && invite.disabled && submittedOnce();
    window.fixture.enrollments[0].revokedAt = '2026-01-01T00:00:06Z';
    await release();
    results.revoked = !$('[data-wg-enrollment-revoke]') && $('#wireguardEnrollmentsBody').textContent.includes('已撤销');
    window.hold = 'PATCH /api/wireguard/devices/b';
    toggleB().click();
    await refresh();
    toggleB().click();
    results.deviceLocked = toggleB().disabled && submittedOnce();
    window.fixture.devices[0].enabled = false;
    await release();
    results.toggle = !toggleB().disabled && toggleB().textContent === '启用';
    return results;
  });
  // 模拟读请求永久无响应，检查超时确实取消 fetch，且下一次轮询能恢复。
  await page.clock.install();
  await page.evaluate(() => {
    window.hold = 'devices';
    window.tick();
  });
  await page.clock.fastForward(11000);
  measurements.aborted = await page.evaluate(() => window.aborted);
  await page.evaluate(() => {
    window.hold = '';
    window.fixture.devices[0].enabled = true;
    window.tick();
  });
  await page.waitForFunction(() => document.querySelector('[data-wg-id="b"][data-wg-action="toggle"]')?.textContent === '停用',
    null, { timeout: 2000 });
  console.log(JSON.stringify(measurements));
  assert.deepEqual(errors, []);
  assert.deepEqual(measurements, {
    liveCount: true, manual: true, liveClient: true, kickLocked: true, kickRecovered: true,
    paused: true, empty: true, stableTunnel: true,
    inserted: true, removed: true, stableLog: true, rolled: true, scrollPaused: true, scrollResumed: true,
    incompleteWeb: true, webDefaults: true, webPreservesCustom: true,
    progress: false, heightShift: 0, inFlight: 1, independent: true, manualDuringDiagnostics: true,
    stableDevice: true, updated: true, focusInserted: true, focusRemoved: true, inviteLocked: true,
    revoked: true, deviceLocked: true, toggle: true, aborted: 'devices',
  });
}

async function main() {
  const channel = process.env.TUNNEL_BROWSER_CHANNEL || (process.platform === 'win32' ? 'msedge' : undefined);
  const browser = await chromium.launch({ channel, headless: true });
  try {
    for (const width of [720, 1366]) {
      const page = await browser.newPage({ viewport: { width, height: 760 } });
      await test(page);
      await page.close();
    }
  } finally {
    await browser.close();
  }
}
main().catch(error => { console.error(error); process.exitCode = 1; });
