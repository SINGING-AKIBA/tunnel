// 由 TestClientOnboardingBrowser 提供一次性隔离环境。日志不输出表单和 URL。
'use strict';
const { chromium } = require('playwright-core');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const fixture = JSON.parse(readFileSync(0, 'utf8'));
let stage = '启动浏览器';
const errors = [];
const demoInvite = 'wg1.' + 'a'.repeat(64) + '.' + 'B'.repeat(43);
const check = (ok, what) => { if (!ok) throw new Error(what); };
const step = (text) => {
  stage = text;
  console.log(text);
};

async function screenshot(page, name) {
  if (process.env.TUNNEL_PREVIEW_DIR) {
    await page.locator('.toast').first().waitFor({ state: 'detached' });
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.screenshot({ path: join(process.env.TUNNEL_PREVIEW_DIR, name + '.png'), fullPage: false });
    if (name === 'maintenance' || name === 'maintenance-small') {
      const size = page.viewportSize();
      await page.setViewportSize({ width: size.width, height: 1500 });
      await page.locator('#diagMaintenance').evaluate((el) => el.scrollIntoView({ block: 'center', behavior: 'instant' }));
      await page.locator('#diagMaintenance').screenshot({ path: join(process.env.TUNNEL_PREVIEW_DIR, name + '-editor.png') });
      await page.setViewportSize(size);
    }
  }
}

async function checkLayout(page, width, height, dark, name) {
  await page.setViewportSize({ width, height });
  await page.emulateMedia({ colorScheme: dark ? 'dark' : 'light', reducedMotion: 'reduce' });
  await page.evaluate((dark) => { document.documentElement.dataset.theme = dark ? 'dark' : 'light'; }, dark);
  await screenshot(page, name);
  const overflow = await page.evaluate(() => {
    if (document.documentElement.scrollWidth <= window.innerWidth) return '';
    return Array.from(document.querySelectorAll('body *')).filter((node) =>
      node.getBoundingClientRect().right > window.innerWidth && !node.closest('.table-wrap')
    ).map((node) => node.id || node.tagName).slice(0, 10).join(',') || 'body';
  });
  check(!overflow, name + ' 页面横向溢出 ' + overflow);
}

// 只模拟平台和 VPN 接口。二维码由服务端面板的生成器绘制，客户端实际读取图片。
// 单独的 Go 测试覆盖真实的注册、审批、设备认证和拒绝反向隧道的控制协议。
async function checkVPN(page, png) {
  let cfg = { serverAddr: '127.0.0.1', serverPort: 7000, dashboardPort: 7400, proxies: [] };
  const status = { status: 'disconnected', needsSetup: true, version: 'test' };
  const vpn = { state: 'disconnected', mode: 'app-proxy', hasHandshake: false,
    proxySocks5: '127.0.0.1:19808', proxyHttp: '127.0.0.1:19809' };
  let caps = { platform: 'linux', supportedModes: ['app-proxy', 'global'] };
  const elevationRequests = [];
  const webChecks = [];
  const rotations = [];
  const submissions = [];
  const visible = (selector) => page.locator(selector).waitFor({ state: 'visible' });
  const click = (selector) => page.locator(selector).click();
  const hidden = async (s) => check(await page.locator(s).isHidden(), s + ' 不应显示');
  const refresh = () => click('[data-refresh="wireguard"]');
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'mediaDevices', { value: undefined, configurable: true });
  });
  await page.route('**/api/**', async (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname;
    const send = (json) => route.fulfill({ json });
    if (path === '/api/status') return send(status);
    if (path === '/api/wireguard/status') return send(vpn);
    if (path === '/api/wireguard/check') {
      webChecks.push(req.method());
      return send({ ok: false, message: '隧道 DNS 未响应' });
    }
    if (path === '/api/wireguard/capabilities') return send(caps);
    if (path === '/api/wireguard/region' && req.method() === 'POST' && req.headers()['x-tunnel-region'] === 'CN') {
      return send({ ranges: ['192.0.2.0/24'] });
    }
    if (path === '/api/wireguard/elevate') {
      elevationRequests.push(req.method());
      return send({ ok: true });
    }
    if (path === '/api/proxy/list') return send({ proxies: [] });
    if (path === '/api/control/rotate-pin' && req.method() === 'POST') {
      const rotation = req.postDataJSON();
      rotations.push(rotation);
      cfg.wireguardServerFingerprint = rotation.newPin;
      return send({ ok: true, reconnecting: true });
    }
    if (path === '/api/config') {
      if (req.method() === 'GET') return send(cfg);
      cfg = req.postDataJSON().config;
      submissions.push(cfg);
      status.needsSetup = false;
      if (submissions.length === 1) {
        Object.assign(status, { status: 'retrying', lastError: 'invalid wireguard enrollment token' });
      } else if (submissions.length === 2) {
        cfg = { ...cfg, wireguardEnrollmentToken: '', wireguardOnly: true, wireguardDeviceTokenPresent: true };
        Object.assign(status, { enrolled: true, wireguardOnly: true, lastError: '' });
        vpn.state = 'pending';
      } else {
        Object.assign(vpn, { mode: cfg.wireguardMode, state: 'connected', hasHandshake: true });
      }
      return send({ reconnecting: true });
    }
    if (path === '/api/wireguard/disconnect') {
      cfg = { ...cfg, wireguardAutoConnect: false };
      Object.assign(vpn, { state: 'disconnected', hasHandshake: false });
      return send(vpn);
    }
    if (path === '/api/diagnostics') return send({});
    return route.abort();
  });
  step('模拟 VPN 状态，验证错误地址、无效邀请码与重新扫码');
  await page.reload();
  await visible('[data-sync-label]:has-text("等待设置")');
  await click('.choice[data-go="wireguard"]');
  const host = page.locator('#cfgQuickServerAddr');
  const invite = page.locator('#cfgWireGuardEnrollmentToken');
  await host.fill('http://vpn.example.test:7300');
  await click('#connectWireGuardBtn');
  await visible('#vpnFormIssue:has-text("域名")');
  await host.fill('vpn.example.test');
  await page.locator('#cfgQuickServerPort').fill('7300');
  await invite.fill('invalid');
  await click('#connectWireGuardBtn');
  await visible('#vpnFormIssue:has-text("wg1.")');
  check(submissions.length === 0, '无效设置被提交');
  await invite.fill(demoInvite.slice(0, -1) + 'C');
  await click('#connectWireGuardBtn');
  await visible('#wireguardConnectHint:has-text("已过期")');
  await hidden('#proxyAddresses');
  await click('#scanWireGuardQRBtn');
  const [chooser] = await Promise.all([page.waitForEvent('filechooser'), click('#wireguardQRImageBtn')]);
  await chooser.setFiles({ name: 'invitation.png', mimeType: 'image/png', buffer: png });
  await page.locator('#wireguardQRScanner').waitFor({ state: 'hidden' });
  check(await invite.inputValue() === demoInvite, '扫码结果与示例邀请码不一致');
  await click('#connectWireGuardBtn');
  await visible('#wireguardConnectHint:has-text("等待管理员批准")');
  await hidden('#cancelEnrollment');
  check(submissions[1]?.wireguardEnrollmentToken === demoInvite &&
    submissions[1].serverAddr === 'vpn.example.test' && submissions[1].serverPort === 7300 &&
    submissions[1].wireguardMode === 'app-proxy' && submissions[1].wireguardAutoConnect, 'VPN 设置不完整');
  await hidden('#proxyAddresses');
  step('验证仅代理设备不能发布，握手前不显示可复制地址');
  await click('[data-view="proxies"]');
  await visible('#shareLocked:has-text("仅获准")');
  for (const s of ['#shareSetup', '#quickShare', '#addProxyBtn', '#shareList']) await hidden(s);
  status.status = 'online';
  vpn.state = 'connected';
  await click('[data-view="wireguard"]');
  await visible('#wireguardConnectHint:has-text("等待 VPN 握手")');
  await hidden('#proxyAddresses');
  check(!await page.locator('#wireguardStatusBody tr:has-text("SOCKS5")').count(), '握手前详情披露了未就绪的地址');
  vpn.hasHandshake = true;
  vpn.lastHandshake = new Date().toISOString();
  await refresh();
  await visible('#proxyAddresses');
  await hidden('#vpnInviteFields');
  await checkLayout(page, 1366, 820, false, 'vpn-ready');
  check(await page.evaluate(() => {
    const main = document.querySelector('.main');
    const style = getComputedStyle(main);
    const available = main.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
    const cards = document.querySelectorAll('[data-view-panel="wireguard"] > .card');
    return cards.length >= 3 && Array.from(cards).every(card =>
      Math.abs(card.getBoundingClientRect().width - available) <= 1);
  }), '已连接页面卡片未占满桌面可用内容区');
  await click('#wireguardStatusCard summary');
  await checkLayout(page, 320, 720, false, 'vpn-ready-small');
  check(await page.locator('#wireguardStatusBody tr:has-text("SOCKS5") td:last-child').evaluate(cell => {
    const text = document.createRange();
    text.selectNodeContents(cell);
    return text.getClientRects().length === 1 && cell.scrollWidth <= cell.clientWidth;
  }), '小屏状态表中的代理地址被截断或拆行');
  await click('#wireguardStatusCard summary');
  await checkLayout(page, 375, 812, true, 'vpn-ready-mobile');
  for (const [id, value] of [['socksAddress', vpn.proxySocks5], ['httpAddress', vpn.proxyHttp]]) {
    await click('[data-copy-field="' + id + '"]');
    check(await page.evaluate(() => window.lastCopy) === value, '代理地址不是实际返回的监听地址');
  }
  step('模拟握手过期和切换失败，核对实际生效的代理模式');
  Object.assign(vpn, { state: 'reconnecting', hasHandshake: false });
  await refresh();
  await visible('#wireguardConnectHint:has-text("重新握手")');
  await hidden('#proxyAddresses');
  await visible('#disconnectWireGuardBtn');
  Object.assign(vpn, { state: 'connected', hasHandshake: true, lastError: '全局模式切换失败' });
  await refresh();
  await visible('#wireguardConnectHint[data-tone="error"]:has-text("当前仍使用应用代理")');
  await visible('#proxyAddresses');
  vpn.lastError = '';
  step('验证手动断开、已注册设备免扫码重连、Linux 模式和 Windows 提权提示');
  await click('#disconnectWireGuardBtn');
  await visible('#wireguardConnectHint:has-text("代理已断开")');
  await hidden('#proxyAddresses');
  Object.assign(vpn, { state: 'error', cleanupPending: true, lastError: 'restore failed' });
  await refresh();
  await visible('#wireguardConnectHint:has-text("网络设置尚未恢复")');
  await visible('#disconnectWireGuardBtn');
  Object.assign(vpn, { state: 'disconnected', cleanupPending: false, lastError: '' });
  await refresh();
  await visible('#wireguardConnectHint:has-text("代理已断开")');
  await hidden('#disconnectWireGuardBtn');
  await invite.fill(demoInvite);
  await click('#connectWireGuardBtn');
  await visible('#vpnFormIssue:has-text("请留空邀请码")');
  check(submissions.length === 2, '同一服务器重复扫码不应覆盖已注册设备');
  await invite.fill('');
  await page.locator('#cfgWireGuardMode').selectOption('global');
  await click('#connectWireGuardBtn');
  await visible('#vpnNextHint:has-text("全局代理已开启")');
  check(submissions[2].wireguardMode === 'global' && !submissions[2].wireguardEnrollmentToken,
    '重连时未保留全局代理选项，或错误复用邀请码');
  await hidden('#proxyAddresses');
  await click('#disconnectWireGuardBtn');
  await visible('#wireguardConnectHint:has-text("代理已断开")');
  caps = { platform: 'windows', supportedModes: ['app-proxy'], globalNeedsElevation: true,
    systemProxy: { supported: true, active: true } };
  await page.reload();
  await click('.choice[data-go="wireguard"]');
  await visible('#connectWireGuardBtn:enabled');
  check(await page.locator('#cfgWireGuardModeGlobal').isDisabled(), '无全局模式时仍可选择全局');
  await hidden('#vpnPlatform');
  await hidden('#elevateVPN');
  await visible('#vpnProxyHint:has-text("已检测到系统代理")');
  step('验证混合端口、地区规则导入和已有代理接管确认');
  await page.locator('#vpnSystemProxy').selectOption('pac');
  await click('#vpnProxyAdvanced summary');
  await page.locator('#vpnSocksPort').fill('11808');
  await page.locator('#vpnHTTPPort').fill('11808');
  await page.locator('#vpnDirect').fill('example.com,192.168.1.0/24');
  page.once('dialog', dialog => dialog.accept());
  await click('#vpnImportCN');
  await visible('#vpnCNStatus:has-text("已选 1 个 CN 网段")');
  await checkLayout(page, 320, 720, false, 'vpn-mixed-small');
  page.once('dialog', dialog => dialog.dismiss());
  await click('#connectWireGuardBtn');
  check(submissions.length === 3, '取消接管后仍提交了系统代理设置');
  page.once('dialog', dialog => dialog.accept());
  await click('#connectWireGuardBtn');
  await visible('#proxyAddresses');
  const accepted = submissions[3];
  check(accepted?.confirmReplaceProxy && accepted.wireguardProxySocks5Addr === '127.0.0.1:11808' &&
    accepted.wireguardProxyHttpAddr === accepted.wireguardProxySocks5Addr &&
    accepted.wireguardProxyPolicy.system === 'pac' && accepted.wireguardProxyPolicy.direct === 'example.com,192.168.1.0/24' &&
    accepted.wireguardProxyPolicy.cnIPv4 === '192.0.2.0/24', '混合端口、分流或确认丢失');
  await click('#disconnectWireGuardBtn');
  await visible('#wireguardConnectHint:has-text("代理已断开")');
  cfg = { ...cfg, wireguardMode: 'global', wireguardProxyPolicy: {}, confirmReplaceProxy: false };

  step('模拟 Windows 试用全局模式和提权确认，不触发系统提权');
  caps = { platform: 'windows', supportedModes: ['app-proxy', 'global'], globalNeedsElevation: true, canElevate: true };
  await page.reload();
  await click('.choice[data-go="wireguard"]');
  await visible('#elevateVPN');
  await page.locator('#cfgWireGuardMode').selectOption('app-proxy');
  await visible('#connectWireGuardBtn:enabled');
  await hidden('#elevateVPN');
  await page.locator('#cfgWireGuardMode').selectOption('global');
  await visible('#vpnPlatform:has-text("暂时中断服务分享")');
  check(await page.locator('#connectWireGuardBtn').isDisabled(), '未提权时不能连接');
  await checkLayout(page, 320, 620, false, 'vpn-elevate-small');
  page.once('dialog', (dialog) => dialog.dismiss());
  await click('#elevateVPN');
  check(elevationRequests.length === 0, '取消重启仍发起提权');
  page.once('dialog', (dialog) => dialog.accept());
  await click('#elevateVPN');
  await visible('#vpnPlatform:has-text("正在重启")');
  check(elevationRequests.length === 1 && elevationRequests[0] === 'POST', '提权请求应只提交一次');

  caps = { ...caps, globalNeedsElevation: false, canElevate: false };
  await page.reload();
  await click('.choice[data-go="wireguard"]');
  await visible('#connectWireGuardBtn:enabled');
  await hidden('#elevateVPN');
  await page.locator('#cfgWireGuardMode').selectOption('global');
  await visible('#wireguardModeHint:has-text("Windows 全局模式为试用功能")');
  page.once('dialog', (dialog) => dialog.dismiss());
  await click('#connectWireGuardBtn');
  check(submissions.length === 4, '取消 Windows 全局模式后仍然提交设置');
  page.once('dialog', (dialog) => dialog.accept());
  await click('#connectWireGuardBtn');
  await visible('#vpnNextHint:has-text("全局代理已开启")');
  check(submissions[4]?.wireguardMode === 'global' && submissions[4].confirmWindowsGlobal && !submissions[4].wireguardEnrollmentToken,
    'Windows 试用全局模式没有使用现有设备身份');
  await visible('#vpnCheckBtn');
  await visible('#vpnTitle:has-text("网页访问待验证")');
  check(webChecks.length === 0, '握手不应自动向外部站点发送检测请求');
  await click('#vpnCheckBtn');
  await visible('#vpnCheckResult[data-tone="error"]:has-text("隧道 DNS 未响应")');
  await visible('#vpnTitle:has-text("HTTPS 检测未通过")');
  await refresh();
  await visible('#vpnTitle:has-text("HTTPS 检测未通过")');
  await checkLayout(page, 320, 720, false, 'vpn-check-small');
  check(webChecks.length === 1 && webChecks[0] === 'POST', '手动检测应只发送一次 POST');
  Object.assign(vpn, { state: 'reconnecting', hasHandshake: false });
  await refresh();
  await visible('#wireguardConnectHint:has-text("重新握手")');
  await hidden('#vpnCheckBtn');
  check(await page.locator('#vpnCheckResult').textContent() === '', '连接中断后应清除上次检测结果');
  await hidden('#proxyAddresses');

  step('已注册设备只在用户确认后单独验证新指纹，未完成注册仍使用邀请绑定');
  await page.setViewportSize({ width: 1366, height: 820 });
  const oldPin = 'a'.repeat(64), newPin = 'b'.repeat(64);
  Object.assign(cfg, { dashboardUser: 'admin', logLevel: 'info', wireguardDeviceId: 'desktop',
    wireguardServerFingerprint: oldPin, wireguardDeviceTokenPresent: true });
  await page.reload();
  await click('[data-view="config"]');
  const field = page.locator('#cfgControlPin');
  await page.waitForFunction(pin => document.querySelector('#cfgControlPin').value === pin, oldPin);
  check(await field.isEditable(), '已注册设备无法编辑指纹');
  await field.fill(newPin.toUpperCase());
  page.once('dialog', dialog => dialog.dismiss());
  await click('#saveConfigBtn');
  check(!rotations.length, '取消后仍提交指纹');
  page.once('dialog', dialog => dialog.accept());
  await click('#saveConfigBtn');
  await visible('#configMsg:has-text("配置已保存")');
  const change = rotations[0];
  check(rotations.length === 1 && change.confirmed && change.oldPin === oldPin && change.newPin === newPin &&
    change.deviceId === 'desktop' && !change.token && submissions.length === 5, '指纹更新意外提交了其他设置');
  Object.assign(cfg, { wireguardEnrollmentToken: '********', wireguardDeviceTokenPresent: false });
  await click('#reloadConfigBtn');
  await visible('#controlPinHint:has-text("邀请码绑定")');
  check(!await field.isEditable(), '待消费的邀请码允许修改指纹');
}

// 只向本次测试的回环监听发送固定工具申请，实际的 DNS 操作在面板中拒绝。
async function requestDNS(token) {
  const req = require('node:http').request({
    hostname: '127.0.0.1', port: fixture.mcpPort, method: 'POST', path: '/mcp',
    headers: { Host: 'mcp.example.test', 'X-Forwarded-Proto': 'https', Authorization: 'Bearer ' + token,
      'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    signal: AbortSignal.timeout(7000),
  });
  const reply = new Promise((resolve, reject) => {
    req.on('error', reject);
    req.on('response', async (res) => {
      try {
        let data = '';
        for await (const buf of res) data += buf;
        resolve(res.statusCode === 200 && JSON.parse(data).result?.isError !== true && data.includes('确认'));
      } catch { reject(new Error('刷新申请响应异常')); }
    });
  });
  req.end(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'request_dns_flush', arguments: {} } }));
  check(await reply, '本机未接收刷新申请');
}

async function checkDiagnostics(user) {
  step('验证公网 MCP 授权时长、永久确认、令牌合并和本机撤销');
  const field = (id) => user.locator('#diag' + id);
  await user.locator('[data-view="diagnostics"]').click();
  await field('Start').waitFor();
  check(await field('Duration').inputValue() === '1h', '原有授权时长发生变化');
  await field('Mode').selectOption('start');
  check(await field('Public').isHidden() && await field('Port').isVisible(), '本机配对混入公网配置');
  await field('Mode').selectOption('startPublic');
  await field('Name').fill('前台电脑');
  await field('AllowDNS').check();
  await field('Duration').selectOption('permanent');
  check(await field('Start').isDisabled() && !await field('AllowDNS').isChecked(), '永久授权不应允许刷新申请');
  await checkLayout(user, 375, 812, true, 'diagnostics-mobile');
  await checkLayout(user, 1366, 820, false, 'diagnostics');
  await field('ConfirmPermanent').check();
  await field('Password').fill(fixture.password);
  await field('Start').click();
  await field('CopyToken').waitFor();
  check((await field('State').textContent()).includes('永久只读'), '永久授权显示错误');
  await field('CopyToken').click();
  const token = await user.evaluate(() => window.lastCopy);
  check(/^[a-f0-9]{16}\.[a-f0-9]{64}$/.test(token), '永久令牌复制失败');
  const fake = 'a'.repeat(16) + '.' + '0'.repeat(64);
  let sent = false;
  user.on('request', (req) => { if (req.postData()?.includes(fake) || req.url().includes(fake)) sent = true; });
  await field('Group').locator('summary').click();
  for (const part of [token, token, fake]) {
    await field('Part').fill(part);
    await field('AddPart').click();
  }
  await field('CopyGroup').click();
  check(await user.evaluate((want) => window.lastCopy === want, token + '~' + fake), '合并结果错误');
  check(!sent && await field('CopyGroup').isDisabled() && !await field('Part').inputValue(), '合并过程泄漏或保留了令牌');
  await user.locator('[data-view="home"]').click();
  await user.locator('[data-view="diagnostics"]').click();
  check(await field('CopyToken').isHidden(), '离开后仍能复制凭据');
  await field('Stop').click();
  await field('Form').waitFor();
  step('验证临时运维清单、本机确认和撤销，不执行安装');
  await field('Duration').selectOption('15m');
  await field('AllowMaintenance').check();
  await field('Mapping').locator('option:nth-child(2)').waitFor({ state: 'attached' });
  check(await field('Start').isDisabled(), '允许空白运维清单');
  if (await field('SoftwareID').isEnabled()) {
    await field('SoftwareAction').selectOption('check');
    const id = await field('SoftwareID').getAttribute('placeholder');
    const second = await field('Manager').inputValue() === 'winget' ? 'VideoLAN.VLC' : 'curl';
    for (const invalid of [id + ', ' + id, id + ', ../invalid', Array(17).fill(id).join(',')]) {
      await field('SoftwareID').fill(invalid);
      await field('AddSoftware').click();
      check(await field('Plan').locator('li').count() === 0, '无效批次被部分接受');
    }
    await field('SoftwareID').fill(id + '， ' + second);
    await field('AddSoftware').click();
    check((await field('Plan').textContent()).includes('查版本') && await field('Plan').locator('li').count() === 2,
      '未批量加入版本查询任务');
  }
  await field('Mapping').selectOption({ index: 1 });
  await field('AddMapping').click();
  check(await field('Start').isDisabled(), '缺少本机确认仍可授权');
  await checkLayout(user, 1366, 920, false, 'maintenance');
  await checkLayout(user, 320, 740, true, 'maintenance-small');
  await field('ConfirmMaintenance').check();
  await field('Plan').locator('button').first().click();
  check(await field('Start').isDisabled() && !await field('ConfirmMaintenance').isChecked(), '清单变化未撤销确认');
  await field('Duration').selectOption('permanent');
  check(await field('Plan').locator('li').count() === 0 && !await field('AllowMaintenance').isChecked(), '永久只读保留了变更授权');
  await field('Duration').selectOption('15m');
  await field('AllowMaintenance').check();
  await field('Mapping').selectOption({ index: 1 });
  await field('AddMapping').click();
  await field('ConfirmMaintenance').check();
  await field('Password').fill(fixture.password);
  await field('Start').click();
  await field('Progress').waitFor();
  check((await field('Progress').textContent()).includes('待提交'), '授权后应等待 AI 选择任务');
  await checkLayout(user, 1366, 860, false, 'maintenance-authorized');
  await field('Stop').click();
  await field('Form').waitFor();
  check(await field('Progress').isHidden() && !await field('AllowMaintenance').isChecked(), '撤销后保留运维权限');
  step('通过回环反代发出 DNS 申请，在客户端拒绝，确认未运行系统操作');
  await field('Duration').selectOption('15m');
  await field('AllowDNS').check();
  await field('Password').fill(fixture.password);
  await field('Start').click();
  await field('CopyToken').click();
  await requestDNS(await user.evaluate(() => window.lastCopy));
  await user.locator('[data-refresh="diagnostics"]').click();
  await field('Decision').waitFor();
  await checkLayout(user, 320, 620, true, 'diagnostics-request-small');
  await checkLayout(user, 1366, 820, false, 'diagnostics-request');
  await field('Deny').click();
  await field('Decision').waitFor({ state: 'hidden' });
  check((await field('History').textContent()).includes('已拒绝'), '未显示拒绝结果');
  await field('Stop').click();
  await field('Form').waitFor();
}

async function run() {
  const channel = process.env.TUNNEL_BROWSER_CHANNEL || (process.platform === 'win32' ? 'msedge' : undefined);
  const browser = await chromium.launch({ channel, headless: true });
  try {
    const context = await browser.newContext({ viewport: { width: 1366, height: 820 }, reducedMotion: 'reduce' });
    context.setDefaultTimeout(12000);
    context.on('page', (page) => page.on('pageerror', (e) => errors.push(e.name)));
    const user = await context.newPage();
    await user.addInitScript(() => Object.defineProperty(navigator, 'clipboard', {
      configurable: true, value: { writeText: async (value) => { window.lastCopy = value; } },
    }));
    const visible = (selector) => user.locator(selector).waitFor({ state: 'visible' });
    const click = (selector) => user.locator(selector).click();
    const fill = (selector, value) => user.locator(selector).fill(String(value));
    const home = () => click('.guided:visible [data-go="home"]');
    step('首次启动进入双入口，校验桌面、窄屏和深色模式');
    await user.goto(fixture.launch);
    await visible('#homeTitle');
    await visible('[data-sync-label]:has-text("等待设置")');
    check(!user.url().includes('#'), '片段未清除');
    check(await user.locator('.choice').count() === 2, '入口数量不符');
    await checkLayout(user, 1366, 820, false, 'home');
    await checkLayout(user, 320, 620, false, 'home-small');
    await checkLayout(user, 375, 812, false, 'home-mobile');
    await click('#moreMenu');
    await visible('#quitBtn');
    await user.keyboard.press('Escape');
    await checkLayout(user, 812, 375, true, 'home-wide');
    await checkLayout(user, 1024, 768, true, 'home-dark');
    await click('.choice[data-go="wireguard"]');
    await visible('#wireguardForm');
    check(await user.locator('#cfgQuickServerPort').inputValue() === '7000', '控制端口无默认值');
    check(await user.locator('#cfgQuickServerAddr').inputValue() === '', '首次启动不应显示默认回环服务器');
    await checkLayout(user, 375, 812, true, 'vpn-mobile');
    await checkLayout(user, 1366, 820, false, 'vpn');
    step('通过真实配置接口保存隧道 DNS，检查回显及清空恢复默认值');
    const dns = user.locator('#cfgWireGuardDNSServers');
    await click('#vpnAdvanced summary');
    const defaultDNS = await dns.inputValue();
    check(defaultDNS, '首次加载未显示默认 DNS');
    await dns.fill('10.0.0.53，10.0.0.54 10.0.0.55,10.0.0.56');
    await click('#saveWireGuardBtn');
    await visible('#saveWireGuardBtn:enabled');
    check(await dns.inputValue() === '10.0.0.53, 10.0.0.54, 10.0.0.55, 10.0.0.56', '保存后 DNS 顺序或分隔符错误');
    await dns.fill('');
    await click('#saveWireGuardBtn');
    await visible('#saveWireGuardBtn:enabled');
    check(await dns.inputValue() === defaultDNS, '清空后未恢复默认 DNS');
    await click('#vpnAdvanced summary');
    await home();

    step('管理员在未启用 MCP 时读取控制指纹');
    const admin = await context.newPage();
    await admin.goto(fixture.server);
    await admin.locator('#pwd').fill(fixture.admin);
    await admin.locator('#loginBtn').click();
    await admin.locator('[data-view="config"]').click();
    await admin.locator('#loadControlPin').click();
    await admin.locator('#mcpPin').waitFor();
    const pin = await admin.locator('#mcpPin').inputValue();
    check(/^[0-9a-f]{64}$/.test(pin), '没有有效指纹');
    check(!await admin.locator('#mcpEnabled').isChecked(), '不应开启 MCP');
    const png = await admin.evaluate((text) => {
      const node = document.createElement('div');
      new QRCode(node, { text, width: 320, height: 320, correctLevel: QRCode.CorrectLevel.M });
      return node.querySelector('canvas').toDataURL().split(',')[1];
    }, demoInvite);
    await admin.locator('#mcpEnabled').check();
    await admin.locator('#mcpMode').selectOption('proxy');
    await admin.locator('#mcpURL').fill('https://mcp.example.test');
    await admin.locator('#mcpPort').fill(String(fixture.mcpPort));
    await admin.locator('#mcpSave').click();
    await admin.locator('#mcpState:has-text("监听中")').waitFor();
    await admin.close();

    step('真实控制连接报告服务端未启用 VPN，放弃未完成的邀请后可改选分享');
    // 只模拟是否已提权。临时服务端未配置 VPN，注册阶段即会拒绝，不会创建网卡。
    const capsRoute = '**/api/wireguard/capabilities';
    await user.route(capsRoute, (route) => route.fulfill({ json: { platform: 'windows', supportedModes: ['app-proxy'] } }));
    await user.reload();
    await visible('[data-sync-label]:has-text("等待设置")');
    await click('.choice[data-go="wireguard"]');
    await fill('#cfgQuickServerAddr', '127.0.0.1');
    await fill('#cfgQuickServerPort', fixture.controlPort);
    await fill('#cfgWireGuardEnrollmentToken', 'wg1.' + pin + '.' + 'A'.repeat(43));
    await click('#vpnAdvanced summary');
    await dns.fill('10.0.0.57 10.0.0.58');
    await click('#vpnAdvanced summary');
    await click('#connectWireGuardBtn');
    await visible('#wireguardConnectHint:has-text("还没有准备好 VPN")');
    check(await dns.inputValue() === '10.0.0.57, 10.0.0.58', '连接时未保存高级配置中的 DNS');
    await click('[data-view="proxies"]');
    await visible('#shareLocked:has-text("注册还没有完成")');
    await click('#backToInvite');
    user.once('dialog', (dialog) => dialog.accept());
    await click('#cancelEnrollment');
    await visible('#homeTitle');
    await visible('[data-sync-label]:has-text("等待设置")');
    await user.unroute(capsRoute);

    step('配置分享权限及 TLS，确认未提交无效表单');
    await click('[data-go="proxies"]');
    await visible('#shareSetup');
    check(!await user.locator('#shareHost').inputValue() && !await user.locator('#sharePin').inputValue(),
      '未配置发布权限时不应沿用已取消的 VPN 地址或指纹');
    check(await user.locator('#addProxyBtn').isHidden(), '新设备不应跳过首次设置');
    await checkLayout(user, 375, 812, false, 'share-mobile');
    await checkLayout(user, 1366, 820, false, 'share-setup');
    await click('#saveShareServer');
    await visible('#shareSetupError:has-text("域名")');
    await fill('#shareHost', '127.0.0.1');
    await fill('#sharePort', fixture.controlPort);
    await fill('#shareToken', fixture.token);
    await fill('#sharePin', pin);
    await click('#saveShareServer');
    await visible('#quickShare');
    await click('#addProxyBtn');
    await visible('#proxyModal.is-open');
    check(await user.locator('#pTemplate option').count() >= 22, '高级模板缺失');
    await user.keyboard.press('Escape');
    await fill('#shareLocal', fixture.localPort);
    await click('#publishBtn');
    await visible('#shareError:has-text("确认")');
    await user.locator('#shareConfirm').check();
    await checkLayout(user, 1366, 820, false, 'share-confirm');
    step('自动分配并访问经真实隧道转发的网页');
    // 刻意让状态刷新先于刚保存的映射清单返回，复现两次请求交错的情况。
    let release;
    const gate = new Promise((resolve) => { release = resolve; });
    const waitForList = async (route) => { await gate; await route.continue(); };
    await user.route('**/api/proxy/list', waitForList);
    try {
      await click('#publishBtn');
      await user.waitForFunction(() => !document.getElementById('shareConfirm').checked);
      await user.evaluate(() => {
        const stamp = new MutationObserver(() => { stamp.disconnect(); window.didRenderShare = true; });
        stamp.observe(document.getElementById('shareSummary'), { childList: true });
        document.dispatchEvent(new Event('visibilitychange'));
      });
      await user.waitForFunction(() => window.didRenderShare);
    } finally {
      release();
    }
    await visible('#shareLink');
    await user.unroute('**/api/proxy/list', waitForList);
    const address = await user.locator('#shareAddress').textContent();
    const target = new URL(address);
    check(target.hostname === '127.0.0.1' && +target.port >= 41001 && +target.port <= 42000, '未返回实际端口');
    await click('[data-copy-field="shareAddress"]');
    check(await user.evaluate(() => window.lastCopy) === address, '复制的地址不匹配');
    const result = await fetch(address, { signal: AbortSignal.timeout(5500) });
    check(await result.text() === 'tunnel-local-preview', '访客未收到本机网页内容');
    await checkLayout(user, 375, 812, true, 'share-result-mobile');
    check(await user.locator('#proxiesBody .table-wrap').evaluate((el) => el.scrollWidth <= el.clientWidth),
      '窄屏映射列表需要横向滚动');
    check(await user.locator('#proxiesBody .switch').evaluate((el) => el.offsetWidth >= 44), '启用控件过小');
    await checkLayout(user, 1366, 820, false, 'share-result');
    step('停止分享后确认原端口关闭，检查高级页面与重新登录');
    await click('#stopShare');
    await visible('#shareOutcome:has-text("停止分享")');
    await delay(300);
    const open = await fetch(address, { signal: AbortSignal.timeout(1500) }).then(() => true, () => false);
    check(!open, '停止后仍能访问已分享的端口');
    await checkDiagnostics(user);
    for (const view of ['config', 'logs', 'overview', 'home']) {
      await click('[data-view="' + view + '"]');
      await visible('[data-view-panel="' + view + '"]');
    }
    await click('#logoutBtn');
    await visible('#accessPath');
    await checkLayout(user, 375, 812, false, 'login-mobile');
    await checkLayout(user, 1366, 820, false, 'login');
    await fill('#pwd', fixture.password);
    await click('#loginBtn');
    await visible('#homeTitle');
    await checkVPN(user, Buffer.from(png, 'base64'));
    check(errors.length === 0, '面板发生 JavaScript 异常 ' + errors.join(','));
  } finally {
    await browser.close();
  }
}
run().catch((err) => {
  const reason = String(err.message).split('\n')[0].replace(/https?:\/\/\S+/g, '[地址]');
  console.error(stage, err.name, reason, errors);
  process.exitCode = 1;
});
