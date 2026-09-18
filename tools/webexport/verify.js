/* 校验单文件 HTML 产物：
   1. 抽取所有 <script> 块，逐段做 Node 语法检查
   2. 抽取 <style> 块，检查大括号配平与关键令牌存在性
   3. 检查必要 DOM 挂载点 id 是否存在
   4. 确认没有残留的构建占位符
   5. 确认没有未转义的 </script> 提前闭合标签
*/
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const file = process.argv[2] || path.join(__dirname, '..', '..', 'webexport', 'tunnel-console.html');
const html = fs.readFileSync(file, 'utf8');

let failures = 0;
let checks = 0;
function ok(name, extra) {
  checks++;
  console.log('  [PASS] ' + name + (extra ? '  ' + extra : ''));
}
function bad(name, extra) {
  checks++; failures++;
  console.log('  [FAIL] ' + name + (extra ? '  ' + extra : ''));
}

console.log('校验目标: ' + path.resolve(file));
console.log('文件大小: ' + (html.length / 1024).toFixed(1) + ' KB\n');

/* ---------- 1. 残留占位符 ---------- */
console.log('1) 构建占位符');
const placeholders = ['__AURORA_CSS__', '__AURORA_JS__', '__APP_JS__'];
placeholders.forEach(function (p) {
  if (html.includes(p)) bad('仍存在占位符 ' + p);
  else ok('占位符已替换: ' + p);
});

/* ---------- 2. script 提前闭合 ---------- */
console.log('\n2) script 标签完整性');
const scriptOpen = (html.match(/<script[^>]*>/g) || []).length;
const scriptClose = (html.match(/<\/script>/g) || []).length;
if (scriptOpen === scriptClose) ok('script 开闭标签配平', scriptOpen + ' 对');
else bad('script 标签不配平', '开 ' + scriptOpen + ' / 闭 ' + scriptClose);

/* ---------- 3. 逐段语法检查 ---------- */
console.log('\n3) 内联脚本语法检查 (node vm.compileFunction)');
const scriptRe = /<script([^>]*)>([\s\S]*?)<\/script>/g;
let m, idx = 0;
while ((m = scriptRe.exec(html)) !== null) {
  idx++;
  const attrs = (m[1] || '').trim();
  const code = m[2];
  if (attrs.includes('src=')) { bad('第 ' + idx + ' 段引用外部脚本，违反单文件要求: ' + attrs); continue; }
  if (!code.trim()) { ok('第 ' + idx + ' 段为空，跳过'); continue; }
  try {
    new vm.Script(code, { filename: 'inline-script-' + idx + '.js' });
    ok('第 ' + idx + ' 段语法正确', '(' + (code.length / 1024).toFixed(1) + ' KB)');
  } catch (e) {
    bad('第 ' + idx + ' 段语法错误', e.message);
    const line = e.stack && e.stack.split('\n')[0];
    if (line) console.log('        ' + line);
  }
}
if (idx === 0) bad('未找到任何内联脚本');

/* ---------- 4. CSS 校验 ---------- */
console.log('\n4) 样式表校验');
const styleRe = /<style[^>]*>([\s\S]*?)<\/style>/g;
let css = '', cm;
while ((cm = styleRe.exec(html)) !== null) css += cm[1];
if (!css.trim()) bad('未找到内联样式');
else ok('已内联样式', (css.length / 1024).toFixed(1) + ' KB');

// 大括号配平
let depth = 0, line = 1, braceErr = null;
for (let i = 0; i < css.length; i++) {
  const ch = css[i];
  if (ch === '\n') line++;
  else if (ch === '{') depth++;
  else if (ch === '}') { depth--; if (depth < 0 && !braceErr) braceErr = '第 ' + line + ' 行出现多余的 }'; }
}
if (depth === 0 && !braceErr) ok('CSS 大括号配平');
else bad('CSS 大括号不配平', braceErr || ('未闭合 { 数量 ' + depth));

// 外部依赖检查：不允许 @import / url(http...)
if (/@import/.test(css)) bad('CSS 含 @import 外部依赖');
else ok('CSS 无 @import 外部依赖');
const urlRefs = css.match(/url\(\s*['"]?(https?:|\/\/)/g) || [];
if (urlRefs.length) bad('CSS 含外部 url() 引用', urlRefs.length + ' 处');
else ok('CSS 无外部 url() 引用');

// 关键设计令牌必须存在（Aurora DS）
const requiredTokens = [
  '--color-brand-primary', '--gradient-brand', '--bg-surface-elevated',
  '--text-primary', '--border-default', '--radius-lg', '--elevation-1',
  '--font-family-base', '--duration-normal', '--easing-standard'
];
const missingTokens = requiredTokens.filter(function (t) { return css.indexOf(t) === -1; });
if (missingTokens.length) bad('缺少设计令牌', missingTokens.join(', '));
else ok('设计令牌完整', requiredTokens.length + ' 项');

// 暗色主题
if (/\[data-theme="dark"\]/.test(css)) ok('包含暗色主题变量组');
else bad('缺少暗色主题变量组');

// 状态类组件（设计体系核心要求）
const stateClasses = ['.skeleton', '.spinner', '.empty', '.error-state', '.inline-error',
  '.offline-banner', '.sync-chip', '.toast', '.modal-mask', '.ui-table', '.badge'];
const missingCls = stateClasses.filter(function (c) { return css.indexOf(c) === -1; });
if (missingCls.length) bad('缺少状态组件样式', missingCls.join(', '));
else ok('状态组件样式完整', stateClasses.length + ' 类');

/* ---------- 5. 必要 DOM 挂载点 ---------- */
console.log('\n5) DOM 挂载点');
const requiredIds = [
  'loginView', 'appView', 'loginForm', 'loginBtn', 'loginError',
  'statGrid', 'statusBody', 'proxiesBody', 'proxyModal', 'proxyForm',
  'configForm', 'configMsg', 'logViewer', 'toastHost', 'topProgress',
  'navProxies', 'versionTag', 'topoServer', 'topoClient', 'topoLocal',
  'pName', 'pType', 'pLocalIP', 'pLocalPort', 'pRemotePort',
  'pCustomDomain', 'pSubDomain', 'pEnabled', 'portFields', 'domainFields',
  'cfgServerAddr', 'cfgServerPort', 'cfgToken', 'cfgDashboardPort',
  'addProxyBtn', 'autoPortBtn', 'reloadConnBtn', 'logoutBtn',
  'saveConfigBtn', 'reloadConfigBtn', 'autoScrollLogs', 'offlineRetryBtn'
];
const missingIds = requiredIds.filter(function (id) { return html.indexOf('id="' + id + '"') === -1; });
if (missingIds.length) bad('缺少元素 id', missingIds.join(', '));
else ok('元素挂载点完整', requiredIds.length + ' 个 id');

// data-* 钩子
const requiredHooks = ['data-theme-toggle', 'data-offline-banner', 'data-sync-chip',
  'data-view-panel', 'data-icon', 'data-modal-close', 'data-brand-mark'];
const missingHooks = requiredHooks.filter(function (h) { return html.indexOf(h) === -1; });
if (missingHooks.length) bad('缺少 data 钩子', missingHooks.join(', '));
else ok('data 钩子完整', requiredHooks.length + ' 项');

// 视图面板数量
const viewPanels = (html.match(/data-view-panel=/g) || []).length;
if (viewPanels === 4) ok('视图面板数量正确', '4 个（概览/映射/配置/日志）');
else bad('视图面板数量异常', '实际 ' + viewPanels + '，期望 4');

/* ---------- 6. 配置区 ---------- */
console.log('\n6) 可复用配置区');
if (/window\.TUNNEL_CONFIG\s*=/.test(html)) ok('暴露 window.TUNNEL_CONFIG 配置区');
else bad('缺少 window.TUNNEL_CONFIG 配置区');
if (/demoMode\s*:/.test(html)) ok('含 demoMode 开关');
else bad('缺少 demoMode 开关');
if (/window\.TunnelConsole\s*=/.test(html)) ok('暴露 window.TunnelConsole 集成接口');
else bad('缺少 window.TunnelConsole 集成接口');

/* ---------- 汇总 ---------- */
console.log('\n' + '='.repeat(58));
if (failures === 0) {
  console.log('全部通过：' + checks + ' 项检查，0 失败');
  process.exit(0);
} else {
  console.log('检查 ' + checks + ' 项，失败 ' + failures + ' 项');
  process.exit(1);
}
