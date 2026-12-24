/* ============================================================
   Aurora DS · 前端运行时（服务端/客户端面板共用）
   实现设计体系要求的状态：Loading(骨架/spinner) / Empty / Error / Offline / Sync
   ============================================================ */
(function () {
  'use strict';

  /* ---------- 主题 ---------- */
  const THEME_KEY = 'tunnel-theme';
  function applyTheme(t) {
    document.documentElement.setAttribute('data-theme', t);
  }
  function initTheme() {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved) applyTheme(saved);
    else if (window.matchMedia('(prefers-color-scheme: dark)').matches) applyTheme('dark');
    document.querySelectorAll('[data-theme-toggle]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
        applyTheme(next);
        localStorage.setItem(THEME_KEY, next);
      });
    });
  }

  /* ---------- SVG 图标库 ---------- */
  const ICONS = {
    gauge: '<path d="M12 14l4-4"/><path d="M3.34 19a10 10 0 1117.32 0"/><circle cx="12" cy="14" r="1.5"/>',
    users: '<path d="M16 21v-2a4 4 0 00-4-4H6a4 4 0 00-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 00-3-3.87"/><path d="M16 3.13a4 4 0 010 7.75"/>',
    tunnel: '<path d="M4 14h16"/><path d="M4 14V8a2 2 0 012-2h12a2 2 0 012 2v6"/><path d="M6 18h.01M18 18h.01"/><path d="M9 10h6"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 11-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 11-4 0v-.09A1.65 1.65 0 009 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 11-2.83-2.83l.06-.06a1.65 1.65 0 00.33-1.82 1.65 1.65 0 00-1.51-1H3a2 2 0 110-4h.09A1.65 1.65 0 004.6 9a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 112.83-2.83l.06.06A1.65 1.65 0 009 4.6a1.65 1.65 0 001-1.51V3a2 2 0 114 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 112.83 2.83l-.06.06A1.65 1.65 0 0019.4 9a1.65 1.65 0 001.51 1H21a2 2 0 110 4h-.09a1.65 1.65 0 00-1.51 1z"/>',
    terminal: '<path d="M4 17l6-6-6-6"/><path d="M12 19h8"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    refresh: '<path d="M21 12a9 9 0 11-9-9c2.5 0 4.8 1 6.4 2.6L21 8"/><path d="M21 3v5h-5"/>',
    trash: '<path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M6 6l1 14h10l1-14"/>',
    edit: '<path d="M11 4H4v16h16v-7"/><path d="M18.5 2.5a2.12 2.12 0 013 3L12 15l-4 1 1-4z"/>',
    check: '<path d="M20 6L9 17l-5-5"/>',
    close: '<path d="M18 6L6 18M6 6l12 12"/>',
    warn: '<path d="M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z"/><path d="M12 9v4M12 17h.01"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',
    box: '<path d="M3 7h18v13H3z"/><path d="M3 7l3-4h12l3 4"/><path d="M9 12h6"/>',
    wifiOff: '<path d="M1 1l22 22"/><path d="M16.7 11.2A6 6 0 0012 9c-1 0-2 .3-2.8.7"/><path d="M5 12.5A9 9 0 0112 9"/><path d="M2 8.8A15 15 0 0112 5"/>',
    power: '<path d="M18.36 6.64a9 9 0 11-12.73 0"/><path d="M12 2v10"/>',
    logout: '<path d="M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4"/><path d="M16 17l5-5-5-5"/><path d="M21 12H9"/>',
    search: '<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>',
    copy: '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 012-2h10"/>',
    activity: '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
    download: '<path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4"/><path d="M7 10l5 5 5-5"/><path d="M12 15V3"/>',
    link: '<path d="M10 13a5 5 0 007.5.5l3-3a5 5 0 00-7-7l-1.7 1.7"/><path d="M14 11a5 5 0 00-7.5-.5l-3 3a5 5 0 007 7l1.7-1.7"/>',
  };

  function svg(name, size) {
    const d = ICONS[name];
    if (!d) return '';
    const s = size || 18;
    return '<svg width="' + s + '" height="' + s + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
      'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + d + '</svg>';
  }

  /* ---------- Toast ---------- */
  let toastHost = null;
  function ensureToastHost() {
    if (!toastHost) {
      toastHost = document.createElement('div');
      toastHost.className = 'toast-host';
      document.body.appendChild(toastHost);
    }
    return toastHost;
  }
  function toast(message, type) {
    type = type || 'info';
    const host = ensureToastHost();
    const el = document.createElement('div');
    el.className = 'toast toast--' + type;
    const icon = type === 'success' ? 'check' : type === 'error' ? 'warn' : type === 'warning' ? 'warn' : 'info';
    el.innerHTML = svg(icon) + '<span></span>';
    el.querySelector('span').textContent = message;
    host.appendChild(el);
    setTimeout(() => {
      el.classList.add('is-leaving');
      setTimeout(() => el.remove(), 240);
    }, type === 'error' ? 5000 : 3000);
  }

  /* ---------- 顶部细进度条（后台刷新用） ---------- */
  let topProgress = null;
  function ensureTopProgress() {
    if (!topProgress) {
      topProgress = document.createElement('div');
      topProgress.className = 'topbar-progress';
      topProgress.innerHTML = '<div class="progress__bar"></div>';
      document.body.appendChild(topProgress);
    }
    return topProgress;
  }
  function progressStart() { ensureTopProgress().classList.add('is-active'); }
  function progressEnd() { if (topProgress) topProgress.classList.remove('is-active'); }

  /* ---------- API ---------- */
  async function api(path, opts) {
    opts = opts || {};
    const init = {
      method: opts.method || 'GET',
      headers: Object.assign({}, opts.headers),
      credentials: 'same-origin',
      signal: opts.signal,
    };
    if (opts.body !== undefined) {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(opts.body);
    }
    const res = await fetch(path, init);
    const raw = await res.text();
    let data = null;
    if (raw) {
      try { data = JSON.parse(raw); } catch (e) { /* 服务端可能返回 text/plain 错误 */ }
    }
    const responseMessage = (data && (data.error || data.message)) || raw.trim();
    if (res.status === 401) {
      const err = new Error(responseMessage || '未登录或登录已过期');
      err.code = 401;
      throw err;
    }
    if (!res.ok) {
      const err = new Error(responseMessage || ('请求失败 (HTTP ' + res.status + ')'));
      err.code = res.status;
      throw err;
    }
    return data;
  }

  /* ---------- 离线状态 ---------- */
  let offlineBanner = null;
  function setOffline(offline) {
    if (!offlineBanner) offlineBanner = document.querySelector('[data-offline-banner]');
    if (offlineBanner) offlineBanner.classList.toggle('is-visible', offline);
    document.querySelectorAll('[data-sync-chip]').forEach((chip) => {
      const dot = chip.querySelector('.sync-dot');
      if (!dot) return;
      dot.classList.toggle('sync-dot--error', offline);
      const label = chip.querySelector('[data-sync-label]');
      if (label) label.textContent = offline ? '离线' : '在线';
    });
  }
  function initOffline() {
    const update = () => setOffline(!navigator.onLine);
    window.addEventListener('online', () => { update(); toast('网络已恢复连接', 'success'); });
    window.addEventListener('offline', update);
    update();
  }

  /* ---------- 状态渲染工具 ---------- */
  // 骨架屏（首次加载，结构已知）
  function skeletonRows(count) {
    let html = '';
    for (let i = 0; i < (count || 4); i++) {
      const w = [70, 90, 55, 80][i % 4];
      html += '<div class="sk-row"><div class="skeleton sk-avatar"></div>' +
        '<div class="sk-body"><div class="skeleton sk-line" style="width:' + w + '%;margin:0"></div></div></div>';
    }
    return html;
  }
  function skeletonStats(count) {
    let html = '';
    for (let i = 0; i < (count || 4); i++) {
      html += '<div class="stat"><div class="skeleton sk-line" style="width:50%;height:11px"></div>' +
        '<div class="skeleton sk-line" style="width:70%;height:28px;margin:0"></div></div>';
    }
    return html;
  }

  // 空状态
  function emptyState(opts) {
    opts = opts || {};
    const icon = opts.icon || 'box';
    return '<div class="empty' + (opts.compact ? ' empty--compact' : '') + '">' +
      '<div class="empty__icon">' + svg(icon, opts.compact ? 24 : 32) + '</div>' +
      '<div class="empty__title">' + escapeHtml(opts.title || '暂无内容') + '</div>' +
      (opts.desc ? '<div class="empty__desc">' + escapeHtml(opts.desc) + '</div>' : '') +
      (opts.action ? '<div class="empty__actions">' + opts.action + '</div>' : '') +
      '</div>';
  }

  // 错误状态（区块级 / 页面级）
  function errorState(opts) {
    opts = opts || {};
    return '<div class="error-state">' +
      '<div class="error-state__icon">' + svg('warn', 32) + '</div>' +
      '<div class="error-state__title">' + escapeHtml(opts.title || '内容加载失败') + '</div>' +
      '<div class="error-state__desc">' + escapeHtml(opts.desc || '服务器暂时无法响应，请稍后重试') + '</div>' +
      (opts.code ? '<div class="error-state__code">' + escapeHtml(opts.code) + '</div>' : '') +
      '<div class="error-state__actions">' +
      (opts.onRetry !== false ? '<button class="btn btn--primary btn--sm" data-retry>' + svg('refresh', 15) + '重新加载</button>' : '') +
      '</div></div>';
  }

  // 内联错误（表单字段 / 小区块）
  function inlineError(title, desc) {
    return '<div class="inline-error"><span class="inline-error__icon">' + svg('info', 16) + '</span>' +
      '<div class="inline-error__body">' +
      (title ? '<div class="inline-error__title">' + escapeHtml(title) + '</div>' : '') +
      (desc ? '<div class="inline-error__desc">' + escapeHtml(desc) + '</div>' : '') +
      '</div></div>';
  }

  /* ---------- 工具 ---------- */
  function escapeHtml(s) {
    if (s === null || s === undefined) return '';
    return String(s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  function formatBytes(b) {
    b = Number(b) || 0;
    const u = 1024;
    if (b < u) return b + ' B';
    const div = [u, u * u, u * u * u, u * u * u * u, u * u * u * u * u];
    const names = ['KB', 'MB', 'GB', 'TB', 'PB'];
    for (let i = div.length - 1; i >= 0; i--) {
      if (b >= div[i]) return (b / div[i]).toFixed(1) + ' ' + names[i];
    }
    return b + ' B';
  }
  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        () => toast('已复制到剪贴板', 'success'),
        () => toast('复制失败，请手动选择', 'error')
      );
    } else {
      const ta = document.createElement('textarea');
      ta.value = text; document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); toast('已复制到剪贴板', 'success'); }
      catch (e) { toast('复制失败', 'error'); }
      ta.remove();
    }
  }

  /* ---------- Modal ---------- */
  function openModal(id) {
    const m = document.getElementById(id);
    if (m) { m.classList.add('is-open'); document.body.style.overflow = 'hidden'; }
  }
  function closeModal(id) {
    const m = document.getElementById(id);
    if (m) { m.classList.remove('is-open'); document.body.style.overflow = ''; }
  }
  function initModals() {
    document.addEventListener('click', (e) => {
      const mask = e.target.closest('.modal-mask');
      if (mask && e.target === mask) { mask.classList.remove('is-open'); document.body.style.overflow = ''; }
      const closeBtn = e.target.closest('[data-modal-close]');
      if (closeBtn) {
        const mask2 = closeBtn.closest('.modal-mask');
        if (mask2) { mask2.classList.remove('is-open'); document.body.style.overflow = ''; }
      }
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        document.querySelectorAll('.modal-mask.is-open').forEach((m) => m.classList.remove('is-open'));
        document.body.style.overflow = '';
      }
    });
  }

  // 按钮 loading（宽度不变，防重复提交）
  function btnLoading(btn, on, text) {
    if (!btn) return;
    if (on) {
      if (!btn.dataset.origText) btn.dataset.origText = btn.innerHTML;
      btn.classList.add('btn-loading');
      btn.setAttribute('aria-busy', 'true');
      btn.setAttribute('aria-disabled', 'true');
      btn.disabled = true;
    } else {
      btn.classList.remove('btn-loading');
      btn.removeAttribute('aria-busy');
      btn.removeAttribute('aria-disabled');
      btn.disabled = false;
      if (text !== undefined) btn.innerHTML = text;
      else if (btn.dataset.origText) btn.innerHTML = btn.dataset.origText;
    }
  }

  /* ---------- 导出 ---------- */
  window.Aurora = {
    initTheme, initModals, initOffline,
    svg, toast, api,
    skeletonRows, skeletonStats, emptyState, errorState, inlineError,
    escapeHtml, formatBytes, copyText,
    openModal, closeModal, btnLoading,
    progressStart, progressEnd, setOffline,
  };

  // 尊重「减少动态效果」
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    document.querySelectorAll('.skeleton,.spinner').forEach((el) => { el.style.animation = 'none'; });
  }
})();
