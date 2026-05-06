/* ═══════════════════════════════════════════════════════════════════════
   Shared client utilities — toast, fetch wrapper, formatters.
   ═══════════════════════════════════════════════════════════════════════ */
'use strict';

const $  = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const escapeHtml = s => String(s ?? '').replace(/[&<>"']/g, c => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
}[c]));

async function api(path, opts = {}) {
  const headers = { 'Accept': 'application/json', ...(opts.headers || {}) };
  let body = opts.body;
  if (body && !(body instanceof FormData) && typeof body !== 'string') {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(body);
  }
  const res = await fetch(path, {
    method: opts.method || (body ? 'POST' : 'GET'),
    headers,
    body,
    credentials: 'same-origin',
    cache: 'no-store',
  });
  let data = null;
  try { data = await res.json(); } catch (_) {}
  if (!res.ok) {
    const err = new Error((data && data.error) || `HTTP ${res.status}`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data || {};
}

/* Toast ───────────────────────────────────────────────────────────────── */
function ensureToastWrap() {
  let w = document.querySelector('.toast-wrap');
  if (!w) {
    w = document.createElement('div');
    w.className = 'toast-wrap';
    document.body.appendChild(w);
  }
  return w;
}

const ICONS = {
  success: '<i class="fa-solid fa-check"></i>',
  error:   '<i class="fa-solid fa-xmark"></i>',
  info:    '<i class="fa-solid fa-info"></i>',
};

function toast(msg, kind = 'info', timeout = 3200) {
  const wrap = ensureToastWrap();
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.innerHTML = `<div class="toast-ico">${ICONS[kind] || ICONS.info}</div><div>${escapeHtml(msg)}</div>`;
  wrap.appendChild(el);
  setTimeout(() => {
    el.classList.add('toast-out');
    setTimeout(() => el.remove(), 380);
  }, timeout);
}

/* Format helpers ──────────────────────────────────────────────────────── */
function fmtDate(ts) {
  if (!ts) return '—';
  const d = new Date(Number(ts));
  return d.toLocaleString();
}
function fmtDuration(ms) {
  if (ms <= 0) return 'Süresi doldu';
  const sec = Math.floor(ms / 1000);
  const days = Math.floor(sec / 86400);
  const hours = Math.floor((sec % 86400) / 3600);
  const mins = Math.floor((sec % 3600) / 60);
  if (days > 0) return `${days} gün ${hours} saat`;
  if (hours > 0) return `${hours} saat ${mins} dk`;
  return `${mins} dk`;
}

/* Copy to clipboard ───────────────────────────────────────────────────── */
async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast('Panoya kopyalandı', 'success', 1600);
  } catch (_) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); toast('Kopyalandı', 'success', 1600); }
    catch (_) { toast('Kopyalama başarısız', 'error'); }
    ta.remove();
  }
}

/* Avatar initials ─────────────────────────────────────────────────────── */
function initials(name) {
  if (!name) return '?';
  const parts = String(name).trim().split(/\s+/);
  return (parts[0][0] + (parts[1]?.[0] || '')).toUpperCase();
}

function renderAvatar(user, size = '') {
  const sz = size === 'sm' ? 'avatar-sm' : size === 'md' ? 'avatar-md' : '';
  if (user?.profile_photo) {
    return `<div class="avatar ${sz}"><img src="${escapeHtml(user.profile_photo)}" alt=""></div>`;
  }
  return `<div class="avatar ${sz}">${escapeHtml(initials(user?.display_name || user?.username || '?'))}</div>`;
}

/* Aurora background — auto-injects on every page ─────────────────────── */
(function injectAurora() {
  if (document.querySelector('.aurora')) return;
  const a = document.createElement('div');
  a.className = 'aurora';
  a.innerHTML = '<div class="blob3"></div>';
  document.body.prepend(a);
})();

/* Subtle haptic-like "tap" effect on buttons ─────────────────────────── */
document.addEventListener('click', (e) => {
  const btn = e.target.closest('.btn, .copy-row button, .nav-link');
  if (!btn) return;
  btn.style.transform = 'scale(0.96)';
  setTimeout(() => { btn.style.transform = ''; }, 130);
}, { passive: true });

/* Expose ───────────────────────────────────────────────────────────────── */
window.App = {
  $, $$, api, toast, escapeHtml,
  fmtDate, fmtDuration, copyText,
  initials, renderAvatar,
};
