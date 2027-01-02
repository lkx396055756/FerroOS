// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Frontend Automated Verification Suite (node --test)
// Verifies zero-dependency build & gzip roundtrip integrity,
// 9-domain x 45-route registry alignment, anti-false-green & replay write guards,
// zero AI/MCP artifacts, and zero external CDN/font URLs.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

import { build } from '../../package/zte/ferro-web/scripts/build.mjs';
import { BESPOKE_SVG_KEYS, renderBespokeSvg } from '../../package/zte/ferro-web/src/lib/bespoke-svgs.js';
import { fmtHwOffloadRatio, renderReceiptBadge } from '../../package/zte/ferro-web/src/lib/ui-kit.js';
import { createRing, memoryShares, offloadPercent } from '../../package/zte/ferro-web/src/lib/ring.js';
import { createStore } from '../../package/zte/ferro-web/src/lib/store.js';
import { applySseEventToStore } from '../../package/zte/ferro-web/src/lib/sse-reducer.js';
import { extractSys } from '../../package/zte/ferro-web/src/views/overview/sys-selectors.js';
import {
  createApiClient,
  ApiError,
  normalizeTxPayload,
  isTxPending,
  isTxFailed,
  isTxTerminal,
  formatTxDomains,
} from '../../package/zte/ferro-web/src/lib/api.js';
import { openMihomoUpload, uploadMihomo } from '../../package/zte/ferro-web/src/lib/mihomo-upload.js';
import { createSseClient } from '../../package/zte/ferro-web/src/lib/sse.js';
import {
  NAV_DOMAINS,
  SIDEBAR_SUBMENUS,
  getAllCanonicalRoutes,
  getSearchableRoutes,
  parseHash,
  isSubVisibleForCaps,
  filterSubmenusForCaps,
  filterDomainsForCaps,
  defaultRouteForDomain,
  resolveRouteTitle,
  resolveSidebarDomain,
  resolveSidebarSubItem,
} from '../../package/zte/ferro-web/src/lib/router.js';
import { createNpuPanel } from '../../package/zte/ferro-web/src/views/traffic/npu.js';
import { renderView as renderOverviewView, pickPrimaryWanSnapshot } from '../../package/zte/ferro-web/src/views/overview/index.js';
import { renderView as renderClientsView } from '../../package/zte/ferro-web/src/views/clients/index.js';
import { renderView as renderTrafficView } from '../../package/zte/ferro-web/src/views/traffic/index.js';
import { renderIkuaiPoliciesTab } from '../../package/zte/ferro-web/src/views/traffic/ikuai.js';
import { createAppMultiPicker } from '../../package/zte/ferro-web/src/lib/app-picker.js';
import { matchAppIdentity } from '../../package/zte/ferro-web/src/lib/app-icons-map.js';
import {
  devNorm,
  devMeta,
  normalizeDevices,
  candidatePhysicalPorts,
  validateDeviceName,
  renderInterfacesTab,
} from '../../package/zte/ferro-web/src/views/wan/interfaces.js';
import {
  resolveRadios,
  bandOf,
  pickPrimarySsid,
  pickPrimaryMlo,
  resolveMlo,
  evaluateMloPoll,
  renderRadiosTab,
} from '../../package/zte/ferro-web/src/views/wireless/radios.js';
import { mountAppShell, ROUTE_TOPIC_MAP, topicsForRoute } from '../../package/zte/ferro-web/src/shell/app-shell.js';
import { renderMultiwanTab } from '../../package/zte/ferro-web/src/views/wan/multiwan.js';
import { renderSetupWizardView, resolveSetupMlo } from '../../package/zte/ferro-web/src/views/system/setup.js';
import { renderMeshTab, summarizeRadio } from '../../package/zte/ferro-web/src/views/wireless/mesh.js';
import { openSubOntConsole } from '../../package/zte/ferro-web/src/views/wireless/subont-drawer.js';
import { renderView as renderServicesView } from '../../package/zte/ferro-web/src/views/services/index.js';
import { renderView as renderSystemView } from '../../package/zte/ferro-web/src/views/system/index.js';
import { renderGlobalProxyView } from '../../package/zte/ferro-web/src/views/security/gateway.js';
import { renderView as renderSecurityView } from '../../package/zte/ferro-web/src/views/security/index.js';
import { renderAppStoreTab } from '../../package/zte/ferro-web/src/views/system/app-store.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');
const WEB_ROOT = path.join(REPO_ROOT, 'package/zte/ferro-web');

// Minimal DOM shim for headless smoke testing of view renderers
function installMiniDom() {
  const prevDoc = globalThis.document;
  function makeNode(tag) {
    return {
      nodeType: 1,
      tagName: String(tag).toUpperCase(),
      attrs: Object.create(null),
      style: Object.create(null),
      dataset: Object.create(null),
      children: [],
      listeners: Object.create(null),
      className: '',
      textContent: '',
      value: '',
      checked: false,
      disabled: false,
      get firstChild() { return this.children[0] || null; },
      get childElementCount() { return this.children.length; },
      get options() { return this.children.filter((c) => c.tagName === 'OPTION'); },
      setAttribute(k, v) {
        this.attrs[k] = String(v);
        if (k === 'value') this.value = String(v);
      },
      getAttribute(k) { return this.attrs[k]; },
      removeAttribute(k) { delete this.attrs[k]; },
      appendChild(c) { this.children.push(c); return c; },
      removeChild(c) {
        const i = this.children.indexOf(c);
        if (i >= 0) this.children.splice(i, 1);
        return c;
      },
      addEventListener(ev, fn) {
        (this.listeners[ev] ||= []).push(fn);
      },
      async dispatch(ev, eventObj = {}) {
        const e = { preventDefault() {}, stopPropagation() {}, target: this, ...eventObj };
        for (const fn of this.listeners[ev] || []) {
          await fn(e);
        }
      },
      click() { return this.dispatch('click'); },
      remove() {},
    };
  }
  function collectText(node) {
    if (!node) return '';
    if (node.nodeType === 3) return node.textContent || '';
    return (node.textContent || '') + (node.children || []).map(collectText).join(' ');
  }
  function walk(node, fn) {
    if (!node || typeof node !== 'object') return;
    fn(node);
    for (const c of node.children || []) walk(c, fn);
  }
  function findAll(root, pred) {
    const out = [];
    walk(root, (n) => { if (pred(n)) out.push(n); });
    return out;
  }
  globalThis.document = {
    documentElement: makeNode('html'),
    body: makeNode('body'),
    createElement: (tag) => makeNode(tag),
    createElementNS: (_ns, tag) => makeNode(tag),
    createTextNode: (txt) => ({ nodeType: 3, textContent: String(txt) }),
  };
  return {
    collectText,
    walk,
    findAll,
    restore() {
      globalThis.document = prevDoc;
    },
  };
}

test('zero-dependency build emits valid minified and gzip assets with roundtrip integrity', () => {
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), 'ferro-web-test-'));
  try {
    const manifest = build(tmpOut);
    const meta = JSON.parse(fs.readFileSync(path.join(WEB_ROOT, 'package.json'), 'utf8'));
    const index = fs.readFileSync(path.join(tmpOut, 'index.html'), 'utf8');
    assert.ok(index.includes('FerroOS ' + meta.version) && index.includes('./main.js'), 'image staging expects a versioned cockpit index');
    assert.ok(manifest.files.some(f => f.path === 'lib/ring.js' && f.first_screen));
    assert.ok(manifest.totals.first_screen_gzip_bytes > 0);
    assert.ok(manifest.totals.full_site_gzip_bytes > 0);
    assert.ok(manifest.totals.file_count >= 10, 'expected core shell, styles, lib, and view outputs');

    for (const f of manifest.files) {
      const plain = fs.readFileSync(path.join(tmpOut, f.path));
      const gz = fs.readFileSync(path.join(tmpOut, `${f.path}.gz`));
      assert.deepEqual(zlib.gunzipSync(gz), plain, `gzip roundtrip mismatch for ${f.path}`);
    }
  } finally {
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});

test('router registers all 10 domains in locked 6.5 menu order and matches all 47 canonical routes', () => {
  assert.deepEqual(
    NAV_DOMAINS.map((d) => d.menuId),
    ['M1', 'M3', 'M4', 'M2', 'M5', 'M6', 'M7', 'M10', 'M8', 'M9']
  );

  const yamlText = fs.readFileSync(path.join(REPO_ROOT, 'docs/ferroos/route-registry.yaml'), 'utf8');
  const yamlRoutes = [...yamlText.matchAll(/^\s+-\s+route:\s+([a-z0-9/_-]+)\s*$/gm)].map((m) => m[1]);
  assert.equal(yamlRoutes.length, 47, `expected 47 canonical routes in route-registry.yaml, got ${yamlRoutes.length}`);

  const routerRoutes = getAllCanonicalRoutes().map((r) => r.route);
  assert.equal(routerRoutes.length, 47);
  assert.deepEqual(routerRoutes, yamlRoutes, 'router.js routes must match route-registry.yaml 1:1');

  assert.deepEqual(parseHash('#clients/policy'), { domain: 'clients', subRoute: 'policy', hash: '#clients/policy' });
  assert.deepEqual(parseHash('#overview'), { domain: 'overview', subRoute: 'overview', hash: '#overview' });
  assert.deepEqual(parseHash('#unknown/foo'), { domain: 'overview', subRoute: 'overview', hash: '#overview' });
});

test('anti-false-green hw=0 invariant and 9-level Receipt5D rendering', () => {
  const zeroWithFlows = fmtHwOffloadRatio(0, 120);
  assert.equal(zeroWithFlows.pct, 0);
  assert.notEqual(zeroWithFlows.tone, 'ok');
  assert.ok(!zeroWithFlows.text.includes('100%'));

  const dom = installMiniDom();
  try {
    const b1 = renderReceiptBadge({ top_status: 'Unsupported', support: 'Unsupported' });
    assert.equal(b1.className, 'badge badge-muted');
    const b2 = renderReceiptBadge({ top_status: 'Degraded', health: 'Degraded' });
    assert.equal(b2.className, 'badge badge-warn');
    const b3 = renderReceiptBadge({ top_status: 'Verified', evidence: 'Direct' });
    assert.equal(b3.className, 'badge badge-ok');
  } finally {
    dom.restore();
  }
});

test('api client enforces CSRF, forbids query tokens, and blocks writes in replay mode with 409 REPLAY_READ_ONLY', async () => {
  const store = createStore();
  let seenHeaders = null;
  const api = createApiClient({
    store,
    fetchImpl: async (url, init) => {
      seenHeaders = init.headers;
      if (url === '/api/traffic/limits') {
        return {
          ok: false,
          status: 409,
          headers: new Map([['content-type', 'application/json']]),
          text: async () => JSON.stringify({
            code: 'HARDWARE_SLOTS_EXHAUSTED',
            message: '32/32 hardware MAC rate-limit slots full',
            request_id: 'req-33',
            details: { used: 32, max: 32, online: 20, offline: 12, programmed: 18, default_action: 'reject_no_evict_no_silent_fallback' },
          }),
        };
      }
      return {
        ok: true,
        status: 200,
        headers: new Map([['content-type', 'application/json']]),
        text: async () => JSON.stringify({ ok: true }),
      };
    },
  });

  api.setCsrf('csrf-test-token-0123456789abcdef0123456789');

  await assert.rejects(
    () => api.get('/api/stream?token=leaked'),
    (err) => err instanceof ApiError && err.status === 401 && err.code === 'UNAUTHORIZED'
  );

  await assert.rejects(
    () => api.post('/api/traffic/limits', { mac: 'AA:BB:CC:DD:EE:FF', upload_bit_s: 1000000, download_bit_s: 2000000 }),
    (err) => err instanceof ApiError && err.isSlotExhausted() && err.details.max === 32
  );
  assert.equal(seenHeaders['X-Ferro-CSRF'], 'csrf-test-token-0123456789abcdef0123456789');
  assert.equal(seenHeaders['X-Ferro-View-Mode'], 'live');

  store.enterReplay({ seq: 42, ts_sec: 1700000000 });
  assert.equal(api.isReplayMode(), true);
  await assert.rejects(
    () => api.post('/api/tx/confirm', {}),
    (err) => err instanceof ApiError && err.isReplayReadOnly() && err.status === 409
  );
  // Read queries still succeed in replay mode with X-Ferro-View-Mode: replay
  const okRead = await api.get('/api/overview');
  assert.equal(okRead.ok, true);
  assert.equal(seenHeaders['X-Ferro-View-Mode'], 'replay');
});

test('SSE client connects cookie-only and handles auth.revoked, tx.state, blackbox.event, stream.resync', () => {
  const store = createStore();
  let revoked = false;
  let resynced = false;
  let capturedUrl = '';
  const listeners = new Map();

  class FakeES {
    constructor(url) {
      capturedUrl = url;
      this.readyState = 1;
    }
    addEventListener(name, fn) { listeners.set(name, fn); }
    close() { this.readyState = 2; }
  }

  const sse = createSseClient({
    store,
    EventSourceImpl: FakeES,
    onAuthRevoked: () => { revoked = true; },
    onResync: () => { resynced = true; },
  });

  sse.connect('snapshot,tx,blackbox');
  assert.ok(capturedUrl.startsWith('/api/stream'));
  assert.ok(!capturedUrl.includes('token='));

  listeners.get('tx.state')({ lastEventId: '5', data: JSON.stringify({ state: 'Pending', head_gen: 1, pending_gen: 2, deadline_remaining_s: 45 }) });
  assert.equal(store.getState().txStatus.pending_gen, 2);

  listeners.get('blackbox.event')({ lastEventId: '6', data: JSON.stringify({ kind: 'WanFailover', severity: 'warn', summary: 'wan0 -> wan1' }) });
  assert.equal(store.getState().recentEvents.length, 1);

  listeners.get('stream.resync')({ lastEventId: '7', data: '{}' });
  assert.equal(resynced, true);

  listeners.get('auth.revoked')({ lastEventId: '8', data: JSON.stringify({ reason: 'logout' }) });
  assert.equal(revoked, true);
  assert.equal(store.getState().sseStatus, 'closed');
});

test('M1 overview and M3 clients views render cleanly in live and replay modes', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore({
      overview: {
        board_id: 'g100s-17n3',
        compatible: 'zte,g100s-17n3',
        config_gen: 7,
        memory: { total_kb: 405504, available_kb: 270336, zram_used_kb: 4096 },
        npu: { zcam_used: 0, zcam_capacity: 5120, conntrack_complete: true, ct_total: 40, ct_hw_offload: 0, ct_sw_offload: 40 },
        receipt: { top_status: 'Degraded', health: 'Degraded', evidence: 'Direct', freshness: 'Fresh', support: 'Supported' },
      },
    });
    const api = {
      isReplayMode: () => store.getState().viewMode === 'replay',
      get: async (url) => {
        if (url.startsWith('/api/overview')) return store.getState().overview;
        if (url.startsWith('/api/blackbox/frames')) {
          return { frames: [{ seq: 10, ts_sec: 1700000100, cpu_softirq_pct: 2.4, mem_avail_kb: 266240, conntrack_complete: true, ct_total: 40, ct_hw_offload: 0, zcam_used: 0, optical_rx_dbm: null }] };
        }
        if (url.startsWith('/api/clients/list')) {
          return { clients: [{ mac: 'AA:BB:CC:11:22:33', hostname: 'Workstation', ip: '192.168.100.12', access: 'MLO', rx_bit_s: 12000000, tx_bit_s: 3000000, online: true }] };
        }
        if (url.startsWith('/api/traffic/limits')) {
          return { used: 1, max: 32, online: 1, offline: 0, programmed: 1, entries: [{ mac: 'AA:BB:CC:11:22:33', download_bit_s: 100000000, upload_bit_s: 50000000, state: 'hw_programmed' }] };
        }
        return {};
      },
      post: async () => ({ ok: true }),
      del: async () => ({ ok: true }),
    };
    const ctx = { api, store, board: { board_id: 'g100s-17n3', compatible: 'zte,g100s-17n3', capabilities: {} } };

    const ovNode = await renderOverviewView(ctx, 'overview');
    const ovText = dom.collectText(ovNode);
    assert.match(ovText, /硬件转发\s+0% 未命中/, 'overview must render honest hw=0 status');
    const flow = dom.findAll(ovNode, n => n.className?.includes('gauge-npu'))[0];
    await flow.click();
    assert.ok(dom.collectText(store.getState().modal.content).includes('0 (未命中硬解)'));
    store.closeModal();
    assert.ok(!ovText.includes('100%'), 'overview must never render fake 100% when hw=0');

    const clNode = await renderClientsView(ctx, 'list');
    const clText = dom.collectText(clNode);
    assert.ok(clText.includes('Workstation'));
    assert.ok(clText.includes('1/32'));
  } finally {
    dom.restore();
  }
});

test('rings separate missing data, zero, and actual hardware hits, and never invent installed memory', () => {
  const dom = installMiniDom();
  try {
    const r = createRing('CPU'), other = createRing('CPU');
    const find = (ring, tag) => dom.findAll(ring.el, n => n.tagName === tag)[0];
    assert.notEqual(find(r, 'LINEARGRADIENT').attrs.id, find(other, 'LINEARGRADIENT').attrs.id);
    for (const bad of [null, undefined, NaN, -1, Infinity, 101]) {
      r.update(bad);
      assert.equal(r.el.dataset.known, 'false');
      assert.ok(!dom.collectText(r.el).includes('%'));
    }
    const arc = dom.findAll(r.el, n => n.attrs?.class === 'ring-arc')[0];
    r.update(0);
    assert.equal(arc.attrs.opacity, '0');
    r.update(4);
    assert.equal(arc.attrs['stroke-dasharray'], '4 100');
    assert.match(dom.collectText(r.el), /4%/);
    r.update(100);
    assert.equal(arc.attrs['stroke-dasharray'], '100 100');
    assert.equal(offloadPercent(0, 0), 0);
    assert.equal(offloadPercent(5, 4), null);
    assert.equal(offloadPercent(1, 0), null);
    assert.equal(offloadPercent(0, 12), 0);
    assert.equal(offloadPercent(24, 24), 100);
    assert.deepEqual(memoryShares(389, 245, 512, 91).segments, [176, 245, 91]);
    assert.equal(memoryShares(389, 390, 512, 91), null);
    assert.equal(memoryShares(389, null, 512, 91), null);
    assert.equal(memoryShares(389, 245, 512, 200).layout, false);
    assert.equal(memoryShares(389, 245, 512, null).layout, false);
  } finally { dom.restore(); }
});

test('live_res overrides cached home cpu/memory/thermal so resources stay real-time', () => {
  const store = createStore({
    overview: {
      home: {
        cpu: { total_pct: 12, cpu0_pct: 12, cpu1_pct: 12, per_core_pct: [12, 12], per_core_khz: [1000000, 1000000] },
        memory: { total_kb: 398332, avail_kb: 245000, physical_kb: 524288, hw_reserved_kb: 92736 },
        thermal: { soc_c: 50, wifi5_c: 45, wifi24_c: 44, optical_c: 40 },
      },
    },
  });
  applySseEventToStore('overview.delta', {
    live_res: {
      cpu: {
        core_count: 2, total_pct: 64, cpu0_pct: 64, cpu1_pct: 64, per_core_pct: [64, 64],
        per_core_khz: [1000000, 1000000], cpu0_khz: 1000000, cpu1_khz: 1000000,
        min_khz: 500000, max_khz: 2000000, governor: 'schedutil', sirq_pct: 3, irq_pct: 1,
      },
      memory: { total_kb: 398332, avail_kb: 180000, physical_kb: 524288, hw_reserved_kb: 92736 },
      thermal: { soc_c: 61.5, wifi5_c: 46, wifi24_c: 45, optical_c: 41 },
    },
  }, store);
  const ov = store.getState().overview;
  const m = extractSys(ov);
  assert.equal(m.cRaw, 64);
  assert.equal(m.cTot, 32, 'frequency-scaled effective CPU%');
  assert.equal(m.mAv, 180000);
  assert.equal(m.therms[0], 61.5);
  assert.equal(ov.memory.available_kb, 180000, 'top-level memory mirror stays fresh too');
  assert.equal(ov.live_res.cpu.total_pct, 64);
});

test('overview and resources move full RAM accounting to details without losing visible, reserved or installed values', async () => {
  const dom = installMiniDom();
  try {
    const read = async (tab, overview) => {
      const store = createStore({ overview });
      const view = await renderOverviewView({ store, api: { get: async () => overview } }, tab);
      assert.equal(dom.findAll(view, n => n.attrs?.role === 'img' && n.className.includes('ring-gauge')).length, 3);
      assert.doesNotMatch(dom.collectText(view), /Slab|CPU0|活跃 [0-9]+M|缓存 [0-9]+M|FullCone|自动回滚保护/);
      const button = dom.findAll(view, n => n.className?.includes('gauge-memory'))[0];
      assert.equal(dom.findAll(button, n => n.attrs?.class === 'ring-arc').length, 3);
      await button.click();
      assert.equal(store.getState().modal.open, true);
      return { face: dom.collectText(button), hover: button.attrs.title, detail: dom.collectText(store.getState().modal.content) };
    };
    for (const tab of ['overview', 'resources']) {
      const memory = { total_kb: 398332, available_kb: 249856, physical_kb: 524288, hw_reserved_kb: 92736,
        hw_pools_kb: { woe_ddr: 32768, tcf: 18432 }, active_kb: 63488, slab_kb: 16384 };
      const first = await read(tab, { memory });
      assert.match(first.face, tab === 'resources' ? /48% 已用 177M 可用 244M 独占 91M/ : /48% 可用 244M · 独占 91M/);
      assert.match(first.detail, /244 \/ 389 MB/);
      assert.match(first.detail, /硬件引擎独占 91 MB · 物理总计 512 MB/);
      assert.match(first.detail, /活跃 62 MB.*Slab 16 MB.*WOE DDR 32 MB.*TCF 18 MB/);
      assert.match(first.hover, /内核等固定占用约 32 MB/);
      assert.doesNotMatch(first.detail, /硬件引擎独占 123 MB/);
      const live = await read(tab, {
        memory, home: { memory: { total_kb: 204800, avail_kb: 0, physical_kb: 262144, hw_reserved_kb: 32768 } },
      });
      assert.match(live.face, tab === 'resources' ? /0% 已用 224M 可用 0M 独占 32M/ : /0% 可用 0M · 独占 32M/);
      assert.match(live.detail, /0 \/ 200 MB/);
      assert.match(live.detail, /硬件引擎独占 32 MB · 物理总计 256 MB/);
      assert.doesNotMatch(live.detail, /WOE DDR|TCF/);
      const legacy = await read(tab, { memory: { total_kb: 405504, available_kb: 270336 } });
      assert.match(legacy.detail, /264 \/ 396 MB/);
      assert.doesNotMatch(legacy.detail, /硬件引擎独占|物理总计|NaN/);
    }
  } finally { dom.restore(); }
});

test('clients: offline bridge-only lease is neutral and never matches the wired tab', async () => {
  const dom = installMiniDom();
  try {
    const clients = [{
      mac: '02:00:00:00:00:01', hostname: 'Xiaomi-Pad-7-Ultra', ip: '192.168.5.18',
      online: false, access_type: 'unknown', kind: 'unknown', connection: 'offline',
      interface: 'br-lan', rx_bytes: 2048,
    }];
    const ctx = { store: createStore(), api: { get: async (url) => url === '/api/clients/list' ? { clients } : {} } };
    const view = await renderClientsView(ctx, 'list');
    const text = dom.collectText(view);
    assert.match(text, /Xiaomi-Pad-7-Ultra/);
    assert.ok(dom.findAll(view, (n) => n.className === 'badge badge-muted' && dom.collectText(n) === '已离线').length);
    assert.match(text, /暂无连接/);
    assert.doesNotMatch(text, /有线网口|有线直连|br-lan|含离线共/);
    assert.match(text, /全部 \(1\).*Wi-Fi \(0\).*有线 \(0\)/);
    assert.match(text, /有线接入 0 /);
    assert.equal(dom.findAll(view, (n) => n.tagName === 'CIRCLE' && n.attrs.cx === '29' && n.attrs.cy === '29').length, 0);
    const [manage] = dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n) === '管理');
    await manage.click();
    const drawer = dom.collectText(ctx.store.getState().drawer.content);
    assert.match(drawer, /已离线.*暂无连接/);
    assert.doesNotMatch(drawer, /有线网口|有线直连|br-lan|已关联/);
    ctx.store.closeDrawer();
    const [wired] = dom.findAll(view, (n) => n.attrs?.role === 'tab' && dom.collectText(n) === '有线 (0)');
    await wired.click();
    assert.doesNotMatch(dom.collectText(view), /Xiaomi-Pad-7-Ultra/);
    assert.match(dom.collectText(view), /暂无终端/);
  } finally {
    dom.restore();
  }
});

test('clients and overview count known links only, with offline history separate from live telemetry', async () => {
  const dom = installMiniDom();
  try {
    const clients = [
      { mac: '02:00:00:00:00:01', hostname: 'Tablet', online: false, access_type: 'wifi', mld_sta: true, wifi_standard: 'Wi-Fi 7 MLO', signal_dbm: -53, rx_rate_mbps: 1201 },
      { mac: '02:00:00:00:00:02', hostname: 'DeskPC', online: false, access_type: 'wired', port_label: 'LAN2', connection: 'offline' },
      { mac: '02:00:00:00:00:03', hostname: 'BridgeOnly', online: true, interface: 'br-lan' },
      { mac: '02:00:00:00:00:04', hostname: 'NAS', online: true, interface: 'lan3' },
      { mac: '02:00:00:00:00:05', hostname: 'TV', online: true, connection: 'mesh_eth' },
    ];
    const store = createStore({ clients, overview: { home: {} } });
    const ctx = { store, board: {}, api: { get: async (url) => url === '/api/clients/list' ? { clients } : {} } };
    const view = await renderClientsView(ctx, 'list');
    const text = dom.collectText(view);
    assert.match(text, /上次 Wi-Fi 7 MLO/);
    assert.match(text, /上次 LAN2/);
    assert.doesNotMatch(text, /协商|-53 dBm/);
    assert.match(text, /无线接入 0 含离线共 1 台/);
    assert.match(text, /有线接入 2 含离线共 3 台/);
    const tab = (name) => dom.findAll(view, (n) => n.attrs?.role === 'tab' && dom.collectText(n) === name)[0];
    await tab('有线 (3)').click();
    assert.doesNotMatch(dom.collectText(view), /Tablet|BridgeOnly/);
    assert.match(dom.collectText(view), /DeskPC/);
    await tab('Wi-Fi (1)').click();
    assert.match(dom.collectText(view), /Tablet/);
    assert.doesNotMatch(dom.collectText(view), /DeskPC|BridgeOnly/);
    const overview = dom.collectText(await renderOverviewView(ctx, 'overview'));
    assert.match(overview, /在线 3 台/);
    assert.match(overview, /无线待检 0\s+台/);
    assert.match(overview, /有线 LAN 2\s+台/);
    assert.doesNotMatch(overview, /Tablet|DeskPC/);
  } finally {
    dom.restore();
  }
});

test('traffic QoS view aligns strict_mask=0 for balanced mode and omitted strict_q0', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    const mkCtx = (payload) => ({
      api: { isReplayMode: () => false, get: async () => payload, post: async () => ({ ok: true }) },
      store,
      board: { board_id: 'g100s-17n3', compatible: 'zte,g100s-17n3', capabilities: {} },
    });

    const countSp = (txt) => (txt.match(/SP 优先/g) || []).length;

    const balText = dom.collectText(await renderTrafficView(mkCtx({
      enabled: true, profile: 'balanced', strict_q0: true, strict_mask: 3,
      queues: [{ id: 0, mode: 'strict_priority', weight: 0 }],
    }), 'qos'));
    assert.ok(balText.includes('Q0 均衡'), `balanced must render Q0 均衡: ${balText}`);
    assert.equal(countSp(balText), 0, `balanced must not render SP 优先: ${balText}`);

    const balLiveTopText = dom.collectText(await renderTrafficView(mkCtx({
      enabled: true, profile: 'balanced', strict_q0: false, strict_mask: 0,
      sqm_live: { strict_mask: 3, strict_q0: true },
      queues: [{ id: 0, mode: 'strict_priority', weight: 0 }],
    }), 'qos'));
    assert.ok(balLiveTopText.includes('Q0 均衡'), `balanced + sqm_live.strict_mask=3 must render Q0 均衡: ${balLiveTopText}`);
    assert.equal(countSp(balLiveTopText), 0, `balanced + sqm_live.strict_mask=3 must have SP count 0: ${balLiveTopText}`);

    const balLiveCfgText = dom.collectText(await renderTrafficView(mkCtx({
      enabled: true, profile: 'balanced', strict_q0: false, strict_mask: 0,
      sqm_live: { config: { strict_mask: 3, strict_q0: true } },
      queues: [{ id: 0, mode: 'strict_priority', weight: 0 }],
    }), 'qos'));
    assert.ok(balLiveCfgText.includes('Q0 均衡'), `balanced + sqm_live.config.strict_mask=3 must render Q0 均衡: ${balLiveCfgText}`);
    assert.equal(countSp(balLiveCfgText), 0, `balanced + sqm_live.config.strict_mask=3 must have SP count 0: ${balLiveCfgText}`);

    const balLiveZeroText = dom.collectText(await renderTrafficView(mkCtx({
      enabled: true, profile: 'balanced',
      sqm_live: { strict_mask: 0, strict_q0: false },
    }), 'qos'));
    assert.ok(balLiveZeroText.includes('Q0 均衡'), `balanced + sqm_live.strict_mask=0 must render Q0 均衡: ${balLiveZeroText}`);
    assert.equal(countSp(balLiveZeroText), 0, `balanced + sqm_live.strict_mask=0 must have SP count 0: ${balLiveZeroText}`);

    const defText = dom.collectText(await renderTrafficView(mkCtx({
      enabled: true, profile: 'smart',
    }), 'qos'));
    assert.ok(defText.includes('Q0 均衡'), `omitted strict_q0/strict_mask must default to Q0 均衡: ${defText}`);
    assert.equal(countSp(defText), 0, `omitted strict_q0/strict_mask must not render SP 优先: ${defText}`);

    const smartText = dom.collectText(await renderTrafficView(mkCtx({
      enabled: true, profile: 'smart', strict_mask: 3,
    }), 'qos'));
    assert.ok(smartText.includes('Q0 优先'), `smart strict_mask=3 must render Q0 优先: ${smartText}`);
    assert.ok(countSp(smartText) > 0, `smart strict_mask=3 must render SP 优先: ${smartText}`);

    const smartLiveTopText = dom.collectText(await renderTrafficView(mkCtx({
      enabled: true, profile: 'smart',
      sqm_live: { strict_mask: 3 },
    }), 'qos'));
    assert.ok(smartLiveTopText.includes('Q0 优先'), `smart + sqm_live.strict_mask=3 must render Q0 优先: ${smartLiveTopText}`);
    assert.ok(countSp(smartLiveTopText) > 0, `smart + sqm_live.strict_mask=3 must render SP 优先: ${smartLiveTopText}`);
  } finally {
    dom.restore();
  }
});

test('ferro-web core sources have zero AI/MCP artifacts and zero external CDN/font URLs', () => {
  const ownedFiles = [
    'package.json',
    'index.html',
    'Makefile',
    'scripts/build.mjs',
    'src/main.js',
    'src/styles/app.css',
    'src/shell/app-shell.js',
    'src/lib/api.js',
    'src/lib/sse.js',
    'src/lib/store.js',
    'src/lib/router.js',
    'src/views/overview/index.js',
    'src/views/clients/index.js',
  ];

  const forbiddenAi = [
    /\bAI\b/,
    /\bMCP\b/i,
    /\bLLM\b/i,
    /\bOpenAI\b/i,
    /\bAnthropic\b/i,
    /\bChatGPT\b/i,
    /智能体|大模型/,
    /\/api\/mcp/i,
    /\bMcpHandler\b/,
    /\bMCP_TOOLS\b/,
  ];
  const forbiddenExternal = [
    /https?:\/\/(?!www\.w3\.org\/2000\/svg)/i,
    /fonts\.googleapis/i,
    /cdn\.jsdelivr/i,
    /unpkg\.com/i,
  ];

  for (const rel of ownedFiles) {
    const text = fs.readFileSync(path.join(WEB_ROOT, rel), 'utf8');
    for (const pat of forbiddenAi) {
      assert.equal(pat.test(text), false, `${rel} matched forbidden pattern ${pat}`);
    }
    for (const pat of forbiddenExternal) {
      assert.equal(pat.test(text), false, `${rel} matched forbidden external link ${pat}`);
    }
  }
});

test('device normalization, CRUD (8021ad/8021q/macvlan, txqueuelen=0, DEVICE_IN_USE) and LAN save tx banner', async () => {
  assert.equal(devNorm('8021ad', 'eth1.100'), '8021ad');
  assert.deepEqual(devMeta('8021ad', 'eth1.100'), ['warn', '802.1ad QinQ']);
  assert.equal(devNorm('8021q', 'lan4.100'), '8021q');
  assert.equal(devNorm('macvlan', 'mv0'), 'macvlan');
  assert.equal(devNorm('', 'br-lan.100', true), '8021q');
  assert.equal(devNorm('bridge', 'br-lan', true), 'bridge');
  assert.equal(devNorm('bridge', 'br.iot', false), 'bridge');
  assert.equal(devNorm('bridge', 'br.iot', true), 'bridge');
  assert.equal(devNorm('macvlan', 'mv.0', false), 'macvlan');

  assert.equal(validateDeviceName('lan4.100', []), null);
  assert.ok(validateDeviceName('br-iot', ['br-iot']));
  assert.ok(validateDeviceName('device-name-too-long', []));
  assert.ok(validateDeviceName('@device[0]', []));
  assert.ok(validateDeviceName('eth/0', []));

  const devicesPayload = {
    devices: [
      { name: 'br-lan', type: 'bridge', section: 'cfg_brlan', configured: true, managed: false, protected: true, can_edit: true, can_delete: false, can_be_parent: true, can_be_bridge_port: false, configured_ports: ['lan1'], runtime_ports: ['lan1', 'phy0-ap0'], blocked_reason: '管理网桥不可删除', references: ['network.lan'] },
      { name: 'br-iot', type: 'bridge', section: 'cfg_briot', configured: true, managed: false, protected: false, can_edit: true, can_delete: true, can_be_parent: true, configured_ports: ['lan4'], runtime_ports: ['lan4'], mtu: 1500, txqueuelen: 0, references: [] },
      { name: 'br.iot', type: 'bridge', section: 'cfg_brdot', configured: true, managed: false, protected: false, can_edit: true, can_delete: true, configured_ports: [], references: [] },
      { name: 'br-lan.100', type: '', operstate: 'down' },
      { name: 'eth1.200', type: '8021ad', section: 'cfg_q', configured: true, managed: false, can_edit: true, can_delete: true, ifname: 'eth1', vid: 200, references: [] },
      { name: 'mv0', type: 'macvlan', ifname: 'lan4', mode: 'bridge', can_delete: true, references: [] },
      { name: 'lan4', type: 'netdev', configured: true, managed: false, protected: true, can_edit: true, can_delete: false, can_be_bridge_port: true, operstate: 'up' },
      { name: 'pon', type: 'netdev', managed: true, protected: true, can_edit: false, can_delete: false, can_be_parent: false, can_be_bridge_port: false },
      { name: 'fttr0', type: 'netdev', managed: true },
      { name: 'zx201_conduit', type: 'netdev', protected: true },
    ],
    interfaces: [
      { name: 'lan', device: 'br-lan', config_device: 'br-lan', proto: 'static', ipaddr: '192.168.10.1', netmask: '255.255.255.0', zone: 'lan', up: true },
    ],
    zones: ['lan', 'wan'],
  };

  const normalized = normalizeDevices(devicesPayload);
  const byName = new Map(normalized.map((d) => [d.name, d]));
  assert.equal(byName.get('br.iot').type, 'bridge');
  assert.equal(byName.get('br-lan.100').type, '8021q');
  assert.equal(byName.get('eth1.200').type, '8021ad');
  assert.equal(byName.get('mv0').type, 'macvlan');
  assert.deepEqual(byName.get('br-lan').configured_ports, ['lan1']);
  assert.deepEqual(byName.get('br-lan').runtime_ports, ['lan1', 'phy0-ap0']);
  assert.deepEqual(candidatePhysicalPorts(normalized), ['lan4']);

  const dom = installMiniDom();
  try {
    const store = createStore();
    const posts = [];
    let deleteConflict = false;
    let postResp = { ok: true, confirm_required: true, tx_id: 'tx-dev-99', tx_kind: 'net_tx', deadline_remaining_s: 90 };
    let getIfacesResp = devicesPayload;
    let getIpv6Resp = {};
    const mkJsonRes = (status, body) => ({
      ok: status >= 200 && status < 300,
      status,
      headers: new Map([['content-type', 'application/json']]),
      text: async () => JSON.stringify(body),
    });
    const ctx = {
      store,
      api: createApiClient({
        store,
        fetchImpl: async (url, init) => {
          if ((init?.method || 'GET') === 'POST') {
            const body = init.body ? JSON.parse(init.body) : {};
            posts.push({ url, body });
            if (body?.action === 'delete_device' && deleteConflict) {
              return mkJsonRes(409, {
                code: 'DEVICE_IN_USE',
                message: '设备仍被引用',
                request_id: 'req-in-use',
                details: { references: ['network.iot', 'firewall.zone_iot'] },
              });
            }
            return mkJsonRes(200, postResp);
          }
          if (url === '/api/wan/interfaces') return mkJsonRes(200, getIfacesResp);
          if (url === '/api/wan/ipv6') return mkJsonRes(200, getIpv6Resp);
          return mkJsonRes(200, {});
        },
      }),
    };

    const view = await renderInterfacesTab(ctx, 'devices');
    const txt = dom.collectText(view);
    assert.ok(txt.includes('+ 添加设备配置') && txt.includes('802.1ad QinQ') && txt.includes('MAC VLAN') && txt.includes('已配置，待绑定'));
    const rows = dom.findAll(view, (n) => n.tagName === 'TR' && n.children.length === 7 && n.children[0].tagName === 'TD');
    const rowOps = (name) => dom.findAll(rows.find((r) => dom.collectText(r.children[0]).includes(name)).children[6], (n) => n.tagName === 'BUTTON');
    assert.equal(rowOps('br-iot').length, 2);
    assert.equal(rowOps('br-lan').length, 1);
    assert.equal(rowOps('pon').length, 0);

    // Edit br-iot (txqueuelen=0), change only MTU -> succeeds and sets 90s txStatus
    await rowOps('br-iot')[0].click();
    const mtuIn = dom.findAll(store.getState().modal.content, (n) => n.tagName === 'INPUT' && n.attrs?.min === '576')[0];
    mtuIn.value = '1492';
    await mtuIn.dispatch('input');
    await dom.findAll(store.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存配置'))[0].click();
    assert.deepEqual(posts[0].body, { action: 'save_device', name: 'br-iot', section: 'cfg_briot', type: 'bridge', mtu: 1492 });
    assert.equal(store.getState().txStatus?.tx_id, 'tx-dev-99');
    assert.equal(store.getState().txStatus?.tx_kind, 'net_tx');
    assert.equal(store.getState().txStatus?.deadline_remaining_s, 90);

    // Create bridge modal includes protected:true lan4 and excludes managed pon
    await dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('+ 添加设备配置'))[0].click();
    const portLabels = dom.findAll(store.getState().modal.content, (n) => n.tagName === 'LABEL').map((l) => dom.collectText(l).trim());
    assert.ok(portLabels.includes('lan4'));
    assert.equal(portLabels.includes('pon'), false);

    // Delete 409 DEVICE_IN_USE surfaces references
    deleteConflict = true;
    await rowOps('br-iot')[1].click();
    await dom.findAll(store.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认删除'))[0].click();
    const delTxt = dom.collectText(store.getState().modal.content);
    assert.ok(delTxt.includes('network.iot') && delTxt.includes('firewall.zone_iot'));

    // Logical LAN edit save triggers 90s txStatus, managed interfaces hide stop/edit/delete
    const ifacesPayload = {
      ...devicesPayload,
      interfaces: [
        { name: 'lan', device: 'br-lan', config_device: 'br-lan', proto: 'static', ipaddr: '192.168.10.1', netmask: '255.255.255.0', zone: 'lan', protected: true, up: true },
        { name: 'wan6', device: 'pon', proto: 'dhcpv6', up: true },
        { name: 'zte_pon_l2_66', device: 'pon.66', proto: 'none', up: true },
        { name: 'zte_pon_1', device: 'pon.41', proto: 'dhcp', up: true },
        { name: 'zx201_conduit', device: 'eth0', proto: 'none', up: true },
        { name: 'wan_bridge', device: 'br-wan-bridge', proto: 'none', up: true },
        { name: 'cust_ro', device: 'eth2', proto: 'dhcp', managed: true, up: true },
      ],
    };
    const ipv6Payload = {
      interfaces: [
        { name: 'lan', proto: 'static' },
        { name: 'wan6', proto: 'dhcpv6' },
        { name: 'zte_pon_l2_66', proto: 'none' },
      ],
    };
    getIfacesResp = ifacesPayload;
    getIpv6Resp = ipv6Payload;
    postResp = { ok: true, confirm_required: true, tx_id: 'net-lan-1', tx_kind: 'net_tx', deadline_remaining_s: 90 };
    const ifView = await renderInterfacesTab(ctx, 'interfaces');
    const cards = dom.findAll(ifView, (n) => String(n.className).includes('iface-card'));
    const lanCard = cards.find((c) => dom.collectText(c).includes('LAN'));
    const lanLabels = dom.findAll(lanCard, (n) => n.tagName === 'BUTTON').map((b) => dom.collectText(b).trim());
    assert.equal(lanLabels.includes('编辑'), true, 'protected lan must keep 编辑');
    assert.equal(lanLabels.includes('停止'), false, 'protected lan must hide 停止');
    assert.equal(lanLabels.includes('删除'), false, 'protected lan must hide 删除');
    assert.equal(dom.collectText(lanCard).includes('受托管'), false, 'protected lan must not show 受托管');
    for (const roName of ['ZTE_PON_1', 'ZX201_CONDUIT', 'WAN_BRIDGE', 'CUST_RO']) {
      const card = cards.find((c) => dom.collectText(c).includes(roName));
      assert.ok(card, `missing card ${roName}`);
      const labels = dom.findAll(card, (n) => n.tagName === 'BUTTON').map((b) => dom.collectText(b).trim());
      assert.equal(labels.includes('停止'), false, `${roName} must hide 停止`);
      assert.equal(labels.includes('编辑'), false, `${roName} must hide 编辑`);
      assert.equal(labels.includes('删除'), false, `${roName} must hide 删除`);
      assert.ok(dom.collectText(card).includes('受托管'));
    }
    const v6View = await renderInterfacesTab(ctx, 'ipv6');
    const v6Rows = dom.findAll(v6View, (n) => n.tagName === 'TR' && n.children.length === 5 && n.children[0].tagName === 'TD');
    const v6RowBy = (n) => v6Rows.find((r) => dom.collectText(r.children[0]).includes(n));
    assert.equal(dom.findAll(v6RowBy('ZTE_PON_L2_66').children[4], (n) => n.tagName === 'BUTTON').length, 0);
    assert.ok(dom.collectText(v6RowBy('ZTE_PON_L2_66').children[4]).includes('受托管'));
    assert.equal(dom.findAll(v6RowBy('LAN').children[4], (n) => n.tagName === 'BUTTON').length, 1);
    assert.equal(dom.findAll(v6RowBy('WAN6').children[4], (n) => n.tagName === 'BUTTON').length, 1);
    v6View._cleanup?.();
    await dom.findAll(lanCard, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('编辑'))[0].click();
    await dom.findAll(store.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存并应用'))[0].click();
    assert.equal(store.getState().txStatus?.tx_id, 'net-lan-1');
    assert.equal(store.getState().txStatus?.deadline_remaining_s, 90);
    ifView._cleanup?.();
  } finally {
    dom.restore();
  }
});

// Helper: deterministic fake clock + timer scheduler
function installFakeTimers() {
  const prevSetTimeout = globalThis.setTimeout;
  const prevClearTimeout = globalThis.clearTimeout;
  const prevSetInterval = globalThis.setInterval;
  const prevClearInterval = globalThis.clearInterval;
  const prevDateNow = Date.now;
  let now = 1_700_000_000_000;
  let nextId = 1;
  const timers = new Map();
  globalThis.Date.now = () => now;
  globalThis.setTimeout = (fn, ms = 0) => {
    const id = nextId++;
    const delay = Math.max(0, Number(ms) || 0);
    timers.set(id, { fn, due: now + delay, ms: delay, interval: false });
    return id;
  };
  globalThis.clearTimeout = (id) => { timers.delete(id); };
  globalThis.setInterval = (fn, ms = 0) => {
    const id = nextId++;
    const delay = Math.max(1, Number(ms) || 1);
    timers.set(id, { fn, due: now + delay, ms: delay, interval: true });
    return id;
  };
  globalThis.clearInterval = (id) => { timers.delete(id); };
  const flushMicrotasks = async (n = 8) => { for (let i = 0; i < n; i += 1) await Promise.resolve(); };
  async function stepNext() {
    if (!timers.size) return false;
    let bestId = null;
    let best = null;
    for (const [id, entry] of timers.entries()) {
      if (!best || entry.due < best.due) { bestId = id; best = entry; }
    }
    now = Math.max(now, best.due);
    if (best.interval) best.due = now + best.ms;
    else timers.delete(bestId);
    await best.fn();
    await flushMicrotasks();
    return true;
  }
  async function advanceBy(ms) {
    const target = now + ms;
    let ran = 0;
    while (timers.size && ran < 1000) {
      let best = null;
      for (const entry of timers.values()) if (!best || entry.due < best.due) best = entry;
      if (!best || best.due > target) break;
      await stepNext();
      ran += 1;
    }
    now = Math.max(now, target);
    await flushMicrotasks();
  }
  return {
    get pendingCount() { return timers.size; },
    pollPendingCount() { return [...timers.values()].filter((t) => !t.interval && t.ms <= 2000).length; },
    intervalCount() { return [...timers.values()].filter((t) => t.interval).length; },
    get now() { return now; },
    jumpClock(ms) { now += Number(ms) || 0; },
    stepNext,
    advanceBy,
    flushMicrotasks,
    restore() {
      globalThis.setTimeout = prevSetTimeout;
      globalThis.clearTimeout = prevClearTimeout;
      globalThis.setInterval = prevSetInterval;
      globalThis.clearInterval = prevClearInterval;
      globalThis.Date.now = prevDateNow;
    },
  };
}

test('app-shell and multiwan single confirmation banner sends tx_id/tx_kind, disables on expiry, and shows single failure alert', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  let revertedEvents = 0;
  winEt.addEventListener('ferro:tx-reverted', () => { revertedEvents += 1; });
  try {
    const mwStore = createStore();
    let mwModeGet = 0;
    const mkMwJson = (body) => ({
      ok: true,
      status: 200,
      headers: new Map([['content-type', 'application/json']]),
      text: async () => JSON.stringify(body),
    });
    const mwCtx = {
      store: mwStore,
      api: createApiClient({
        store: mwStore,
        fetchImpl: async (url, init) => {
          if ((init?.method || 'GET') === 'POST') {
            return mkMwJson({ ok: true, confirm_required: true, tx_id: 'net-mw-1', tx_kind: 'net_tx', deadline_remaining_s: 90 });
          }
          if (url === '/api/wan/mode') {
            mwModeGet += 1;
            return mkMwJson({ mode: 'router', wan_proto: 'pppoe', bridge_port: 'lan1', bridge_port_candidates: ['lan2', 'lan3'], br_lan_ports: ['lan1', 'lan2', 'lan3', 'fttr0', 'pon'], available_ports: ['lan1', 'lan2', 'lan3', 'lan4'], lan_ip: '192.168.10.1' });
          }
          return mkMwJson({ lines: [] });
        },
      }),
    };
    const mwView = await renderMultiwanTab(mwCtx, 'dial');
    const mwGetsBefore = mwModeGet;
    winEt.dispatchEvent(new CustomEvent('ferro:tx-reverted'));
    await ft.flushMicrotasks();
    assert.equal(mwModeGet, mwGetsBefore + 1, 'multiwan reloads on ferro:tx-reverted');
    await dom.findAll(mwView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('切换为桥接模式'))[0].click();
    const portVals = dom.findAll(mwStore.getState().modal.content, (n) => n.tagName === 'OPTION').map((o) => o.attrs?.value ?? o.value);
    assert.deepEqual(portVals, ['lan1', 'lan2', 'lan3', 'lan4']);
    await dom.findAll(mwStore.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认切换为桥接'))[0].click();
    assert.equal(mwStore.getState().txStatus?.tx_id, 'net-mw-1');
    assert.equal(mwStore.getState().txStatus?.tx_kind, 'net_tx');
    const mwGetsAfterSubmit = mwModeGet;
    mwView._cleanup?.();
    winEt.dispatchEvent(new CustomEvent('ferro:tx-reverted'));
    await ft.flushMicrotasks();
    assert.equal(mwModeGet, mwGetsAfterSubmit, 'multiwan unbinds ferro:tx-reverted on cleanup');

    const posts = [];
    let txRefreshCount = 0;
    let txFailRemaining = 0;
    let clearOnRefresh = false;
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      txStatus: { tx_id: 'net-A', tx_kind: 'net_tx', phase: 'pending_confirm', state: 'applied', deadline_remaining_s: 90 },
    });
    store.bindHooks({
      refreshTxStatus: async () => {
        txRefreshCount += 1;
        if (txFailRemaining > 0) {
          txFailRemaining -= 1;
          throw new Error('network restarting');
        }
        if (clearOnRefresh) store.setState({ txStatus: null });
      },
      navigate: () => {},
      refreshOverview: async () => {},
    });
    const api = {
      isReplayMode: () => false,
      get: async () => ({}),
      post: async (url, body) => {
        posts.push({ url, body });
        if (url === '/api/tx/confirm') throw new Error('模拟重试');
        return { ok: true };
      },
      authStatus: async () => ({ password_empty: false }),
    };
    const root = document.createElement('div');
    const shell = mountAppShell({ rootEl: root, store, api });
    await ft.flushMicrotasks();

    const getBtns = () => {
      const banner = dom.findAll(root, (n) => n.className === 'tx-banner')[0];
      assert.ok(banner, 'tx-banner must render');
      const btns = dom.findAll(banner, (n) => n.tagName === 'BUTTON');
      return {
        confirmBtn: btns.find((b) => dom.collectText(b).includes('确认保留')),
        rollbackBtn: btns.find((b) => dom.collectText(b).includes('立即回退')),
      };
    };
    let { confirmBtn, rollbackBtn } = getBtns();
    await confirmBtn.click();
    assert.deepEqual(posts[0], { url: '/api/tx/confirm', body: { tx_id: 'net-A', tx_kind: 'net_tx' } });
    assert.equal(confirmBtn.disabled, false);
    const revBefore = revertedEvents;
    await rollbackBtn.click();
    assert.deepEqual(posts[1], { url: '/api/tx/rollback', body: { tx_id: 'net-A', tx_kind: 'net_tx' } });
    assert.equal(revertedEvents, revBefore + 1, 'rollback emits ferro:tx-reverted');

    const prevRef = txRefreshCount;
    clearOnRefresh = true;
    store.setState({ txStatus: { tx_id: 'net-B', tx_kind: 'net_tx', phase: 'pending_confirm', state: 'applied', deadline_remaining_s: 3 } });
    await ft.flushMicrotasks();
    ({ confirmBtn, rollbackBtn } = getBtns());
    await ft.advanceBy(3500);
    assert.equal(confirmBtn.disabled, true);
    assert.equal(rollbackBtn.disabled, true);
    assert.equal(ft.intervalCount(), 0);
    assert.equal(txRefreshCount, prevRef + 1);
    assert.equal(revertedEvents, revBefore + 2, 'expiry revert emits ferro:tx-reverted');

    // Expiry retries every 3s on transient failure then emits ferro:tx-reverted when cleared
    const prevRefRetry = txRefreshCount;
    txFailRemaining = 2;
    clearOnRefresh = true;
    store.setState({ txStatus: { tx_id: 'net-C', tx_kind: 'net_tx', phase: 'pending_confirm', state: 'applied', deadline_remaining_s: 1 } });
    await ft.flushMicrotasks();
    await ft.advanceBy(7500);
    assert.equal(txRefreshCount, prevRefRetry + 3);
    assert.equal(revertedEvents, revBefore + 3, 'retry after failure emits ferro:tx-reverted');

    // interfaces.js reloads on ferro:tx-reverted and unbinds on _cleanup
    let ifGets = 0;
    const ifCtx = {
      store: createStore(),
      api: { isReplayMode: () => false, get: async (u) => { if (u === '/api/wan/interfaces') ifGets += 1; return { interfaces: [], devices: [] }; }, post: async () => ({ ok: true }) },
    };
    const ifView = await renderInterfacesTab(ifCtx, 'interfaces');
    assert.equal(ifGets, 1);
    winEt.dispatchEvent(new CustomEvent('ferro:tx-reverted'));
    await ft.flushMicrotasks();
    assert.equal(ifGets, 2);
    ifView._cleanup?.();
    winEt.dispatchEvent(new CustomEvent('ferro:tx-reverted'));
    await ft.flushMicrotasks();
    assert.equal(ifGets, 2);

    for (const phase of ['reload_failed', 'rollback_failed']) {
      store.setState({ txStatus: { tx_id: 'net-F', tx_kind: 'net_tx', phase, detail: `err-${phase}` } });
      await ft.flushMicrotasks();
      assert.equal(dom.findAll(root, (n) => n.className === 'tx-banner').length, 0);
      const alerts = dom.findAll(root, (n) => String(n.className).includes('alert-danger'));
      assert.equal(alerts.length, 1);
      assert.ok(dom.collectText(alerts[0]).includes(`err-${phase}`));
    }
    shell.destroy();
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('MLO state, reversed radios, third-party readonly, sae-mixed/sae/sae-compat/owe, EHT-only modes, 1-click enable and snapshot restore', async () => {
  const emptyMlo = resolveMlo({}, []);
  assert.equal(emptyMlo.canEnable, false);
  assert.equal(emptyMlo.managed, false);

  const readyOff = resolveMlo({ managed: false, configured: false, active: false, pending: false, can_enable: true }, []);
  assert.equal(readyOff.canEnable, true);
  assert.equal(readyOff.tone, 'muted');
  assert.equal(readyOff.badgeText, '独立分频模式');

  const readyOffWithPriorErr = resolveMlo({ managed: false, configured: false, active: false, pending: false, can_enable: true, last_error: '上次 DFS 超时' }, []);
  assert.equal(readyOffWithPriorErr.canEnable, true);
  assert.equal(readyOffWithPriorErr.badgeText, '独立分频模式');

  const thirdParty = resolveMlo({ managed: false, configured: true, active: true, can_enable: false, can_disable: false, reason: '非本系统管理' }, [{ device: 'radio0,radio1', mld: 'custom0' }]);
  assert.equal(thirdParty.thirdParty, true);

  const { radio2g, radio5g, radioMap } = resolveRadios([
    { name: 'radio0', band: '5g', channel: '36', htmode: 'EHT160' },
    { name: 'radio1', band: '2g', channel: '6', htmode: 'EHT40' },
  ]);
  assert.equal(radio2g.name, 'radio1');
  assert.equal(radio5g.name, 'radio0');
  assert.equal(bandOf({ device: 'radio1' }, radioMap), '2g');
  assert.equal(bandOf({ device: 'radio0' }, radioMap), '5g');

  const ssids = [
    { uci_section: 'zmesh_iot_radio0', name: 'zmesh_iot_radio0', device: 'radio1', ssid: 'MyIoT', disabled: false, ap_enabled: true, role: 'iot', is_primary: false },
    { uci_section: 'default_radio1', name: 'default_radio1', device: 'radio1', ssid: 'Home-2G', encryption: 'psk2', has_key: true, disabled: false, ap_enabled: true, role: 'primary', is_primary: true },
    { uci_section: 'default_radio0', name: 'default_radio0', device: 'radio0', ssid: 'Home-5G', encryption: 'sae', has_key: true, disabled: false, ap_enabled: true, role: 'primary', is_primary: true },
  ];
  assert.equal(pickPrimarySsid(ssids, radioMap, '2g').uci_section, 'default_radio1');
  assert.equal(pickPrimarySsid(ssids, radioMap, '5g').uci_section, 'default_radio0');

  const foreignMld = { section: 'custom_mld', uci_section: 'custom_mld', name: 'custom_mld', device: 'radio0,radio1', mld: 'custom0', role: 'mlo', readonly: true, ssid: 'ForeignMLD', encryption: 'sae', disabled: false, ap_enabled: true };
  const managedMld = { section: 'zte_wifi7_mlo', uci_section: 'zte_wifi7_mlo', name: 'zte_wifi7_mlo', device: 'radio0,radio1', mld: 'zte-mld0', role: 'mlo', managed: true, readonly: true, ssid: 'RealMLO', encryption: 'sae-compat', has_key: true, disabled: false, hidden: true, ap_enabled: true };
  assert.equal(pickPrimaryMlo([foreignMld, managedMld], [foreignMld, managedMld]).name, 'zte_wifi7_mlo');
  assert.equal(pickPrimaryMlo([foreignMld], [foreignMld]), null);

  const dom = installMiniDom();
  try {
    // 1a. Streamlined 1-click enable: no mandatory WPA3 checkbox block, defaults to sae-mixed & 5g source,
    // sends disable_80211r: true + upgrade_wpa3: true automatically, shows calm 1-line 802.11r hint
    const store = createStore();
    const posts = [];
    const ctxOff = {
      store,
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/wireless/radios'
          ? {
              radios: [
                { name: 'radio0', band: '5g', channel: '52', htmode: 'EHT160', ap_enabled: true },
                { name: 'radio1', band: '2g', channel: '6', htmode: 'EHT40', ap_enabled: true },
              ],
              wifi7_live: {
                mlo: {
                  managed: false, configured: false, active: false, pending: false,
                  can_enable: true, can_disable: false,
                  required_confirmations: [],
                  last_error: 'DFS 启动失败已回滚',
                },
              },
            }
          : url === '/api/wireless/ssids'
            ? { ssids }
            : url === '/api/wireless/roaming'
              ? { ieee80211r: true }
              : {}),
        post: async (url, body) => { posts.push({ url, body }); return { ok: true, pending: false }; },
      },
    };
    const offView = await renderRadiosTab(ctxOff);
    const offTxt = dom.collectText(offView);
    assert.ok(offTxt.includes('独立分频模式'));
    assert.ok(offTxt.includes('DFS 启动失败已回滚'));
    const openBtn = dom.findAll(offView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('开启 Wi-Fi 7 MLO'))[0];
    assert.equal(openBtn.disabled, false);
    await openBtn.click();
    const modal = store.getState().modal;
    const modalTxt = dom.collectText(modal.content);
    assert.ok(modalTxt.includes('开启后将自动调优双频射频与信道，合并为单一 Wi-Fi 7 MLO 入口，关闭时可无损恢复原配置'));
    assert.ok(modalTxt.includes('将自动临时关闭 802.11r 快速漫游，关闭 MLO 后自动恢复'));
    assert.equal(dom.findAll(modal.content, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'checkbox').length, 0, 'must not have any mandatory checkbox gate');
    const encPick = dom.findAll(modal.content, (n) => n.tagName === 'SELECT')[0];
    assert.equal(encPick.value, 'sae-mixed', 'WPA2/mixed setup must default to sae-mixed');
    assert.equal(modalTxt.includes('RSN Override 2'), false, 'must not expose stale RSN Override 2 copy');
    assert.ok(modalTxt.includes('WPA2/WPA3 混合模式'));
    assert.ok(modalTxt.includes('纯 WPA3-SAE'));
    assert.ok(modalTxt.includes('RSN Override'));
    assert.ok(modalTxt.includes('OWE 增强开放'));
    const r5g = dom.findAll(modal.content, (n) => n.tagName === 'INPUT' && n.attrs?.name === 'mlo-source-band' && n.attrs?.value === '5g')[0];
    assert.equal(r5g.checked, true, '5G source radio must be pre-selected');
    const okBtn = dom.findAll(modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认开启 MLO'))[0];
    await okBtn.click();
    assert.equal(posts.length, 1, 'must enable MLO in 1 click without checkbox gate');
    assert.deepEqual(posts[0].body, {
      action: 'set_mlo', mlo: true, enabled: true,
      disable_80211r: true, upgrade_wpa3: true, encryption: 'sae-mixed', source_band: '5g',
    });

    // Switching to 2.4G source and pure sae is respected
    posts.length = 0;
    await openBtn.click();
    const modal2 = store.getState().modal;
    const encPick2 = dom.findAll(modal2.content, (n) => n.tagName === 'SELECT')[0];
    encPick2.value = 'sae';
    await encPick2.dispatch('change');
    const r2g = dom.findAll(modal2.content, (n) => n.tagName === 'INPUT' && n.attrs?.name === 'mlo-source-band' && n.attrs?.value === '2g')[0];
    r2g.checked = true; await r2g.dispatch('change');
    await dom.findAll(modal2.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认开启 MLO'))[0].click();
    assert.deepEqual(posts[0].body, {
      action: 'set_mlo', mlo: true, enabled: true,
      disable_80211r: true, upgrade_wpa3: true, encryption: 'sae', source_band: '2g',
    });

    // Switching to owe in enable modal sends encryption='owe' cleanly
    posts.length = 0;
    await openBtn.click();
    const modalOwe = store.getState().modal;
    const encPickOwe = dom.findAll(modalOwe.content, (n) => n.tagName === 'SELECT')[0];
    encPickOwe.value = 'owe';
    await encPickOwe.dispatch('change');
    await dom.findAll(modalOwe.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认开启 MLO'))[0].click();
    assert.deepEqual(posts[0].body, {
      action: 'set_mlo', mlo: true, enabled: true,
      disable_80211r: true, upgrade_wpa3: true, encryption: 'owe', source_band: '5g',
    });

    // 1b. Pure WPA3-SAE identical dual-band setup defaults to sae and hides source picker & 802.11r hint
    const storeSae = createStore();
    const postsSae = [];
    const pureSaeSsids = [
      { uci_section: 'default_radio1', name: 'default_radio1', device: 'radio1', ssid: 'Home-WiFi', encryption: 'sae', has_key: true, disabled: false, ap_enabled: true, role: 'primary', is_primary: true },
      { uci_section: 'default_radio0', name: 'default_radio0', device: 'radio0', ssid: 'Home-WiFi', encryption: 'sae', has_key: true, disabled: false, ap_enabled: true, role: 'primary', is_primary: true },
    ];
    const saeView = await renderRadiosTab({
      store: storeSae,
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/wireless/radios'
          ? {
              radios: [
                { name: 'radio0', band: '5g', channel: '36', htmode: 'EHT160', ap_enabled: true },
                { name: 'radio1', band: '2g', channel: '6', htmode: 'EHT40', ap_enabled: true },
              ],
              wifi7_live: { mlo: { managed: false, configured: false, active: false, pending: false, can_enable: true, required_confirmations: [] } },
            }
          : url === '/api/wireless/ssids' ? { ssids: pureSaeSsids } : { ieee80211r: false }),
        post: async (url, body) => { postsSae.push({ url, body }); return { ok: true, pending: false }; },
      },
    });
    await dom.findAll(saeView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('开启 Wi-Fi 7 MLO'))[0].click();
    const saeModal = storeSae.getState().modal;
    assert.equal(dom.findAll(saeModal.content, (n) => n.tagName === 'SELECT')[0].value, 'sae');
    assert.equal(dom.findAll(saeModal.content, (n) => n.tagName === 'INPUT' && n.attrs?.name === 'mlo-source-band').length, 0);
    assert.equal(dom.collectText(saeModal.content).includes('802.11r'), false);
    await dom.findAll(saeModal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认开启 MLO'))[0].click();
    assert.deepEqual(postsSae[0].body, {
      action: 'set_mlo', mlo: true, enabled: true,
      disable_80211r: true, upgrade_wpa3: true, encryption: 'sae',
    });
    saeView._cleanup();

    // 1c. Mixed (2.4G keyed, 5G OWE/unkeyed) defaults sourceBand to '2g' alongside sae-mixed
    const storeMixedOwe = createStore();
    const postsMixedOwe = [];
    const mixedOweSsids = [
      { uci_section: 'default_radio1', name: 'default_radio1', device: 'radio1', ssid: 'Home-2G', encryption: 'sae-mixed', has_key: true, disabled: false, ap_enabled: true, role: 'primary', is_primary: true },
      { uci_section: 'default_radio0', name: 'default_radio0', device: 'radio0', ssid: 'Home-5G', encryption: 'owe', has_key: false, disabled: false, ap_enabled: true, role: 'primary', is_primary: true },
    ];
    const mixedOweView = await renderRadiosTab({
      store: storeMixedOwe,
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/wireless/radios'
          ? {
              radios: [
                { name: 'radio0', band: '5g', channel: '36', htmode: 'EHT160', ap_enabled: true },
                { name: 'radio1', band: '2g', channel: '6', htmode: 'EHT40', ap_enabled: true },
              ],
              wifi7_live: { mlo: { managed: false, configured: false, active: false, pending: false, can_enable: true, required_confirmations: [] } },
            }
          : url === '/api/wireless/ssids' ? { ssids: mixedOweSsids } : { ieee80211r: false }),
        post: async (url, body) => { postsMixedOwe.push({ url, body }); return { ok: true, pending: false }; },
      },
    });
    await dom.findAll(mixedOweView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('开启 Wi-Fi 7 MLO'))[0].click();
    const mixedOweModal = storeMixedOwe.getState().modal;
    assert.equal(dom.findAll(mixedOweModal.content, (n) => n.tagName === 'SELECT')[0].value, 'sae-mixed');
    const r2gMixed = dom.findAll(mixedOweModal.content, (n) => n.tagName === 'INPUT' && n.attrs?.name === 'mlo-source-band' && n.attrs?.value === '2g')[0];
    const r5gMixed = dom.findAll(mixedOweModal.content, (n) => n.tagName === 'INPUT' && n.attrs?.name === 'mlo-source-band' && n.attrs?.value === '5g')[0];
    assert.equal(r2gMixed.checked, true, 'mixed (2.4G keyed, 5G unkeyed/OWE) must default sourceBand to 2g');
    assert.equal(r5gMixed.checked, false);
    await dom.findAll(mixedOweModal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认开启 MLO'))[0].click();
    assert.deepEqual(postsMixedOwe[0].body, {
      action: 'set_mlo', mlo: true, enabled: true,
      disable_80211r: true, upgrade_wpa3: true, encryption: 'sae-mixed', source_band: '2g',
    });
    mixedOweView._cleanup();
    offView._cleanup();

    // 2. Managed MLO unified card: EHT-only htmodes, sae-compat preselected, blank-password save, third-party MLD readonly, disable snapshot restore
    posts.length = 0;
    const storeOn = createStore();
    const ctxOn = {
      store: storeOn,
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/wireless/radios'
          ? {
              radios: [
                { name: 'radio0', band: '2g', channel: '6', htmode: 'HE20', country: 'CN', ap_enabled: true },
                { name: 'radio1', band: '5g', channel: '36', htmode: 'VHT80', country: 'CN', ap_enabled: true },
              ],
              wifi7_live: {
                mlo: {
                  managed: true, configured: true, active: true, pending: false, links: 2,
                  can_disable: true, restore_mode: 'split', snapshot_available: true,
                  ifname: 'zte-mld0', ssid: 'RealMLO', encryption: 'sae-compat',
                },
              },
            }
          : url === '/api/wireless/ssids' ? { ssids: [foreignMld, managedMld] } : {}),
        post: async (url, body) => { posts.push({ url, body }); return { ok: true, pending: false }; },
      },
    };
    const onView = await renderRadiosTab(ctxOn);
    const form = dom.findAll(onView, (n) => n.tagName === 'FORM')[0];
    const optVals = dom.findAll(form, (n) => n.tagName === 'OPTION').map((o) => o.attrs?.value ?? o.value);
    assert.equal(optVals.includes('HE20'), false);
    assert.equal(optVals.includes('VHT80'), false);
    assert.ok(optVals.includes('EHT40') && optVals.includes('EHT160'));
    const mloSelect = dom.findAll(form, (n) => n.tagName === 'SELECT').find((s) => dom.findAll(s, (o) => o.tagName === 'OPTION' && (o.attrs?.value ?? o.value) === 'sae-compat').length > 0);
    const mloOptVals = dom.findAll(mloSelect, (o) => o.tagName === 'OPTION').map((o) => o.attrs?.value ?? o.value);
    assert.deepEqual(mloOptVals, ['sae-mixed', 'sae', 'sae-compat', 'owe']);
    assert.equal(mloSelect.value, 'sae-compat');
    const pwdInput = dom.findAll(form, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'password')[0];
    const pwdField = dom.findAll(form, (n) => n.className === 'field' && dom.findAll(n, (c) => c === pwdInput).length > 0)[0];
    assert.equal(pwdInput.disabled, false);
    assert.equal(pwdField.style.display, 'flex');
    await form.dispatch('submit');
    assert.equal(posts.length, 1);
    assert.equal(posts[0].body.action, 'save_mlo_unified');
    assert.equal(posts[0].body.encryption, 'sae-compat');
    assert.equal(posts[0].body.hidden, true);
    assert.equal('key' in posts[0].body, false);

    // Switching unified MLO card to sae-mixed saves encryption='sae-mixed' (not clamped to binary sae/sae-compat)
    posts.length = 0;
    mloSelect.value = 'sae-mixed';
    await mloSelect.dispatch('change');
    assert.equal(pwdInput.disabled, false);
    await form.dispatch('submit');
    assert.equal(posts.length, 1);
    assert.equal(posts[0].body.encryption, 'sae-mixed');

    // Switching unified MLO card to owe hides & disables password input, clears typed value, and omits key from payload
    posts.length = 0;
    pwdInput.value = 'TempPass1234';
    mloSelect.value = 'owe';
    await mloSelect.dispatch('change');
    assert.equal(pwdInput.disabled, true);
    assert.equal(pwdInput.value, '');
    assert.equal(pwdField.style.display, 'none');
    await form.dispatch('submit');
    assert.equal(posts.length, 1);
    assert.equal(posts[0].body.encryption, 'owe');
    assert.equal('key' in posts[0].body, false);

    // Switching back from owe to sae re-enables and reveals the password field
    posts.length = 0;
    mloSelect.value = 'sae';
    await mloSelect.dispatch('change');
    assert.equal(pwdInput.disabled, false);
    assert.equal(pwdField.style.display, 'flex');
    await form.dispatch('submit');
    assert.equal(posts.length, 1);
    assert.equal(posts[0].body.encryption, 'sae');

    // 2b. Initial OWE unified MLO card (has_key=false): hides password & allows saving OWE; switching to sae-mixed requires password
    const owePosts = [];
    const oweMld = { ...managedMld, encryption: 'owe', has_key: false };
    const oweView = await renderRadiosTab({
      store: createStore(),
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/wireless/radios'
          ? {
              radios: [
                { name: 'radio0', band: '2g', channel: '6', htmode: 'EHT40', country: 'CN', ap_enabled: true },
                { name: 'radio1', band: '5g', channel: '36', htmode: 'EHT160', country: 'CN', ap_enabled: true },
              ],
              wifi7_live: {
                mlo: {
                  managed: true, configured: true, active: true, pending: false, links: 2,
                  can_disable: true, ifname: 'zte-mld0', ssid: 'RealMLO', encryption: 'owe',
                },
              },
            }
          : url === '/api/wireless/ssids' ? { ssids: [oweMld] } : {}),
        post: async (url, body) => { owePosts.push({ url, body }); return { ok: true, pending: false }; },
      },
    });
    const oweForm = dom.findAll(oweView, (n) => n.tagName === 'FORM')[0];
    const oweSel = dom.findAll(oweForm, (n) => n.tagName === 'SELECT').find((s) => dom.findAll(s, (o) => o.tagName === 'OPTION' && (o.attrs?.value ?? o.value) === 'owe').length > 0);
    const owePwd = dom.findAll(oweForm, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'password')[0];
    const owePwdField = dom.findAll(oweForm, (n) => n.className === 'field' && dom.findAll(n, (c) => c === owePwd).length > 0)[0];
    assert.equal(oweSel.value, 'owe');
    assert.equal(owePwd.disabled, true);
    assert.equal(owePwdField.style.display, 'none');
    await oweForm.dispatch('submit');
    assert.equal(owePosts.length, 1);
    assert.equal(owePosts[0].body.encryption, 'owe');
    assert.equal('key' in owePosts[0].body, false);
    // Switching from OWE (has_key=false) to sae-mixed re-enables password and blocks empty password submit
    owePosts.length = 0;
    oweSel.value = 'sae-mixed';
    await oweSel.dispatch('change');
    assert.equal(owePwd.disabled, false);
    assert.equal(owePwdField.style.display, 'flex');
    await oweForm.dispatch('submit');
    assert.equal(owePosts.length, 0, 'switching from passwordless OWE to sae-mixed without password must be blocked');
    owePwd.value = 'NewMloPass123';
    await oweForm.dispatch('submit');
    assert.equal(owePosts.length, 1);
    assert.equal(owePosts[0].body.encryption, 'sae-mixed');
    assert.equal(owePosts[0].body.key, 'NewMloPass123');
    oweView._cleanup();

    const foreignRow = dom.findAll(onView, (n) => n.tagName === 'TR' && n.children.length === 5 && n.children[0].tagName === 'TD').find((r) => dom.collectText(r.children[0]).includes('ForeignMLD'));
    assert.ok(foreignRow && dom.collectText(foreignRow).includes('第三方 MLD · 只读'));
    assert.equal(dom.findAll(foreignRow.children[4], (n) => n.tagName === 'BUTTON').length, 0);

    posts.length = 0;
    const mloSw = dom.findAll(onView, (n) => n.tagName === 'INPUT' && n.attrs?.['aria-label'] === 'MLO 总开关')[0];
    await mloSw.dispatch('change');
    const disModal = storeOn.getState().modal;
    assert.ok(dom.collectText(disModal.content).includes('恢复开启 MLO 前的旧配置'));
    await dom.findAll(disModal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认关闭 MLO'))[0].click();
    assert.deepEqual(posts[0].body, { action: 'set_mlo', mlo: false, enabled: false, keep_current_creds: true });
    posts.length = 0;
    await mloSw.dispatch('change');
    const disModal2 = storeOn.getState().modal;
    const restoreOld = dom.findAll(disModal2.content, (n) => n.tagName === 'INPUT' && n.attrs?.name === 'mlo-restore-creds' && n.attrs?.value === 'false')[0];
    restoreOld.checked = true; await restoreOld.dispatch('change');
    await dom.findAll(disModal2.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认关闭 MLO'))[0].click();
    assert.deepEqual(posts[0].body, { action: 'set_mlo', mlo: false, enabled: false, keep_current_creds: false });
    onView._cleanup();

    // 3. Missing primaryMlo disables unified save
    const ctxMiss = {
      store: createStore(),
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/wireless/radios'
          ? { radios: [radio2g, radio5g], wifi7_live: { mlo: { managed: true, configured: true, active: true, pending: false, links: 2, can_disable: true, ifname: 'zte-mld0', ssid: 'RealMLO' } } }
          : { ssids: [] }),
        post: async () => ({ ok: true }),
      },
    };
    const missView = await renderRadiosTab(ctxMiss);
    assert.equal(dom.findAll(dom.findAll(missView, (n) => n.tagName === 'FORM')[0], (n) => n.tagName === 'BUTTON' && n.attrs?.type === 'submit')[0].disabled, true);
    missView._cleanup();
  } finally {
    dom.restore();
  }
});

test('MLO finite polling avoids false green, finishes on matching op, and stops cleanly at timeout', async () => {
  const readyRadios = [
    { name: 'radio0', band: '5g', disabled: false, ap_enabled: true },
    { name: 'radio1', band: '2g', disabled: false, ap_enabled: true },
  ];
  assert.equal(evaluateMloPoll({ expectMlo: true, res: { wifi7_live: { mlo: { pending: true } } } }).pending, true);
  assert.equal(evaluateMloPoll({ expectMlo: true, res: { wifi7_live: { mlo: { pending: false, managed: true, configured: true, active: true, links: 1 } } } }).ok, false);
  assert.equal(evaluateMloPoll({ expectMlo: true, res: { wifi7_live: { mlo: { pending: false, managed: true, configured: true, active: true, links: 2 } } } }).ok, true);
  assert.equal(evaluateMloPoll({ expectMlo: false, res: { radios: readyRadios } }).status, 'unknown');
  assert.equal(evaluateMloPoll({
    expectMlo: true,
    expectedOpId: 'op-new',
    res: { wifi7_live: { mlo: { pending: false, operation_id: 'op-old', last_error: '旧失败' } } },
  }).pending, true);

  const dom = installMiniDom();
  const ft = installFakeTimers();
  try {
    // Succeeds when matching operation completes
    const storeA = createStore();
    let getCountA = 0;
    const ctxA = {
      store: storeA,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wireless/radios') {
            getCountA += 1;
            if (getCountA === 1) return { radios: readyRadios, wifi7_live: { mlo: { managed: false, configured: false, active: false, pending: false, can_enable: true } } };
            if (getCountA === 2) return { radios: readyRadios, wifi7_live: { mlo: { pending: false, operation_id: 'op-old', last_error: '旧失败' } } };
            return { radios: readyRadios, wifi7_live: { mlo: { managed: true, configured: true, active: true, links: 2, pending: false, operation_id: 'op-new', op_phase: 'succeeded', can_disable: true } } };
          }
          return { ssids: [{ section: 'zte_wifi7_mlo', uci_section: 'zte_wifi7_mlo', name: 'zte_wifi7_mlo', device: 'radio0,radio1', role: 'mlo', managed: true, ssid: 'MyMLO', encryption: 'sae', has_key: true, disabled: false, ap_enabled: true }] };
        },
        post: async () => ({ ok: true, pending: true, operation_id: 'op-new' }),
      },
    };
    const vA = await renderRadiosTab(ctxA);
    vA.isConnected = true;
    await dom.findAll(vA, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('开启 Wi-Fi 7 MLO'))[0].click();
    await dom.findAll(storeA.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认开启 MLO'))[0].click();
    await ft.stepNext();
    assert.equal(storeA.getState().toasts.some((t) => t.message.includes('旧失败')), false);
    await ft.stepNext();
    assert.ok(storeA.getState().toasts.some((t) => t.message.includes('MLO 双链路已就绪')));
    vA._cleanup();

    // Persistent pending stops at default 40s timeout with manual refresh hint
    let callsB = 0;
    const startMs = ft.now;
    const ctxB = {
      store: createStore(),
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wireless/radios') {
            callsB += 1;
            return { radios: readyRadios, wifi7_live: { mlo: { managed: false, configured: true, active: false, pending: true, operation_id: 'op-stuck', op_target: 'enable', op_phase: 'pending' } } };
          }
          return { ssids: [] };
        },
        post: async () => ({ ok: true }),
      },
    };
    const vB = await renderRadiosTab(ctxB);
    vB.isConnected = true;
    let guard = 0;
    while (ft.pendingCount > 0 && guard < 100) { await ft.stepNext(); guard += 1; }
    assert.equal(ft.pollPendingCount(), 0);
    assert.ok(ft.now - startMs >= 38_000 && ft.now - startMs <= 48_000, `expected ~40s timeout, got ${ft.now - startMs}ms`);
    assert.ok(callsB <= 25, `expected bounded polls (~21), got ${callsB}`);
    assert.ok(dom.collectText(vB).includes('后台仍在应用配置，页面将自动同步最新状态'));
    assert.equal(dom.collectText(vB).includes('手动刷新'), false);
    vB._cleanup();

    // save_mlo_unified with stale op_phase='succeeded' + pending=true must NOT hijack old enable operation_id,
    // and auto-refresh retries are strictly bounded at 8
    const storeC = createStore();
    let callsC = 0;
    const ctxC = {
      store: storeC,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wireless/radios') {
            callsC += 1;
            return { radios: readyRadios, wifi7_live: { mlo: { managed: true, configured: true, active: false, links: 0, pending: true, operation_id: 'op-old-en', op_target: 'enable', op_phase: 'succeeded', can_disable: true } } };
          }
          return { ssids: [{ section: 'zte_wifi7_mlo', uci_section: 'zte_wifi7_mlo', name: 'zte_wifi7_mlo', device: 'radio0,radio1', role: 'mlo', managed: true, ssid: 'MyMLO', encryption: 'sae', has_key: true, disabled: true, ap_enabled: false }] };
        },
        post: async () => ({ ok: true, pending: true, operation_id: 'op-old-en' }),
      },
    };
    const vC = await renderRadiosTab(ctxC);
    vC.isConnected = true;
    await ft.advanceBy(20_000);
    assert.equal(storeC.getState().toasts.some((t) => t.message.includes('MLO 切换失败')), false);
    assert.equal(dom.collectText(vC).includes('正在开启并核验 MLO…'), false);
    assert.equal(callsC, 9, '1 initial + 8 bounded simple refreshes');
    assert.equal(ft.pollPendingCount(), 0);
    vC._cleanup();

    // Unified save hitting transient wifi lock ({pending:true, op_phase:'succeeded'}) retries and unlocks controls
    const storeD = createStore();
    let callsD = 0;
    const ctxD = {
      store: storeD,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wireless/radios') {
            callsD += 1;
            const locked = callsD === 2;
            return {
              radios: readyRadios,
              wifi7_live: {
                mlo: {
                  managed: true, configured: true, active: !locked, links: locked ? 0 : 2,
                  pending: locked, operation_id: 'op-old-en', op_target: 'enable', op_phase: 'succeeded', can_disable: !locked,
                },
              },
            };
          }
          return { ssids: [{ section: 'zte_wifi7_mlo', uci_section: 'zte_wifi7_mlo', name: 'zte_wifi7_mlo', device: 'radio0,radio1', role: 'mlo', managed: true, ssid: 'MyMLO', encryption: 'sae', has_key: true, disabled: false, ap_enabled: true }] };
        },
        post: async () => ({ ok: true }),
      },
    };
    const vD = await renderRadiosTab(ctxD);
    vD.isConnected = true;
    await dom.findAll(vD, (n) => n.tagName === 'FORM')[0].dispatch('submit');
    await ft.advanceBy(1600);
    assert.equal(dom.findAll(vD, (n) => n.tagName === 'INPUT' && n.attrs?.['aria-label'] === 'MLO 总开关')[0].disabled, true);
    assert.equal(dom.findAll(vD, (n) => n.tagName === 'BUTTON' && n.attrs?.type === 'submit')[0].disabled, true);
    await ft.advanceBy(2100);
    assert.equal(dom.findAll(vD, (n) => n.tagName === 'INPUT' && n.attrs?.['aria-label'] === 'MLO 总开关')[0].disabled, false);
    assert.equal(dom.findAll(vD, (n) => n.tagName === 'BUTTON' && n.attrs?.type === 'submit')[0].disabled, false);
    assert.equal(ft.pollPendingCount(), 0);
    vD._cleanup();
  } finally {
    ft.restore();
    dom.restore();
  }
});

test('mesh preserves dual-band sae-compat and setup wizard handles MLO pending/terminal states', async () => {
  const dom = installMiniDom();
  const flush = async () => { for (let i = 0; i < 24; i += 1) await Promise.resolve(); };
  try {
    // 1. mesh.js preserves sae-compat
    const meshPosts = [];
    const mView = await renderMeshTab({
      store: createStore(),
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/wireless/mesh'
          ? { enabled: true, running: true, arch_mode: 'zmesh_hybrid', role: 'controller', backhaul_mode: 'auto', smart_connect: false, ssid: 'Mesh2G', ssid_5g: 'Mesh5G', encryption: 'sae-compat', encryption_5g: 'sae-compat', has_passphrase: true, has_passphrase_5g: true, nodes: [], discovered: [] }
          : { clients: [] }),
        post: async (url, body) => { meshPosts.push({ url, body }); return { ok: true }; },
      },
    });
    const encSels = dom.findAll(mView, (n) => n.tagName === 'SELECT').filter((s) => dom.findAll(s, (o) => o.tagName === 'OPTION' && (o.attrs?.value ?? o.value) === 'sae-compat').length > 0);
    assert.equal(encSels.length, 2);
    await dom.findAll(mView, (n) => n.tagName === 'FORM')[0].dispatch('submit');
    await flush();
    assert.equal(meshPosts[0].body.encryption, 'sae-compat');
    assert.equal(meshPosts[0].body.encryption_5g, 'sae-compat');

    // 1b. mesh.js synthesizes 5G SSID when smart_connect=false and ssid_5g is blank so encryption_5g isn't dropped
    const meshPostsBlank = [];
    const mViewBlank = await renderMeshTab({
      store: createStore(),
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/wireless/mesh'
          ? { enabled: true, running: true, arch_mode: 'zmesh_hybrid', role: 'controller', backhaul_mode: 'auto', smart_connect: false, ssid: 'HomeMesh', ssid_5g: '', encryption: 'sae-mixed', encryption_5g: 'sae-compat', has_passphrase: true, nodes: [], discovered: [] }
          : { clients: [] }),
        post: async (url, body) => { meshPostsBlank.push({ url, body }); return { ok: true }; },
      },
    });
    await dom.findAll(mViewBlank, (n) => n.tagName === 'FORM')[0].dispatch('submit');
    await flush();
    assert.equal(meshPostsBlank[0].body.ssid_5g, 'HomeMesh-5G');
    assert.equal(meshPostsBlank[0].body.encryption_5g, 'sae-compat');

    // 2. setup.js resolveSetupMlo + pending blocks duplicate submit + matching terminal updates receipt
    assert.equal(resolveSetupMlo({ wifi_mlo_managed: false, wifi_mlo_can_enable: false, wifi_mlo_last_error: 'MLO 失败' }).lastError, 'MLO 失败');
    assert.equal(resolveSetupMlo({ wifi_mlo: true, wifi_mlo_active: true, wifi_mlo_supported: true }).canEnable, false);

    const posts = [];
    let auditState = {
      score: 80, issue_count: 1, optimal_count: 2, setup_completed: false,
      checks: [{ id: 'wifi', title: 'Wi-Fi 7', status: 'warn', current: 'auto', recommended: '36', auto_fixable: true }],
      current: { wifi7_live: { mlo: { managed: false, configured: false, active: false, pending: false, can_enable: true, required_confirmations: [] } } },
    };
    const store = createStore();
    const view = await renderSetupWizardView({
      store,
      api: {
        isReplayMode: () => false,
        get: async (url) => (url.includes('audit') ? auditState : { targets: [] }),
        post: async (url, body) => {
          posts.push({ url, body });
          return { ok: true, pending: true, operation_id: 'op-setup-1', applied_count: 0, skipped_count: 0, failed_count: 0, steps: [{ id: 'mlo', title: 'MLO', status: 'pending', pending: true, detail: '切换中' }] };
        },
      },
    });
    await dom.findAll(view, (n) => n.tagName === 'BUTTON' && n.dataset?.step === '3')[0].click();
    await dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用推荐配置'))[0].click();
    await dom.findAll(store.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认应用'))[0].click();
    await flush();
    assert.equal(posts.length, 1);
    const pendingBtn = dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('MLO 切换中…'))[0];
    assert.equal(pendingBtn.disabled, true);
    await pendingBtn.click();
    assert.equal(posts.length, 1);

    auditState = {
      ...auditState,
      current: { wifi7_live: { mlo: { managed: true, configured: true, active: false, links: 1, pending: false, operation_id: 'op-setup-1', op_target: 'enable', op_phase: 'succeeded', can_disable: true } } },
    };
    await dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('重新体检'))[0].click();
    await flush();
    const warnTxt = dom.collectText(view);
    assert.equal(warnTxt.includes('已应用'), false, 'active=false/links=1 must not show green 已应用');
    assert.ok(warnTxt.includes('部分失败') && warnTxt.includes('active=false, links=1'));

    // Re-verify normal succeeded dual-link case
    const storeOk = createStore();
    let okAudit = {
      score: 80, issue_count: 1, optimal_count: 2, setup_completed: false,
      checks: [{ id: 'wifi', title: 'Wi-Fi 7', status: 'warn', current: 'auto', recommended: '36', auto_fixable: true }],
      current: { wifi7_live: { mlo: { managed: false, configured: false, active: false, pending: false, can_enable: true, required_confirmations: [] } } },
    };
    const vOk = await renderSetupWizardView({
      store: storeOk,
      api: {
        isReplayMode: () => false,
        get: async (url) => (url.includes('audit') ? okAudit : { targets: [] }),
        post: async () => ({ ok: true, pending: true, operation_id: 'op-setup-2', applied_count: 0, skipped_count: 0, failed_count: 0, steps: [{ id: 'mlo', title: 'MLO', status: 'pending', pending: true, detail: '切换中' }] }),
      },
    });
    await dom.findAll(vOk, (n) => n.tagName === 'BUTTON' && n.dataset?.step === '3')[0].click();
    await dom.findAll(vOk, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用推荐配置'))[0].click();
    await dom.findAll(storeOk.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认应用'))[0].click();
    await flush();
    okAudit = {
      ...okAudit,
      current: { wifi7_live: { mlo: { managed: true, configured: true, active: true, links: 2, pending: false, operation_id: 'op-setup-2', op_target: 'enable', op_phase: 'succeeded', can_disable: true } } },
    };
    await dom.findAll(vOk, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('重新体检'))[0].click();
    await flush();
    assert.ok(dom.collectText(vOk).includes('已应用'));
  } finally {
    dom.restore();
  }
});

test('app-shell tx expiry uses single non-overlapping retry chain on pending+1s, recovers after +12s outage, and leaves zero timers on destroy', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  const mkApi = () => ({
    isReplayMode: () => false,
    get: async () => ({}),
    post: async () => ({ ok: true }),
    authStatus: async () => ({ password_empty: false }),
  });
  const mkStore = (txStatus) => createStore({
    auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
    txStatus,
  });
  let revertedEvents = 0;
  winEt.addEventListener('ferro:tx-reverted', () => { revertedEvents += 1; });
  try {
    // 1. Codex 2A P1-04 exact repro: 90s expiry returns pending + deadline_remaining_s=1,
    // then network drops until +12s (102s) and recovers to idle.
    const t0 = ft.now;
    const txBase = { tx_id: 'net-P104', tx_kind: 'net_tx', phase: 'pending_confirm', state: 'applied' };
    const store1 = mkStore({ ...txBase, deadline_remaining_s: 90 });
    const reqTimesSec = [];
    let networkRecovered = false;
    store1.bindHooks({
      refreshTxStatus: async () => {
        const elapsedSec = Math.round((ft.now - t0) / 1000);
        reqTimesSec.push(elapsedSec);
        if (reqTimesSec.length === 1) {
          const pendingOne = { ...txBase, deadline_remaining_s: 1 };
          store1.setState({ txStatus: pendingOne });
          return pendingOne;
        }
        if (!networkRecovered) throw new Error('network down');
        store1.setState({ txStatus: null });
        return null;
      },
      navigate: () => {},
      refreshOverview: async () => {},
    });
    const shell1 = mountAppShell({ rootEl: document.createElement('div'), store: store1, api: mkApi() });
    await ft.advanceBy(90_000);
    assert.deepEqual(reqTimesSec, [90], 'expiry triggers single initial refresh at 90s');
    assert.equal(ft.pendingCount, 1, 'only the single 1s countdown timer may remain active after pending+1s');
    assert.equal(ft.intervalCount(), 1);
    assert.equal(revertedEvents, 0);

    await ft.advanceBy(12_000);
    assert.deepEqual(reqTimesSec, [90, 91, 94, 97, 100], 'single retry chain must not overlap at 93/96/99s');
    assert.equal(ft.pendingCount, 1, 'only one retry timeout must remain scheduled');
    assert.equal(ft.intervalCount(), 0);
    networkRecovered = true;
    await ft.advanceBy(2_000);
    assert.deepEqual(reqTimesSec, [90, 91, 94, 97, 100, 103]);
    assert.equal(revertedEvents, 1, 'must emit ferro:tx-reverted once network recovers after +12s');
    assert.equal(ft.intervalCount(), 0);
    await ft.advanceBy(2_000);
    assert.deepEqual(reqTimesSec, [90, 91, 94, 97, 100, 103], 'no extra tx retries after recovery');
    assert.equal(ft.pendingCount, 0);
    shell1.destroy();

    // 2. Destroy at 90s + 1s (after retry scheduled) leaves zero dangling timers
    const tx2 = { tx_id: 'net-D1', tx_kind: 'net_tx', phase: 'pending_confirm', state: 'applied' };
    const store2 = mkStore({ ...tx2, deadline_remaining_s: 90 });
    let calls2 = 0;
    store2.bindHooks({
      refreshTxStatus: async () => {
        calls2 += 1;
        if (calls2 === 1) {
          const pendingOne = { ...tx2, deadline_remaining_s: 1 };
          store2.setState({ txStatus: pendingOne });
          return pendingOne;
        }
        throw new Error('offline');
      },
      navigate: () => {},
      refreshOverview: async () => {},
    });
    const shell2 = mountAppShell({ rootEl: document.createElement('div'), store: store2, api: mkApi() });
    await ft.advanceBy(91_000);
    assert.equal(calls2, 2);
    shell2.destroy();
    const timersAfterDestroy = ft.pendingCount;
    assert.equal(timersAfterDestroy, 0);
    await ft.advanceBy(30_000);
    assert.equal(calls2, 2);
    assert.equal(revertedEvents, 1);

    // 3. Destroy while refreshTxStatus() is in flight prevents resolving promise from arming new timers
    const tx3 = { tx_id: 'net-D2', tx_kind: 'net_tx', phase: 'pending_confirm', state: 'applied' };
    const store3 = mkStore({ ...tx3, deadline_remaining_s: 90 });
    let resolveInFlight;
    store3.bindHooks({
      refreshTxStatus: () => new Promise((resolve) => { resolveInFlight = resolve; }),
      navigate: () => {},
      refreshOverview: async () => {},
    });
    const shell3 = mountAppShell({ rootEl: document.createElement('div'), store: store3, api: mkApi() });
    await ft.advanceBy(91_000);
    shell3.destroy();
    assert.equal(ft.pendingCount, 0);
    resolveInFlight({ ...tx3, deadline_remaining_s: 1 });
    await ft.flushMicrotasks();
    assert.equal(ft.pendingCount, 0);
    assert.equal(revertedEvents, 1);

    // 4. Server repeatedly returning pending + deadline_remaining_s=1 stays bounded (no infinite 1s loop)
    const tx4 = { tx_id: 'net-LOOP', tx_kind: 'net_tx', phase: 'pending_confirm', state: 'applied' };
    const store4 = mkStore({ ...tx4, deadline_remaining_s: 90 });
    let calls4 = 0;
    store4.bindHooks({
      refreshTxStatus: async () => {
        calls4 += 1;
        const stuck = { ...tx4, deadline_remaining_s: 1 };
        store4.setState({ txStatus: stuck });
        return stuck;
      },
      navigate: () => {},
      refreshOverview: async () => {},
    });
    const shell4 = mountAppShell({ rootEl: document.createElement('div'), store: store4, api: mkApi() });
    await ft.advanceBy(150_000);
    assert.equal(calls4, 7, '1 initial + 1 single countdown wait + 5 bounded retries');
    assert.equal(ft.pendingCount, 0);
    assert.equal(revertedEvents, 1);
    shell4.destroy();
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('topicsForRoute covers all 10 domains / 35 sidebar routes (top-level overview & store + 33 submenus) and deep-link aliases with valid canonical topics', () => {
  const domainKeys = Object.keys(SIDEBAR_SUBMENUS);
  assert.equal(domainKeys.length, 10);
  assert.deepEqual(domainKeys, NAV_DOMAINS.map((d) => d.key));

  // Overview & Store are direct top-level 1-click entries; connections under traffic, resources under lab (诊断中心)
  assert.deepEqual(SIDEBAR_SUBMENUS.overview, [], 'overview must be top-level direct item with no redundant submenus');
  assert.deepEqual(SIDEBAR_SUBMENUS.store, [], 'store must be top-level direct item with no redundant submenus');
  assert.ok(SIDEBAR_SUBMENUS.traffic.some((it) => it.route === 'overview/connections' && it.title === '活跃连接'));
  assert.ok(SIDEBAR_SUBMENUS.lab.some((it) => it.route === 'overview/resources' && it.title === '系统资源'));
  assert.equal(resolveSidebarDomain('overview', 'overview'), 'overview');
  assert.equal(resolveRouteTitle('overview', 'overview'), '运行总览');
  assert.equal(resolveSidebarDomain('system', 'extensions'), 'store');
  assert.equal(resolveRouteTitle('system', 'extensions'), '软件商店');
  assert.equal(resolveSidebarDomain('overview', 'connections'), 'traffic');
  assert.equal(resolveSidebarSubItem('overview', 'connections')?.route, 'overview/connections');
  assert.equal(resolveRouteTitle('overview', 'connections'), '活跃连接');
  assert.equal(resolveSidebarDomain('overview', 'resources'), 'lab');
  assert.equal(resolveSidebarSubItem('overview', 'resources')?.route, 'overview/resources');
  assert.equal(resolveRouteTitle('overview', 'resources'), '系统资源');
  assert.deepEqual(parseHash('#traffic/connections'), { domain: 'overview', subRoute: 'connections', hash: '#overview/connections' });
  assert.deepEqual(parseHash('#system/resources'), { domain: 'overview', subRoute: 'resources', hash: '#overview/resources' });
  assert.deepEqual(parseHash('#services/socat'), { domain: 'security', subRoute: 'nat', hash: '#security/nat?tab=ipv6', tab: 'ipv6', initialTab: 'ipv6' });
  assert.deepEqual(parseHash('#services/upnp'), { domain: 'security', subRoute: 'nat', hash: '#security/nat?tab=upnp', tab: 'upnp', initialTab: 'upnp' });
  assert.deepEqual(parseHash('#system/ota?tab=power'), { domain: 'system', subRoute: 'general', hash: '#system/general?tab=power', tab: 'power', initialTab: 'power' });
  assert.deepEqual(topicsForRoute(parseHash('#traffic/apps?tab=proto')), []);
  assert.deepEqual(topicsForRoute(parseHash('#traffic/apps?tab=policy')), ['clients_policy']);
  assert.deepEqual(topicsForRoute(parseHash('#traffic/apps?tab=live')), ['apps']);

  const sidebarSubRoutes = domainKeys.flatMap((d) => SIDEBAR_SUBMENUS[d].map((item) => item.route));
  assert.equal(sidebarSubRoutes.length, 33, `expected 33 SIDEBAR_SUBMENUS routes, got ${sidebarSubRoutes.length}`);
  const sidebarRoutes = ['overview', 'system/extensions', ...sidebarSubRoutes];
  assert.equal(sidebarRoutes.length, 35);
  assert.equal(Object.keys(ROUTE_TOPIC_MAP).length, 37);
  // wireless/fttr deep link cleanly highlights the unified 全屋组网 (wireless/mesh) sidebar item
  assert.equal(resolveSidebarSubItem('wireless', 'fttr')?.route, 'wireless/mesh');
  assert.equal(resolveRouteTitle('wireless', 'fttr'), '全屋组网');

  const sseRust = fs.readFileSync(path.join(REPO_ROOT, 'package/zte/zte-rs/crates/ferro-apid/src/sse.rs'), 'utf8');
  const allTopicsBlock = sseRust.match(/pub const ALL_TOPICS:[\s\S]*?=\s*&\[([\s\S]*?)\];/);
  assert.ok(allTopicsBlock, 'ALL_TOPICS table must exist in ferro-apid/src/sse.rs');
  const backendTopics = [...allTopicsBlock[1].matchAll(/\(TOPIC_[A-Z0-9_]+,\s*"([a-z0-9_]+)"\)/g)].map((m) => m[1]);
  assert.equal(backendTopics.length, 39, `expected 39 canonical backend SSE topics, got ${backendTopics.length}`);
  const canonicalTopicSet = new Set(backendTopics);

  const sse = createSseClient({ store: createStore() });
  const sseEventSet = new Set(sse.canonicalEvents);
  assert.ok(sseEventSet.has('stream.hello'), 'sse.js must listen for stream.hello');
  for (const topic of canonicalTopicSet) {
    assert.ok(sseEventSet.has(`${topic}.delta`), `sse.js missing canonical delta listener for ${topic}.delta`);
  }

  for (const route of sidebarRoutes) {
    assert.equal(Object.hasOwn(ROUTE_TOPIC_MAP, route), true, `ROUTE_TOPIC_MAP missing sidebar route: ${route}`);
    const topics = topicsForRoute(parseHash(`#${route}`));
    assert.deepEqual(topics, ROUTE_TOPIC_MAP[route], `topicsForRoute mismatch for ${route}`);
    assert.notEqual(topics, ROUTE_TOPIC_MAP[route], `topicsForRoute must return a copy for ${route}`);
    if (route === 'lab/blackbox' || route === 'security/firewall' || route === 'services/gate') {
      assert.deepEqual(topics, []);
    } else {
      assert.ok(topics.length > 0, `expected non-empty topics for ${route}`);
    }
    for (const t of topics) {
      assert.ok(canonicalTopicSet.has(t), `invalid topic "${t}" returned for ${route}`);
      assert.ok(sseEventSet.has(`${t}.delta`), `unregistered delta event "${t}.delta" for ${route}`);
    }
  }

  // Deep-link aliases & explicit zero-topic routes
  assert.deepEqual(topicsForRoute(parseHash('#system/processes')), ['processes']);
  assert.deepEqual(topicsForRoute(parseHash('#services/access-pppoe')), ['pppoe']);
  assert.deepEqual(topicsForRoute({ domain: 'services', subRoute: 'pppoe' }), ['pppoe']);
  assert.deepEqual(topicsForRoute({ domain: 'services', subRoute: 'portal' }), ['portal']);
  assert.deepEqual(topicsForRoute(parseHash('#system/setup')), []);
  assert.deepEqual(topicsForRoute(parseHash('#lab/blackbox')), []);
  assert.deepEqual(topicsForRoute(parseHash('#services/gate?tab=acme')), [], 'ferrogate console must not trigger 8s topology SSE re-render');
  assert.deepEqual(topicsForRoute(parseHash('#overview/topology')), ['overview', 'clients', 'gate'], 'topology canvas still receives gate.delta');
  assert.deepEqual(topicsForRoute(parseHash('#overview/timemachine')), []);
  assert.deepEqual(topicsForRoute(parseHash('#security/pppoe')), ['pppoe']);
  assert.deepEqual(topicsForRoute(parseHash('#security/portal')), ['portal']);
  assert.deepEqual(topicsForRoute(parseHash('#wan/ipv6')), ['interfaces']);
  assert.deepEqual(topicsForRoute(parseHash('#wireless/wifi7')), ['radios']);
  assert.deepEqual(topicsForRoute(parseHash('#system/cron')), ['sys_services']);

  // Every canonical route in route-registry must also resolve only to valid canonical topics
  for (const r of getAllCanonicalRoutes()) {
    const topics = topicsForRoute(parseHash(`#${r.route}`));
    for (const t of topics) {
      assert.ok(canonicalTopicSet.has(t), `canonical route ${r.route} resolved invalid topic "${t}"`);
    }
  }
});

test('SSE client handles stream.hello, dynamic setTopics deduplication, setPaused toggle, and onTopic/wildcard dispatch', async () => {
  const store = createStore();
  const posts = [];
  const api = {
    post: async (url, body, opts) => {
      posts.push({ url, body, opts });
      return { ok: true };
    },
  };

  let capturedUrl = '';
  let capturedOpts = null;
  const listeners = new Map();
  class FakeES {
    constructor(url, opts) {
      capturedUrl = url;
      capturedOpts = opts;
      this.readyState = 1;
    }
    addEventListener(name, fn) { listeners.set(name, fn); }
    close() { this.readyState = 2; }
  }

  const sse = createSseClient({ store, api, EventSourceImpl: FakeES });
  try {
    assert.equal(sse.connect(['pon']), true);
    assert.equal(capturedUrl, '/api/stream?topics=pon');
    assert.equal(capturedUrl.includes('token='), false);
    assert.equal(capturedOpts?.withCredentials, true);
    assert.equal(posts.length, 0);

    // stream.hello establishes stream_id without redundant POST when server topics match desired topics
    listeners.get('stream.hello')({
      lastEventId: '1',
      data: JSON.stringify({ stream_id: 7, topics: ['pon'] }),
    });
    assert.equal(sse.getStreamId(), 7);
    assert.equal(posts.length, 0);

    // Dynamic setTopics sends POST /api/stream/topics and deduplicates identical sets
    await sse.setTopics(['mesh', 'clients']);
    assert.equal(posts.length, 1);
    assert.equal(posts[0].url, '/api/stream/topics');
    assert.deepEqual(posts[0].body, { stream_id: 7, topics: ['mesh', 'clients'], refresh: false });
    assert.equal(posts[0].opts?.keepCache, true);
    assert.equal(posts[0].opts?.allowInReplay, true);

    await sse.setTopics(['mesh', 'clients']);
    assert.equal(posts.length, 1, 'identical setTopics call must be deduplicated');

    // Pause updates store.livePaused and sends empty topics list; resume restores topics with refresh: true
    sse.setPaused(true);
    await Promise.resolve();
    assert.equal(store.getState().livePaused, true);
    assert.equal(sse.isPaused(), true);
    assert.equal(posts.length, 2);
    assert.deepEqual(posts[1].body, { stream_id: 7, topics: [], refresh: false });

    sse.setPaused(true);
    await Promise.resolve();
    assert.equal(posts.length, 2, 'repeated setPaused(true) must be a no-op');

    sse.setPaused(false);
    await Promise.resolve();
    assert.equal(store.getState().livePaused, false);
    assert.equal(sse.isPaused(), false);
    assert.equal(posts.length, 3);
    assert.deepEqual(posts[2].body, { stream_id: 7, topics: ['mesh', 'clients'], refresh: true });

    // Order-insensitive deduplication and explicit refresh override
    await sse.setTopics(['clients', 'mesh']);
    assert.equal(posts.length, 3, 'reordered identical topic set must be deduplicated');
    await sse.setTopics(['mesh', 'clients'], { refresh: true });
    assert.equal(posts.length, 4);
    assert.deepEqual(posts[3].body, { stream_id: 7, topics: ['mesh', 'clients'], refresh: true });

    // onTopic exact and '*' wildcard dispatch + unsubscribe
    const ponCalls = [];
    const wildCalls = [];
    const unsubPon = sse.onTopic('pon.delta', (payload, evName, seq) => {
      ponCalls.push({ payload, evName, seq });
    });
    const unsubWild = sse.onTopic('*', (evName, payload, seq) => {
      wildCalls.push({ evName, payload, seq });
    });

    listeners.get('pon.delta')({
      lastEventId: '11',
      data: JSON.stringify({ state: 'O5', rx_dbm: -19.2 }),
    });
    assert.deepEqual(ponCalls, [{ payload: { state: 'O5', rx_dbm: -19.2 }, evName: 'pon.delta', seq: 11 }]);
    assert.deepEqual(wildCalls, [{ evName: 'pon.delta', payload: { state: 'O5', rx_dbm: -19.2 }, seq: 11 }]);
    assert.equal(store.getState().sseLastSeq, 11);

    listeners.get('mesh.delta')({
      lastEventId: '12',
      data: JSON.stringify({ nodes: 2 }),
    });
    assert.equal(ponCalls.length, 1, 'exact listener must ignore unrelated delta events');
    assert.equal(wildCalls.length, 2);
    assert.deepEqual(wildCalls[1], { evName: 'mesh.delta', payload: { nodes: 2 }, seq: 12 });

    unsubPon();
    unsubWild();
    listeners.get('pon.delta')({
      lastEventId: '13',
      data: JSON.stringify({ state: 'O5', rx_dbm: -18.8 }),
    });
    assert.equal(ponCalls.length, 1, 'unsubscribed exact listener must not fire');
    assert.equal(wildCalls.length, 2, 'unsubscribed wildcard listener must not fire');
  } finally {
    sse.disconnect();
  }
});

test('api client primeCache (consume-once), withSilentReuse, and POST cache invalidation vs keepCache', async () => {
  const store = createStore();
  let getCalls = 0;
  let postCalls = 0;
  let seq = 0;
  const api = createApiClient({
    store,
    fetchImpl: async (url, init) => {
      if (init.method === 'GET') getCalls += 1;
      if (init.method === 'POST') postCalls += 1;
      seq += 1;
      return {
        ok: true,
        status: 200,
        headers: new Map([['content-type', 'application/json']]),
        text: async () => JSON.stringify({ url, method: init.method, seq, source: 'network' }),
      };
    },
  });

  // 1. primeCache serves primed payload with 0 fetch calls (consume-once)
  const primedIptv = { enabled: true, vlan: 43, source: 'sse-primed' };
  api.primeCache('/api/wan/iptv', primedIptv, 5000);
  const firstGet = await api.get('/api/wan/iptv');
  assert.deepEqual(firstGet, primedIptv);
  assert.equal(getCalls, 0, 'primed GET must consume cache with 0 fetch calls');

  const secondGet = await api.get('/api/wan/iptv');
  assert.equal(getCalls, 1, 'second GET after consume-once prime must hit fetch');
  assert.equal(secondGet.source, 'network');

  // 2. withSilentReuse reuses recent GET responses without calling fetch and restores depth on error
  const silentHit = await api.withSilentReuse(() => api.get('/api/wan/iptv'));
  assert.deepEqual(silentHit, secondGet);
  assert.equal(getCalls, 1, 'withSilentReuse must serve recent GET from cache');

  await assert.rejects(
    () => api.withSilentReuse(async () => { throw new Error('render-abort'); }),
    /render-abort/
  );
  const afterErrorGet = await api.get('/api/wan/iptv');
  assert.equal(getCalls, 2, 'GET outside withSilentReuse after error must hit fetch');

  // 3. POST with { keepCache: true } preserves both recentGetCache and primedCache
  const primedDns = { upstream: ['223.5.5.5'], source: 'sse-primed' };
  api.primeCache('/api/services/dns', primedDns, 5000);
  await api.post('/api/stream/topics', { stream_id: 7, topics: ['iptv'] }, { keepCache: true });
  assert.equal(postCalls, 1);

  const reusedAfterKeep = await api.withSilentReuse(() => api.get('/api/wan/iptv'));
  assert.deepEqual(reusedAfterKeep, afterErrorGet);
  assert.equal(getCalls, 2, 'POST with keepCache:true must keep recent GET cache');

  const dnsPrimedHit = await api.get('/api/services/dns');
  assert.deepEqual(dnsPrimedHit, primedDns);
  assert.equal(getCalls, 2, 'POST with keepCache:true must keep primed cache');

  // 4. Normal POST clears both recentGetCache and primedCache
  api.primeCache('/api/services/dhcp', { leases: [], source: 'sse-primed' }, 5000);
  await api.post('/api/wan/iptv', { enabled: false });
  assert.equal(postCalls, 2);

  const afterNormalPost = await api.withSilentReuse(() => api.get('/api/wan/iptv'));
  assert.equal(getCalls, 3, 'normal POST must invalidate recent GET cache');
  assert.equal(afterNormalPost.source, 'network');

  const dhcpAfterPost = await api.get('/api/services/dhcp');
  assert.equal(getCalls, 4, 'normal POST must invalidate primed cache');
  assert.equal(dhcpAfterPost.source, 'network');

  // 5. Explicit clearCache clears both caches
  api.primeCache('/api/services/lan', { ip: '192.168.1.1', source: 'sse-primed' }, 5000);
  api.clearCache();
  const lanAfterClear = await api.withSilentReuse(() => api.get('/api/services/lan'));
  assert.equal(getCalls, 5, 'clearCache must evict primed and recent caches');
  assert.equal(lanAfterClear.source, 'network');
});

test('system panel switch applies immediately, preserves edits, ignores pending SSE and rolls back on failure', async () => {
  const dom = installMiniDom();
  try {
    const posts = [];
    const feedback = [];
    let fail = false;
    let onGeneral;
    const store = createStore();
    store.toast = (message, tone) => feedback.push([message, tone]);
    const host = await renderSystemView({
      store,
      sse: { onTopic: (_, fn) => { onGeneral = fn; return () => {}; } },
      api: {
        get: async () => ({ hostname: 'G100', timezone: 'CST-8', zonename: 'Asia/Shanghai', led_enabled: true }),
        post: async (url, body) => {
          posts.push([url, body]);
          if (fail) throw new Error('设备繁忙');
          return { saved: true, applied_live: true, led_enabled: body.enabled };
        },
      },
    }, 'general');
    host.firstChild.isConnected = true;
    const toggle = dom.findAll(host, (n) => n.attrs?.['aria-label'] === '面板指示灯')[0];
    const hostname = dom.findAll(host, (n) => n.value === 'G100')[0];
    hostname.value = 'unsaved';
    assert.equal(toggle.checked, true);
    toggle.checked = false;
    const pending = toggle.dispatch('change');
    assert.equal(toggle.disabled, true);
    onGeneral({ led_enabled: true });
    assert.equal(toggle.checked, false);
    await pending;
    assert.deepEqual(posts, [['/api/system/general', { action: 'set_led', enabled: false }]]);
    assert.match(dom.collectText(host), /已熄灯/);
    assert.equal(toggle.disabled, false);
    fail = true;
    toggle.checked = true;
    await toggle.dispatch('change');
    assert.equal(toggle.checked, false);
    assert.match(feedback.at(-1)[0], /设备繁忙/);
    onGeneral({ led_enabled: true });
    assert.equal(toggle.checked, true);
    assert.equal(hostname.value, 'unsaved');
    host._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('system/ota patches sys_general.delta in-place preserving update banner and app-shell omits manual live pill', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  try {
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
    });
    store.bindHooks({
      refreshTxStatus: async () => {},
      navigate: () => {},
      refreshOverview: async () => {},
    });
    const listeners = new Map();
    let unsubCount = 0;
    const sse = {
      onTopic(ev, fn) {
        listeners.set(ev, fn);
        return () => {
          unsubCount += 1;
          if (listeners.get(ev) === fn) listeners.delete(ev);
        };
      },
      setTopics: async () => {},
    };
    const api = {
      isReplayMode: () => false,
      get: async (url) => {
        if (url === '/api/system/ota') {
          return {
            board_id: 'g100s-17n3',
            current_version: '5.0.6',
            boot_confirmed: true,
            phase: 'idle',
            update_available: false,
            mem_total_bytes: 512 * 1024 * 1024,
            mem_available_bytes: 256 * 1024 * 1024,
          };
        }
        if (url === '/api/system/ota?check=1') {
          return {
            board_id: 'g100s-17n3',
            current_version: '5.0.6',
            boot_confirmed: true,
            phase: 'idle',
            checked_at: 1700000100,
            update_available: false,
            check_message: '当前固件已是最新稳定版',
          };
        }
        if (url === '/api/system/general') {
          return {
            hostname: 'FerroOS-G100',
            timezone: 'CST-8',
            zonename: 'Asia/Shanghai',
            uptime_sec: 3660,
            loadavg: '0.12 0.10 0.08',
            mem_total_kib: 524288,
            mem_available_kib: 262144,
            soc_temp_millic: 48200,
            cpufreq: { cur_freq_khz: 900000, governor: 'schedutil', available_freqs_khz: [500000, 900000, 1200000] },
          };
        }
        return {};
      },
      post: async () => ({ ok: true }),
      del: async () => ({ ok: true }),
      authStatus: async () => ({ password_empty: false }),
    };

    const host = await renderSystemView({ api, store, sse, board: { board_id: 'g100s-17n3', model: 'G100S-17N3' } }, 'ota');
    assert.equal(host._handlesSse, true, 'system/ota host must declare _handlesSse === true');
    assert.equal(typeof listeners.get('sys_general.delta'), 'function', 'system/ota must register sys_general.delta via ctx.sse.onTopic');

    const wrapBefore = host.firstChild;
    wrapBefore.isConnected = true;
    const chkBtn = dom.findAll(host, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('检查更新'))[0];
    assert.ok(chkBtn, '检查更新 button must exist');
    await chkBtn.click();

    const bannerBefore = dom.findAll(host, (n) => String(n.className).includes('alert-ok'))[0];
    assert.ok(bannerBefore, 'check-update result banner must render');
    assert.ok(dom.collectText(bannerBefore).includes('已是最新版本 5.0.6'));

    // Fire sys_general.delta and verify surgical in-place update without DOM rebuild
    listeners.get('sys_general.delta')({
      uptime_sec: 7265,
      soc_temp_millic: 61500,
      loadavg: '0.42 0.38 0.30',
      cpufreq: { cur_freq_khz: 1200000, governor: 'performance' },
    });

    assert.equal(host.firstChild, wrapBefore, 'sys_general.delta must not rebuild system/ota DOM');
    assert.equal(dom.findAll(host, (n) => n === bannerBefore).length, 1, 'check-update result banner node must be preserved');
    const updatedTxt = dom.collectText(host);
    assert.ok(updatedTxt.includes('已运行 2 小时 1 分'), `expected updated runtime in Hero, got: ${updatedTxt}`);
    assert.ok(updatedTxt.includes('当前固件已是最新稳定版'), 'check-update banner text must remain intact');

    host._cleanup?.();
    assert.equal(unsubCount, 1, 'system/ota cleanup must unsubscribe sys_general.delta');

    // Verify system/general (canonical owner of power panel) also patches SoC temp & CPU freq in-place
    const genHost = await renderSystemView({ api, store, sse, board: { board_id: 'g100s-17n3', model: 'G100S-17N3' } }, 'general');
    const genWrapBefore = genHost.firstChild;
    genWrapBefore.isConnected = true;
    listeners.get('sys_general.delta')({
      uptime_sec: 7265,
      soc_temp_millic: 61500,
      loadavg: '0.42 0.38 0.30',
      cpufreq: { cur_freq_khz: 1200000, governor: 'performance' },
    });
    assert.equal(genHost.firstChild, genWrapBefore, 'sys_general.delta must not rebuild system/general DOM');
    const genUpdatedTxt = dom.collectText(genHost);
    assert.ok(genUpdatedTxt.includes('已运行 2 小时 1 分'), `expected updated runtime in general Hero, got: ${genUpdatedTxt}`);
    assert.ok(genUpdatedTxt.includes('61.5 °C'), `expected updated SoC temp in general power panel, got: ${genUpdatedTxt}`);
    assert.ok(genUpdatedTxt.includes('1200 MHz'), `expected updated CPU freq in general power panel, got: ${genUpdatedTxt}`);
    genHost._cleanup?.();
    assert.equal(unsubCount, 2, 'system/general cleanup must unsubscribe sys_general.delta');

    // Verify mountAppShell topbar renders ZERO manual live-refresh toggle pill
    const shellRoot = document.createElement('div');
    const shell = mountAppShell({ rootEl: shellRoot, store, api, sse });
    await ft.flushMicrotasks(24);
    const manualPills = dom.findAll(shellRoot, (n) => {
      const cls = String(n.className || '');
      return cls.includes('tb-live-pill') || cls.includes('live-refresh-pill');
    });
    assert.equal(manualPills.length, 0, 'topbar must render zero tb-live-pill / live-refresh-pill manual toggle buttons');
    shell.destroy();
    await ft.flushMicrotasks(24);
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('system/ota defaults keep_config=true in error/idle states even when stale keep_config=false, and inherits keep_config only in ready state', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevFetch = globalThis.fetch;
  globalThis.fetch = async () => ({ ok: true, json: async () => ({ boot_id: 'boot-test-1' }) });
  const baseGeneral = {
    hostname: 'FerroOS-G100',
    timezone: 'CST-8',
    zonename: 'Asia/Shanghai',
    uptime_sec: 1200,
    loadavg: '0.10 0.10 0.10',
    mem_total_kib: 524288,
    mem_available_kib: 262144,
  };
  const findKeepCheckbox = (root) => {
    const lbl = dom.findAll(root, (n) => n.tagName === 'LABEL' && dom.collectText(n).includes('保留当前配置'))[0];
    assert.ok(lbl, 'expected 保留当前配置 label');
    const cb = dom.findAll(lbl, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'checkbox')[0];
    assert.ok(cb, 'expected 保留当前配置 checkbox');
    return cb;
  };
  try {
    // 1. Error state with stale keep_config: false must still default keep checkbox to true and submit keep_config: true
    const errStore = createStore();
    const errPosts = [];
    const errHost = await renderSystemView({
      store: errStore,
      board: { board_id: 'g100s-17n3', model: 'G100S-17N3' },
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/system/ota'
          ? {
              board_id: 'g100s-17n3',
              current_version: '5.0.3',
              latest_version: '5.0.6',
              boot_confirmed: true,
              phase: 'error',
              state_error: '上次下载超时',
              update_available: true,
              keep_config: false,
            }
          : baseGeneral),
        post: async (url, body) => {
          errPosts.push({ url, body });
          return { ok: true, phase: 'downloading', keep_config: body.keep_config };
        },
        del: async () => ({ ok: true }),
      },
    }, 'ota');
    const errCb = findKeepCheckbox(errHost);
    assert.equal(errCb.checked, true, 'error phase must default 保留当前配置 to checked even if ota.keep_config === false');
    await dom.findAll(errHost, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('立即升级'))[0].click();
    await dom.findAll(errStore.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('开始下载并升级'))[0].click();
    await ft.flushMicrotasks(24);
    assert.deepEqual(errPosts[0], { url: '/api/system/ota/apply', body: { action: 'download', keep_config: true } });
    errHost._cleanup?.();

    // 2. Idle state with stale keep_config: false also defaults keep checkbox to true
    const idleHost = await renderSystemView({
      store: createStore(),
      board: { board_id: 'g100s-17n3', model: 'G100S-17N3' },
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/system/ota'
          ? {
              board_id: 'g100s-17n3',
              current_version: '5.0.3',
              latest_version: '5.0.6',
              boot_confirmed: true,
              phase: 'idle',
              update_available: true,
              keep_config: false,
            }
          : baseGeneral),
        post: async () => ({ ok: true }),
        del: async () => ({ ok: true }),
      },
    }, 'ota');
    assert.equal(findKeepCheckbox(idleHost).checked, true, 'idle phase must default 保留当前配置 to checked');
    idleHost._cleanup?.();

    // 3. Ready state inherits ota.keep_config === false and submits keep_config: false on apply
    const readyFalseStore = createStore();
    const readyFalsePosts = [];
    const readyFalseHost = await renderSystemView({
      store: readyFalseStore,
      board: { board_id: 'g100s-17n3', model: 'G100S-17N3' },
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/system/ota'
          ? {
              board_id: 'g100s-17n3',
              current_version: '5.0.3',
              state_version: '5.0.6',
              boot_confirmed: true,
              phase: 'ready',
              ready_to_flash: true,
              keep_config: false,
            }
          : baseGeneral),
        post: async (url, body) => {
          readyFalsePosts.push({ url, body });
          return { ok: true };
        },
        del: async () => ({ ok: true }),
      },
    }, 'ota');
    assert.equal(findKeepCheckbox(readyFalseHost).checked, false, 'ready phase must inherit ota.keep_config === false');
    await dom.findAll(readyFalseHost, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('立即刷写并重启'))[0].click();
    await dom.findAll(readyFalseStore.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认立即刷写'))[0].click();
    await ft.flushMicrotasks(24);
    assert.deepEqual(readyFalsePosts[0], { url: '/api/system/ota/apply', body: { action: 'apply', keep_config: false } });
    readyFalseHost._cleanup?.();

    // 4. Ready state with keep_config: true inherits checked === true
    const readyTrueHost = await renderSystemView({
      store: createStore(),
      board: { board_id: 'g100s-17n3', model: 'G100S-17N3' },
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/system/ota'
          ? {
              board_id: 'g100s-17n3',
              current_version: '5.0.3',
              state_version: '5.0.6',
              boot_confirmed: true,
              phase: 'ready',
              ready_to_flash: true,
              keep_config: true,
            }
          : baseGeneral),
        post: async () => ({ ok: true }),
        del: async () => ({ ok: true }),
      },
    }, 'ota');
    assert.equal(findKeepCheckbox(readyTrueHost).checked, true, 'ready phase must inherit ota.keep_config === true');
    readyTrueHost._cleanup?.();
  } finally {
    globalThis.fetch = prevFetch;
    ft.restore();
    dom.restore();
  }
});

test('global proxy and app-store preserve & expose saved Mihomo config/subscription when binary is missing', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    const posts = [];
    const savedApps = [
      {
        id: 'mihomo',
        zh_name: 'Mihomo (Clash Meta) 代理核心',
        category: 'proxy_sec',
        installed: false,
        running: false,
        enabled: true,
        has_native_config: true,
        webui_port: 0,
        webui_path: '',
        route_hint: '#security/proxy',
        mode: 'tun',
        summary: '内核未安装 · 已保留配置与订阅',
        tproxy_port: 7893,
        self_mark: '0xff',
        has_saved_config: true,
        config_bytes: 2048,
        has_sub_url: true,
        sub_url_host: 'sub.airport.example',
        sub_url_preview: 'https://sub.airport.example/***',
        sub_updated_at: 1770000123,
      },
      {
        id: 'sing-box',
        zh_name: 'Sing-box 透明代理核心',
        category: 'proxy_sec',
        installed: false,
        running: false,
        enabled: false,
        has_native_config: true,
        webui_port: 0,
        webui_path: '',
        route_hint: '#security/proxy',
        mode: 'tproxy',
        summary: '未安装',
        tproxy_port: 7895,
        self_mark: '0xff',
        has_saved_config: false,
        config_bytes: 0,
        has_sub_url: false,
        sub_url_host: '',
        sub_url_preview: '',
        sub_updated_at: 0,
      },
    ];
    const api = {
      isReplayMode: () => false,
      get: async (url) => {
        if (url === '/api/security/ipsec-gw') {
          return { installed: true, enabled: false, tunnel_up: false, route_mode: 'split' };
        }
        if (url === '/api/system/app-config?app=all') {
          return { ok: true, apps: savedApps };
        }
        if (url === '/api/system/app-config?app=mihomo') {
          return {
            ok: true,
            app: 'mihomo',
            installed: false,
            running: false,
            enabled: true,
            mode: 'tun',
            webui_port: 9090,
            tproxy_port: 7893,
            self_mark: '0xff',
            has_saved_config: true,
            has_sub_url: true,
            sub_url_host: 'sub.airport.example',
            sub_url_preview: 'https://sub.airport.example/***',
            sub_updated_at: 1770000123,
            config_path: '/etc/mihomo/config.yaml',
            config_content: 'mixed-port: 7890\nmode: rule\n',
            config_bytes: 28,
            logs: [],
          };
        }
        if (url === '/api/system/packages') {
          return { ok: true, packages: [], catalog: [] };
        }
        return {};
      },
      post: async (url, body) => {
        posts.push({ url, body });
        return { ok: true, version: 'v1.19.15', message: 'Mihomo 已安装' };
      },
    };
    const ctx = { api, store, viewState: {}, board: { board_id: 'g100s-17n3' } };

    // 1. Global Proxy view auto-selects proxy tab, displays preserved config & subscription preview,
    //    offers 查看配置 + 一键恢复内核 (never hides subscription when !installed).
    const host = await renderGlobalProxyView(ctx);
    const txt = dom.collectText(host);
    assert.equal(ctx.viewState.proxyTab, 'proxy', 'must auto-focus proxy tab when preserved config exists');
    assert.ok(txt.includes('已保留配置'), `must show preserved config indicator: ${txt}`);
    assert.ok(txt.includes('https://sub.airport.example/***'), `must show subscription preview even when !installed: ${txt}`);
    assert.ok(txt.includes('一键恢复内核'), `must show prominent kernel recovery CTA: ${txt}`);
    assert.ok(txt.includes('查看配置'), `must keep view-config entrypoint when !installed: ${txt}`);

    const offline = (node) => dom.findAll(node, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '离线恢复')[0];
    await offline(host).click();
    assert.ok(dom.findAll(store.getState().modal.content, (n) => n.attrs?.type === 'file').length);
    store.closeModal();

    // Clicking 查看配置 opens drawer showing saved YAML content + 一键恢复内核 button
    const viewBtn = dom.findAll(host, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '查看配置')[0];
    assert.ok(viewBtn, '查看配置 button must exist');
    await viewBtn.click();
    const drawer = store.getState().drawer;
    assert.ok(drawer && drawer.open && drawer.content, 'drawer must open for preserved uninstalled Mihomo');
    const dText = dom.collectText(drawer.content);
    assert.ok(offline(drawer.content));
    assert.ok(dText.includes('历史配置已安全保留'), `drawer must explain preserved config: ${dText}`);
    assert.ok(dText.includes('一键恢复内核'), `drawer must offer recovery button: ${dText}`);
    const textarea = dom.findAll(drawer.content, (n) => n.tagName === 'TEXTAREA' && n.className.includes('sec-cfg-area'))[0];
    assert.ok(textarea && textarea.value.includes('mixed-port: 7890'), 'drawer textarea must contain preserved YAML');
    store.closeDrawer();

    // 2. App Store tab also surfaces 待恢复, 查看配置, and 一键恢复内核 for uninstalled Mihomo with saved config
    const storeNode = await renderAppStoreTab(
      ctx,
      async () => {},
      {},
      { mkPills: (opts) => document.createElement('div') },
    );
    const sTxt = dom.collectText(storeNode);
    await offline(storeNode).click();
    assert.ok(dom.collectText(store.getState().modal.content).includes('SCP'));
    assert.equal(posts.length, 0, 'opening an upload dialog must not trigger an install');
    assert.ok(sTxt.includes('待恢复'), `app-store must show 待恢复 status: ${sTxt}`);
    assert.ok(sTxt.includes('内核未安装 · 已保留配置与订阅'), `app-store must show preserved summary: ${sTxt}`);
    assert.ok(sTxt.includes('查看配置'), `app-store must provide 查看配置: ${sTxt}`);
    assert.ok(sTxt.includes('一键恢复内核'), `app-store must provide 一键恢复内核: ${sTxt}`);
  } finally {
    dom.restore();
  }
});

test('Mihomo offline dialog streams Blob slices through the regular live client and checks each receipt', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    const chunks = [];
    const mib = 1024 * 1024;
    let refreshed = 0;
    const api = createApiClient({ store, fetchImpl: async (url, opts) => {
      assert.ok(url.startsWith('/api/system/app-config/mihomo-upload?'));
      assert.equal(opts.method, 'POST');
      assert.equal(opts.credentials, 'same-origin');
      assert.equal(opts.headers['X-Ferro-View-Mode'], 'live');
      assert.equal(opts.headers['Content-Type'], 'application/octet-stream');
      assert.ok(opts.body instanceof Blob);
      const q = new URLSearchParams(url.split('?')[1]);
      assert.equal(+q.get('generation'), chunks.length ? 42 : 0);
      assert.equal(+q.get('offset'), chunks.length * mib);
      assert.equal(+q.get('total'), 2 * mib + 37);
      chunks.push(opts.body.size);
      const last = q.get('final') === '1';
      return new Response(JSON.stringify({
        ok: true, final: last, received_bytes: +q.get('offset') + opts.body.size,
        generation: 42, message: '已按保留配置恢复',
      }), { headers: { 'Content-Type': 'application/json' } });
    } });
    openMihomoUpload({ store, api }, async () => { refreshed += 1; });
    const { content, footer } = store.getState().modal;
    const chooser = dom.findAll(content, (n) => n.attrs?.type === 'file')[0];
    const submit = dom.findAll(footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n) === '上传并恢复')[0];
    chooser.files = [{ size: 80 * mib + 1 }];
    await submit.click();
    assert.match(dom.collectText(content), /80 MiB/);
    assert.equal(chunks.length, 0);
    chooser.files = [new Blob([new Uint8Array(2 * mib + 37)])];
    await submit.click();
    assert.deepEqual(chunks, [mib, mib, 37]);
    assert.equal(dom.findAll(content, (n) => n.tagName === 'PROGRESS')[0].value, 100);
    assert.match(dom.collectText(content), /已按保留配置恢复/);
    assert.equal(refreshed, 1);
    assert.equal(submit.disabled, true);
    await assert.rejects(uploadMihomo({ post: async () => ({ ok: true, received_bytes: 0 }) },
      chooser.files[0], () => {}), /进度不匹配/);
    store.closeModal();
    store.setState({ viewMode: 'replay' });
    openMihomoUpload({ store, api }, () => {});
    assert.equal(store.getState().modal.open, false);
  } finally {
    dom.restore();
  }
});

test('Tailscale defaults router DNS control off, supports opt-in and renders saved value', async () => {
  const dom = installMiniDom();
  try {
    for (const enabled of [undefined, true]) {
      const store = createStore();
      let saved = null;
      const api = {
        get: async (url) => {
          if (url === '/api/system/packages') return { packages: [], catalog: [] };
          if (url.endsWith('app=all')) return { apps: [{ id: 'tailscale', installed: true, zh_name: 'Tailscale' }] };
          return { app: 'tailscale', installed: true, accept_dns: enabled };
        },
        post: async (_url, body) => { saved = body; return { ok: true, app: 'tailscale', ...body }; },
      };
      const host = await renderAppStoreTab({ api, store }, async () => {}, {}, { mkPills: () => document.createElement('div') });
      const button = (node, text) => dom.findAll(node, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === text)[0];
      await button(host, '配置').click();
      const { content, footer } = store.getState().modal;
      const label = dom.findAll(content, (n) => n.tagName === 'LABEL' && dom.collectText(n).includes('accept-dns'))[0];
      assert.match(dom.collectText(label), /透明代理/);
      const toggle = dom.findAll(label, (n) => n.tagName === 'INPUT')[0];
      assert.equal(toggle.checked, Boolean(enabled));
      toggle.checked = !toggle.checked;
      await button(footer, '应用并上线').click();
      assert.equal(saved.accept_dns, !enabled);
      assert.equal(saved.action, 'save');
    }
  } finally {
    dom.restore();
  }
});

// ============================================================================
// Wave 3 Unified Global Transaction UX Tests
// ============================================================================

test('normalizeTxPayload supports Wave 3 nested tx, legacy flat, state:Pending, 90s default fallback, and domain labels', () => {
  // 1. Wave 3 nested payload
  const nested = normalizeTxPayload({
    ok: true,
    tx: {
      id: 'tx-w3-wifi',
      kind: 'ferro_tx',
      domains: ['wireless_core', 'firewall_core'],
      phase: 'pending',
      remaining_secs: 75,
      redirect_url: 'https://192.168.10.1/#wireless/radios',
      detail: 'wifi apply',
    },
  });
  assert.equal(isTxPending(nested), true);
  assert.equal(nested.tx_id, 'tx-w3-wifi');
  assert.equal(nested.tx_kind, 'ferro_tx');
  assert.deepEqual(nested.domains, ['wireless_core', 'firewall_core']);
  assert.equal(nested.domain, 'wireless_core');
  assert.equal(nested.deadline_remaining_s, 75);
  assert.equal(nested.remaining_secs, 75);
  assert.equal(nested.redirect_url, 'https://192.168.10.1/#wireless/radios');
  assert.equal(nested.detail, 'wifi apply');
  assert.equal(formatTxDomains(nested), '无线配置、防火墙配置');

  // 2. Legacy flat payload + confirmation_required + net_tx_id + rollback_timeout_s
  const flatLegacy = normalizeTxPayload({
    ok: true,
    confirmation_required: true,
    net_tx_id: 'net-legacy-7',
    tx_kind: 'net_tx',
    rollback_timeout_s: 80,
  });
  assert.equal(isTxPending(flatLegacy), true);
  assert.equal(flatLegacy.tx_id, 'net-legacy-7');
  assert.equal(flatLegacy.tx_kind, 'net_tx');
  assert.equal(flatLegacy.deadline_remaining_s, 80);

  // 3. Case-insensitive state: 'Pending' + 90s default fallback when remaining omitted
  const pendingState = normalizeTxPayload({
    state: 'Pending',
    head_gen: 3,
    pending_gen: 4,
  });
  assert.equal(isTxPending(pendingState), true);
  assert.equal(pendingState.deadline_remaining_s, 90, 'missing remaining must default to 90s (not 60s)');
  assert.equal(pendingState.pending_gen, 4, 'extra SSE gen fields must be preserved');

  const nestedNoTimeout = normalizeTxPayload({
    tx: { id: 'tx-no-rem', domain: 'pon_uplink', phase: 'pending' },
  });
  assert.equal(nestedNoTimeout.deadline_remaining_s, 90);
  assert.equal(nestedNoTimeout.tx_kind, '');
  assert.equal(formatTxDomains(nestedNoTimeout), '光口配置');

  // 4. All domain labels + unsafe redirect_url rejection
  const domainCases = [
    ['network_core', '网络配置'],
    ['wireless_core', '无线配置'],
    ['firewall_core', '防火墙配置'],
    ['dhcp_dns_core', 'DHCP/DNS 配置'],
    ['pon_uplink', '光口配置'],
    ['multiwan_routing', '多线路由配置'],
    ['proxy', '透明代理配置'],
    ['ipsec_gw', 'IPsec 网关配置'],
    ['system_access', '管理访问配置'],
    ['vpn', 'VPN 配置'],
    ['portal', '认证门户配置'],
  ];
  for (const [key, label] of domainCases) {
    assert.equal(formatTxDomains({ domain: key }), label);
  }
  const unsafeRedirect = normalizeTxPayload({
    tx: { id: 'tx-xss', phase: 'pending', redirect_url: 'javascript:alert(1)' },
  });
  assert.equal(unsafeRedirect.redirect_url, null);

  // 5. Terminal / failed payloads & non-tx async operations
  const rolledBack = normalizeTxPayload({ ok: true, tx_id: 'tx-1', phase: 'rolled_back', rolled_back: true });
  assert.equal(isTxPending(rolledBack), false);
  assert.equal(isTxTerminal(rolledBack), true);
  assert.equal(isTxFailed(rolledBack), false);

  const failed = normalizeTxPayload({ tx: { id: 'tx-2', phase: 'rollback_failed', domains: ['ipsec_gw'], detail: 'corrupt backup' } });
  assert.equal(isTxFailed(failed), true);
  assert.equal(isTxTerminal(failed), true);
  assert.equal(isTxPending(failed), false);

  assert.equal(normalizeTxPayload({ ok: true }), null);
  assert.equal(normalizeTxPayload({ ok: true, pending: true, operation_id: 'op-mlo-1' }), null);
  assert.equal(normalizeTxPayload(null), null);
});

test('api.js global interceptor activates tx banner for any domain POST and clears banner on rollback despite refresh error', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  let revertedCount = 0;
  winEt.addEventListener('ferro:tx-reverted', () => { revertedCount += 1; });
  try {
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 'csrf-1', error: '' },
    });
    const mkRes = (body) => ({
      ok: true,
      status: 200,
      headers: new Map([['content-type', 'application/json']]),
      text: async () => JSON.stringify(body),
    });
    let dropStatusGet = false;
    const api = createApiClient({
      store,
      fetchImpl: async (url, init) => {
        if (url === '/api/tx/status' && dropStatusGet) {
          throw new Error('ECONNRESET during network reload');
        }
        if (url === '/api/wireless/radios' && init.method === 'POST') {
          return mkRes({ ok: true, tx: { id: 'tx-wifi-1', kind: 'ferro_tx', domains: ['wireless_core'], phase: 'pending', remaining_secs: 90 } });
        }
        if (url === '/api/security/firewall' && init.method === 'POST') {
          return mkRes({ ok: true, tx: { id: 'tx-fw-2', kind: 'ferro_tx', domains: ['firewall_core'], phase: 'pending_confirm', remaining_secs: 85 } });
        }
        if (url === '/api/security/access' && init.method === 'POST') {
          return mkRes({ ok: true, tx: { id: 'tx-acc-3', kind: 'ferro_tx', domains: ['system_access'], phase: 'pending', redirect_url: 'https://192.168.10.1/#security/access' } });
        }
        if (url === '/api/stream/topics' && init.method === 'POST') {
          return mkRes({ ok: true, tx: { id: 'tx-ignored', phase: 'pending' } });
        }
        if (url === '/api/tx/rollback' && init.method === 'POST') {
          return mkRes({ ok: true, tx_id: 'tx-acc-3', tx_kind: 'ferro_tx', phase: 'rolled_back', rolled_back: true });
        }
        if (url === '/api/tx/confirm' && init.method === 'POST') {
          return mkRes({ ok: true, tx_id: 'tx-wifi-1', tx_kind: 'ferro_tx', phase: 'confirmed', confirmed: true });
        }
        return mkRes({ ok: true });
      },
    });
    store.bindHooks({
      refreshTxStatus: async () => {
        const res = await api.get('/api/tx/status');
        store.setState({ txStatus: res });
        return res;
      },
      navigate: () => {},
      refreshOverview: async () => ({}),
    });

    const root = document.createElement('div');
    const shell = mountAppShell({ rootEl: root, store, api });
    await ft.flushMicrotasks();

    // /api/stream/topics must be excluded
    await api.post('/api/stream/topics', { stream_id: 1, topics: ['overview'] });
    assert.equal(store.getState().txStatus, null);

    // Wireless POST automatically activates global banner with zero per-view wiring
    await api.post('/api/wireless/radios', { action: 'save' });
    await ft.flushMicrotasks();
    assert.equal(store.getState().txStatus?.tx_id, 'tx-wifi-1');
    let banner = dom.findAll(root, (n) => n.className === 'tx-banner')[0];
    assert.ok(banner && dom.collectText(banner).includes('无线配置'));

    // Confirm clears banner immediately even if follow-up GET /api/tx/status drops, without firing ferro:tx-reverted
    dropStatusGet = true;
    const confirmBtn = dom.findAll(banner, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认保留'))[0];
    await confirmBtn.click();
    await ft.flushMicrotasks();
    assert.equal(dom.findAll(root, (n) => n.className === 'tx-banner').length, 0, 'confirm must clear banner even if GET /api/tx/status fails');
    assert.equal(revertedCount, 0, 'confirm must NOT fire ferro:tx-reverted');

    // Firewall POST & Access POST activate domain-aware banner with redirect_url
    await api.post('/api/security/firewall', { action: 'save' });
    assert.equal(store.getState().txStatus?.domains?.[0], 'firewall_core');
    assert.ok(dom.collectText(dom.findAll(root, (n) => n.className === 'tx-banner')[0]).includes('防火墙配置'));

    await api.post('/api/security/access', { action: 'save_settings' });
    await ft.flushMicrotasks();
    banner = dom.findAll(root, (n) => n.className === 'tx-banner')[0];
    assert.ok(dom.collectText(banner).includes('管理访问配置'));
    assert.ok(dom.collectText(banner).includes('90 秒'));
    const redirectA = dom.findAll(banner, (n) => n.tagName === 'A')[0];
    assert.ok(redirectA && redirectA.attrs.href === 'https://192.168.10.1/#security/access');
    assert.equal(dom.collectText(redirectA).trim(), '前往新管理地址 ↗');

    // Rollback immediately clears pending banner even when follow-up GET /api/tx/status throws (Bug 2)
    const rollbackBtn = dom.findAll(banner, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('立即回退'))[0];
    await rollbackBtn.click();
    await ft.flushMicrotasks();
    assert.equal(dom.findAll(root, (n) => n.className === 'tx-banner').length, 0, 'rollback must clear banner even when GET /api/tx/status throws');
    assert.equal(revertedCount, 1, 'rollback must emit ferro:tx-reverted exactly once');
    shell.destroy();
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('wall-clock countdown tracks simulated tab-sleep jump, same-key server resync, and SSE visibilitychange refresh', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const docEt = new EventTarget();
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  globalThis.document.visibilityState = 'visible';
  globalThis.document.addEventListener = docEt.addEventListener.bind(docEt);
  globalThis.document.removeEventListener = docEt.removeEventListener.bind(docEt);
  try {
    let refreshCalls = 0;
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      txStatus: { tx_id: 'tx-sleep-1', tx_kind: 'ferro_tx', domains: ['wireless_core'], phase: 'pending_confirm', deadline_remaining_s: 90 },
    });
    store.bindHooks({
      refreshTxStatus: async () => {
        refreshCalls += 1;
        return store.getState().txStatus;
      },
      navigate: () => {},
      refreshOverview: async () => ({}),
    });

    const sseListeners = new Map();
    class FakeES {
      constructor() { this.readyState = 1; }
      addEventListener(name, fn) { sseListeners.set(name, fn); }
      close() { this.readyState = 2; }
    }
    const sse = createSseClient({ store, EventSourceImpl: FakeES });
    sse.connect(['overview']);

    const root = document.createElement('div');
    const shell = mountAppShell({
      rootEl: root,
      store,
      sse,
      api: { isReplayMode: () => false, get: async () => ({}), post: async () => ({ ok: true }), authStatus: async () => ({ password_empty: false }) },
    });
    await ft.flushMicrotasks();

    // Simulate background tab throttling: clock jumps +55s with zero interval ticks
    globalThis.document.visibilityState = 'hidden';
    docEt.dispatchEvent(new Event('visibilitychange'));
    ft.jumpClock(55_000);
    globalThis.document.visibilityState = 'visible';
    docEt.dispatchEvent(new Event('visibilitychange'));
    await ft.flushMicrotasks();

    const bannerTextAfterWake = dom.collectText(dom.findAll(root, (n) => n.className === 'tx-banner')[0]);
    assert.ok(bannerTextAfterWake.includes('剩余 35 秒'), `expected wall-clock 35s after 55s tab sleep, got: ${bannerTextAfterWake}`);
    assert.equal(refreshCalls, 1, 'visibilitychange -> visible must call refreshTxStatus when tx is pending');

    // viewMode re-render must NOT reset wall-clock countdown back to 90s
    store.enterReplay({ seq: 1, ts_sec: 1700000000 });
    await ft.flushMicrotasks();
    const textDuringReplay = dom.collectText(dom.findAll(root, (n) => n.className === 'tx-banner')[0]);
    assert.ok(textDuringReplay.includes('剩余 35 秒'), `viewMode re-render must preserve wall-clock 35s: ${textDuringReplay}`);
    store.exitReplay();

    // Same-key fresher server remaining via SSE tx.state updates deadline accurately
    sseListeners.get('tx.state')({
      lastEventId: '20',
      data: JSON.stringify({ tx: { id: 'tx-sleep-1', kind: 'ferro_tx', domains: ['wireless_core'], phase: 'pending_confirm', remaining_secs: 18 } }),
    });
    await ft.flushMicrotasks();
    const textAfterServerSync = dom.collectText(dom.findAll(root, (n) => n.className === 'tx-banner')[0]);
    assert.ok(textAfterServerSync.includes('剩余 18 秒'), `same-key server remaining must resync to 18s: ${textAfterServerSync}`);

    // Another tab sleep past deadline expires immediately
    ft.jumpClock(20_000);
    await ft.advanceBy(1_000);
    assert.equal(refreshCalls, 2, 'sleeping past deadline must immediately expire and refreshTxStatus');

    // When tx is idle, visibilitychange -> visible must NOT spam refreshTxStatus
    store.setState({ txStatus: { phase: 'idle', pending: false } });
    await ft.flushMicrotasks();
    const callsBeforeIdleVis = refreshCalls;
    globalThis.document.visibilityState = 'hidden';
    docEt.dispatchEvent(new Event('visibilitychange'));
    globalThis.document.visibilityState = 'visible';
    docEt.dispatchEvent(new Event('visibilitychange'));
    await ft.flushMicrotasks();
    assert.equal(refreshCalls, callsBeforeIdleVis, 'visibilitychange must not call refreshTxStatus when tx is idle');

    sse.disconnect();
    shell.destroy();
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('txActionInFlight lock survives renderBanners re-render preventing double-submit and re-enables live buttons on error', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  try {
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      txStatus: { tx_id: 'tx-race-1', tx_kind: 'ferro_tx', domains: ['firewall_core'], phase: 'pending_confirm', deadline_remaining_s: 90 },
    });
    store.bindHooks({ refreshTxStatus: async () => null, navigate: () => {}, refreshOverview: async () => ({}) });

    let postCount = 0;
    let rejectInFlight;
    const api = {
      isReplayMode: () => false,
      get: async () => ({}),
      post: () => new Promise((_res, rej) => { postCount += 1; rejectInFlight = rej; }),
      authStatus: async () => ({ password_empty: false }),
    };

    const root = document.createElement('div');
    const shell = mountAppShell({ rootEl: root, store, api });
    await ft.flushMicrotasks();

    const getBtns = () => {
      const btns = dom.findAll(dom.findAll(root, (n) => n.className === 'tx-banner')[0], (n) => n.tagName === 'BUTTON');
      return [
        btns.find((b) => dom.collectText(b).includes('确认保留')),
        btns.find((b) => dom.collectText(b).includes('立即回退')),
      ];
    };
    const [firstConfirm] = getBtns();
    const clickPromise = firstConfirm.click();
    assert.equal(postCount, 1);

    // Trigger banner re-render mid-flight via SSE tx.state and viewMode change
    store.setState({
      txStatus: { tx_id: 'tx-race-1', tx_kind: 'ferro_tx', domains: ['firewall_core'], phase: 'pending_confirm', deadline_remaining_s: 88 },
    });
    store.enterReplay({ seq: 5, ts_sec: 1700000000 });
    store.exitReplay();
    await ft.flushMicrotasks();

    const [rerenderedConfirm, rerenderedRollback] = getBtns();
    assert.notEqual(rerenderedConfirm, firstConfirm, 'banner buttons were recreated by re-render');
    assert.equal(rerenderedConfirm.disabled, true, 're-rendered confirm button must stay disabled while in flight');
    assert.equal(rerenderedRollback.disabled, true, 're-rendered rollback button must stay disabled while in flight');

    // Programmatic click during in-flight must NOT fire a duplicate POST
    await rerenderedConfirm.click();
    await rerenderedRollback.click();
    assert.equal(postCount, 1, 'must prevent duplicate tx action POST while in flight');

    // Failing in-flight request must re-enable the LIVE re-rendered buttons
    rejectInFlight(new Error('transient timeout'));
    await clickPromise;
    await ft.flushMicrotasks();
    assert.equal(rerenderedConfirm.disabled, false, 'live confirm button must re-enable after failure');
    assert.equal(rerenderedRollback.disabled, false, 'live rollback button must re-enable after failure');

    shell.destroy();
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('exhausted txExpireRetries >= 5 renders inline 重新检测 button that recovers cleanly on click', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  let reverted = 0;
  winEt.addEventListener('ferro:tx-reverted', () => { reverted += 1; });
  try {
    let online = false;
    let refreshCount = 0;
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      txStatus: { tx_id: 'tx-exh-1', tx_kind: 'ferro_tx', domains: ['pon_uplink'], phase: 'pending_confirm', deadline_remaining_s: 2 },
    });
    store.bindHooks({
      refreshTxStatus: async () => {
        refreshCount += 1;
        if (!online) throw new Error('router recovering');
        const idle = { tx_id: 'tx-exh-1', phase: 'rolled_back', pending: false };
        store.setState({ txStatus: idle });
        return idle;
      },
      navigate: () => {},
      refreshOverview: async () => ({}),
    });
    const root = document.createElement('div');
    const shell = mountAppShell({
      rootEl: root,
      store,
      api: { isReplayMode: () => false, get: async () => ({}), post: async () => ({ ok: true }), authStatus: async () => ({ password_empty: false }) },
    });
    await ft.flushMicrotasks();

    // Advance past 2s countdown + 5 * 3s retries = 17s+
    await ft.advanceBy(25_000);
    assert.equal(refreshCount, 6, '1 initial check + 5 automatic retries');
    assert.equal(ft.pendingCount, 0, 'polling stops cleanly after exhaustion');

    const banner = dom.findAll(root, (n) => n.className === 'tx-banner')[0];
    assert.ok(banner, 'banner must still be present with manual escape hatch');
    const retryBtn = dom.findAll(banner, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '重新检测')[0];
    assert.ok(retryBtn, 'exhausted banner must render inline 重新检测 button');
    assert.equal(retryBtn.disabled, false);

    // Bring router back online and click 重新检测 -> recovers cleanly and emits ferro:tx-reverted
    online = true;
    await retryBtn.click();
    await ft.flushMicrotasks();
    assert.equal(refreshCount, 7);
    assert.equal(dom.findAll(root, (n) => n.className === 'tx-banner').length, 0, 'manual retry clears banner upon recovery');
    assert.equal(reverted, 1);

    shell.destroy();
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('non-network failure alerts, ledger card dynamic tx_kind, LAN IP redirect modal, and HTTPS switch tx-aware guidance', async () => {
  const dom = installMiniDom();
  const prevWin = globalThis.window;
  const prevLoc = globalThis.location;
  const winEt = new EventTarget();
  let replacedUrl = null;
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  globalThis.location = {
    protocol: 'http:',
    hostname: '192.168.10.1',
    port: '',
    pathname: '/',
    search: '',
    hash: '#security/access',
    replace: (u) => { replacedUrl = u; },
  };
  try {
    // 1. Non-network failure alert copy in app-shell uses domain label instead of hardcoded 网络配置
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      txStatus: { tx_id: 'tx-wf-fail', tx_kind: 'ferro_tx', domains: ['wireless_core'], phase: 'rollback_failed', detail: 'sha mismatch' },
    });
    store.bindHooks({ refreshTxStatus: async () => null, navigate: () => {}, refreshOverview: async () => ({}) });
    const root = document.createElement('div');
    const shell = mountAppShell({
      rootEl: root,
      store,
      api: { isReplayMode: () => false, get: async () => ({}), post: async () => ({ ok: true }), authStatus: async () => ({ password_empty: false }) },
    });
    const alertTxt = dom.collectText(dom.findAll(root, (n) => String(n.className).includes('alert-danger'))[0]);
    assert.ok(alertTxt.includes('无线配置回滚失败'), `expected domain-aware alert title: ${alertTxt}`);
    assert.equal(alertTxt.includes('网络配置'), false, 'must not hardcode 网络配置 for wireless domain');
    shell.destroy();

    // 2. system/index.js ledger card sends dynamic tx_kind and avoids hardcoded /etc/config/network
    const ledPosts = [];
    const ledStore = createStore();
    ledStore.bindHooks({ refreshTxStatus: async () => null });
    const ledCtx = {
      store: ledStore,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/tx/ledger') {
            return {
              current_phase: 'pending_confirm',
              package_count: 8,
              live_config_sha256: 'abcdef1234567890',
              pending_tx: { tx_id: 'tx-led-9', tx_kind: 'ferro_tx', domains: ['firewall_core'], phase: 'pending_confirm', remaining_sec: 72 },
            };
          }
          return {};
        },
        post: async (url, body) => { ledPosts.push({ url, body }); return { ok: true, phase: 'confirmed' }; },
      },
    };
    const ledView = await renderSystemView(ledCtx, 'ledger');
    const ledTxt = dom.collectText(ledView);
    assert.ok(ledTxt.includes('防火墙配置'), `ledger card must show domain label: ${ledTxt}`);
    assert.equal(ledTxt.includes('/etc/config/network'), false, 'ledger card must not hardcode /etc/config/network');
    const cfBtn = dom.findAll(ledView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认保留改动'))[0];
    await cfBtn.click();
    assert.deepEqual(ledPosts[0], { url: '/api/tx/confirm', body: { tx_id: 'tx-led-9', tx_kind: 'ferro_tx' } });
    ledView._cleanup?.();

    // 3. #wan/interfaces LAN IP change opens 管理地址已变更 modal with 前往新管理地址 ↗
    const ifStore = createStore();
    const mkJson = (b) => ({ ok: true, status: 200, headers: new Map([['content-type', 'application/json']]), text: async () => JSON.stringify(b) });
    const ifApi = createApiClient({
      store: ifStore,
      fetchImpl: async (url, init) => {
        if ((init?.method || 'GET') === 'POST') {
          return mkJson({ ok: true, tx: { id: 'tx-lan-ip', kind: 'ferro_tx', domains: ['network_core'], phase: 'pending', remaining_secs: 90, redirect_url: 'http://192.168.50.1/#wan/interfaces' } });
        }
        if (url === '/api/wan/interfaces') {
          return mkJson({
            devices: [],
            interfaces: [{ name: 'lan', device: 'br-lan', config_device: 'br-lan', proto: 'static', ipaddr: '192.168.10.1', netmask: '255.255.255.0', zone: 'lan', protected: true, up: true }],
            zones: ['lan', 'wan'],
          });
        }
        return mkJson({});
      },
    });
    const ifView = await renderInterfacesTab({ store: ifStore, api: ifApi }, 'interfaces');
    await dom.findAll(ifView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '编辑')[0].click();
    const ipIn = dom.findAll(ifStore.getState().modal.content, (n) => n.tagName === 'INPUT' && n.value === '192.168.10.1')[0];
    ipIn.value = '192.168.50.1';
    await ipIn.dispatch('input');
    await dom.findAll(ifStore.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存并应用'))[0].click();
    assert.equal(ifStore.getState().txStatus?.tx_id, 'tx-lan-ip');
    assert.equal(ifStore.getState().modal.open, true, 'LAN IP change in #wan/interfaces must open redirect modal');
    const jumpLink = dom.findAll(ifStore.getState().modal.footer, (n) => n.tagName === 'A')[0];
    assert.ok(jumpLink && jumpLink.attrs.href === 'http://192.168.50.1/#wan/interfaces');
    assert.equal(dom.collectText(jumpLink).trim(), '前往新管理地址 ↗');
    ifView._cleanup?.();

    // 4. #security/access HTTP -> HTTPS shows tx-aware auto-rollback modal instead of blindly calling location.replace
    const secStore = createStore();
    const secApi = createApiClient({
      store: secStore,
      fetchImpl: async (url, init) => {
        if ((init?.method || 'GET') === 'POST') {
          return mkJson({
            ok: true,
            reloading_http_plane: true,
            tx: { id: 'tx-https-1', kind: 'ferro_tx', domains: ['system_access'], phase: 'pending', remaining_secs: 90, redirect_url: 'https://192.168.10.1/#security/access' },
          });
        }
        if (url === '/api/security/access') {
          return mkJson({ dropbear: { port: 22, interface: 'lan', password_auth: true, root_password_auth: true }, uhttpd: { redirect_https: false }, ssh_keys: [] });
        }
        return mkJson({ sessions: [] });
      },
    });
    const secView = await renderSecurityView({ store: secStore, api: secApi, viewState: { accTab: 'ssh' } }, 'access');
    const httpsCheckbox = dom.findAll(secView, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'checkbox')[2];
    httpsCheckbox.checked = true;
    const sshForm = dom.findAll(secView, (n) => n.tagName === 'FORM')[0];
    await sshForm.dispatch('submit');
    assert.equal(replacedUrl, null, 'must NOT blindly call location.replace() on HTTPS toggle');
    assert.equal(secStore.getState().txStatus?.tx_id, 'tx-https-1');
    assert.equal(secStore.getState().modal.open, true, 'must open tx-aware protocol switch modal');
    assert.ok(dom.collectText(secStore.getState().modal.content).includes('90 秒'));
    assert.ok(dom.collectText(secStore.getState().modal.content).includes('自动回滚'));
    const secJump = dom.findAll(secStore.getState().modal.footer, (n) => n.tagName === 'A')[0];
    assert.ok(secJump && secJump.attrs.href === 'https://192.168.10.1/#security/access');
    secView._cleanup?.();
  } finally {
    globalThis.window = prevWin;
    globalThis.location = prevLoc;
    dom.restore();
  }
});

test('notifyTxReverted clears API cache and auto-refreshes active view when idle, but skips refresh when modal or form input is active', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  try {
    let clearCacheCalls = 0;
    let firewallGets = 0;
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      route: { domain: 'security', subRoute: 'firewall', hash: '#security/firewall' },
      txStatus: { tx_id: 'tx-rev-1', tx_kind: 'ferro_tx', domains: ['firewall_core'], phase: 'pending_confirm', deadline_remaining_s: 90 },
    });
    store.bindHooks({ refreshTxStatus: async () => null, navigate: () => {}, refreshOverview: async () => ({}) });

    const api = {
      isReplayMode: () => false,
      clearCache: () => { clearCacheCalls += 1; },
      get: async (url) => {
        if (url === '/api/security/firewall') {
          firewallGets += 1;
          return { defaults: { input: 'ACCEPT', output: 'ACCEPT', forward: 'REJECT' }, zones: [], rules: [] };
        }
        return {};
      },
      post: async () => ({ ok: true }),
      authStatus: async () => ({ password_empty: false }),
    };

    const root = document.createElement('div');
    const shell = mountAppShell({ rootEl: root, store, api });
    await ft.advanceBy(100);
    assert.equal(firewallGets, 1, 'initial firewall view mount fetches once');

    // 1. Idle revert: clears API cache and auto-refreshes active view without any per-view listener
    store.setState({ txStatus: { tx_id: 'tx-rev-1', phase: 'rolled_back', pending: false } });
    await ft.advanceBy(100);
    assert.equal(clearCacheCalls, 1, 'notifyTxReverted must clear API cache');
    assert.equal(firewallGets, 2, 'notifyTxReverted must auto-refresh active view when idle');

    // 2. Open modal active: clears API cache but skips disruptive active view refresh
    store.setState({ txStatus: { tx_id: 'tx-rev-2', tx_kind: 'ferro_tx', domains: ['firewall_core'], phase: 'pending_confirm', deadline_remaining_s: 90 } });
    await ft.flushMicrotasks();
    store.openModal('编辑规则', document.createElement('div'));
    store.setState({ txStatus: { tx_id: 'tx-rev-2', phase: 'rolled_back', pending: false } });
    await ft.advanceBy(100);
    assert.equal(clearCacheCalls, 2);
    assert.equal(firewallGets, 2, 'must skip active view refresh while modal is open');
    store.closeModal();

    // 3. Focused form input active: clears API cache but skips disruptive active view refresh
    store.setState({ txStatus: { tx_id: 'tx-rev-3', tx_kind: 'ferro_tx', domains: ['firewall_core'], phase: 'pending_confirm', deadline_remaining_s: 90 } });
    await ft.flushMicrotasks();
    globalThis.document.activeElement = document.createElement('input');
    store.setState({ txStatus: { tx_id: 'tx-rev-3', phase: 'rolled_back', pending: false } });
    await ft.advanceBy(100);
    assert.equal(clearCacheCalls, 3);
    assert.equal(firewallGets, 2, 'must skip active view refresh while user is focused in an input');
    globalThis.document.activeElement = null;

    shell.destroy();
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('P1-1: sanitizeRedirectUrl blocks open-redirects & userinfo, accepts local router hosts, and blocks Captive Portal tx.redirect_url: null leak', () => {
  const prevLoc = globalThis.location;
  globalThis.location = { hostname: 'my-router.example.test' };
  try {
    // Rejected open-redirects, userinfo, schemes, and malformed hosts -> null
    for (const bad of [
      '//evil.com',
      '//evil.com/phish',
      '/\\evil.com',
      '/\\evil.com/phish',
      'https://evil.com',
      'https://evil.com/fake-router-login',
      'http://192.168.10.1@evil.com',
      'http://192.168.10.1@evil.com/',
      'http://user:pass@192.168.10.1/',
      'javascript:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      'http://.lan/',
      'http://evil.lan.attacker.com/',
      'http://192.168.10.1\\@evil.com/',
    ]) {
      const tx = normalizeTxPayload({ tx: { id: 'tx-bad', phase: 'pending', redirect_url: bad } });
      assert.equal(tx.redirect_url, null, `must reject unsafe redirect_url: ${bad}`);
    }

    // Accepted relative, IPv4, IPv6, localhost, *.lan, *.local, and matching location.hostname
    for (const good of [
      '/#wan/interfaces',
      '#security/access',
      'http://192.168.10.2/',
      'https://[::1]/',
      'http://router.lan/',
      'http://gateway.local/#overview',
      'http://localhost:8080/',
      'https://my-router.example.test/#security/access',
    ]) {
      const tx = normalizeTxPayload({ tx: { id: 'tx-good', phase: 'pending', redirect_url: good } });
      assert.equal(tx.redirect_url, good, `must accept safe redirect_url: ${good}`);
    }

    // Captive Portal response with top-level guest redirect_url and nested tx.redirect_url: null
    const portalExternal = normalizeTxPayload({
      ok: true,
      redirect_url: 'https://example.com/welcome',
      tx: { id: 't1', phase: 'pending', redirect_url: null },
    });
    assert.equal(portalExternal.tx_id, 't1');
    assert.equal(portalExternal.redirect_url, null, 'explicit tx.redirect_url: null must NOT fall back to top-level guest redirect_url');

    const portalLanGuest = normalizeTxPayload({
      ok: true,
      redirect_url: 'http://192.168.10.200/splash',
      tx: { id: 't2', phase: 'pending', redirect_url: null },
    });
    assert.equal(portalLanGuest.redirect_url, null, 'explicit tx.redirect_url: null must NOT fall back even to LAN guest URL');

    // Empty operation_id with pending_count (P2-3) must NOT be treated as a pending tx
    assert.equal(normalizeTxPayload({ ok: true, pending: true, pending_count: 1, operation_id: '' }), null);
  } finally {
    globalThis.location = prevLoc;
  }
});

test('P1-2: ferro:tx-reverted skips clobbering focused inline inputs on #wan/interfaces & #wan/multiwan, and logout/401 clears txTickTimer without wiping #ferro-login-pass', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  const attachContains = (node) => {
    node.contains = (target) => {
      if (!target) return false;
      let hit = false;
      dom.walk(node, (n) => { if (n === target) hit = true; });
      return hit;
    };
  };
  try {
    // 1. #wan/interfaces IPv6 inline ULA input preserved across ferro:tx-reverted when focused
    let ifGets = 0;
    const ifStore = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
    });
    const ifCtx = {
      store: ifStore,
      api: {
        isReplayMode: () => false,
        get: async (u) => {
          if (u === '/api/wan/interfaces') {
            ifGets += 1;
            return { interfaces: [], devices: [], globals: { ula_prefix: 'fd00::/48' } };
          }
          if (u === '/api/wan/ipv6') return { interfaces: [], ra_mode: 'server', dhcpv6_mode: 'server' };
          return {};
        },
        post: async () => ({ ok: true }),
      },
    };
    const ifView = await renderInterfacesTab(ifCtx, 'ipv6');
    attachContains(ifView);
    const ulaInput = dom.findAll(ifView, (n) => n.tagName === 'INPUT' && n.value === 'fd00::/48')[0];
    assert.ok(ulaInput, 'expected inline ULA input on #wan/interfaces ipv6 subtab');
    ulaInput.value = 'fd99:dead:beef::/48';
    await ulaInput.dispatch('input');
    globalThis.document.activeElement = ulaInput;
    const ifGetsBefore = ifGets;
    winEt.dispatchEvent(new CustomEvent('ferro:tx-reverted'));
    await ft.flushMicrotasks();
    assert.equal(ifGets, ifGetsBefore, '#wan/interfaces must skip reload on ferro:tx-reverted while inline input is focused');
    assert.equal(ulaInput.value, 'fd99:dead:beef::/48');
    globalThis.document.activeElement = null;
    ifView._cleanup?.();

    // 2. #wan/multiwan balance inline weight input preserved across ferro:tx-reverted when focused
    let mwGets = 0;
    const mwStore = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
    });
    const mwCtx = {
      store: mwStore,
      api: {
        isReplayMode: () => false,
        get: async (u) => {
          if (u === '/api/wan/multiwan') {
            mwGets += 1;
            return {
              lines: [
                { logical_wan_id: 'wan', proto: 'pppoe', device: 'pon.41', up: true, weight: 5 },
                { logical_wan_id: 'wan2', proto: 'dhcp', device: 'eth1', up: true, weight: 5 },
              ],
            };
          }
          if (u === '/api/wan/mwan-policy') {
            return {
              enabled: true,
              mode: 'weighted_balance',
              weights: { wan: 5, wan2: 5 },
              available_wans: [
                { iface: 'wan', up: true, weight: 5 },
                { iface: 'wan2', up: true, weight: 5 },
              ],
            };
          }
          return { mode: 'router' };
        },
        post: async () => ({ ok: true }),
      },
    };
    const mwView = await renderMultiwanTab(mwCtx, 'balance');
    attachContains(mwView);
    const weightIn = dom.findAll(mwView, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'number')[0];
    assert.ok(weightIn, 'expected inline weight number input on #wan/multiwan balance subtab');
    weightIn.value = '42';
    globalThis.document.activeElement = weightIn;
    const mwGetsBefore = mwGets;
    winEt.dispatchEvent(new CustomEvent('ferro:tx-reverted'));
    await ft.flushMicrotasks();
    assert.equal(mwGets, mwGetsBefore, '#wan/multiwan must skip reload on ferro:tx-reverted while inline input is focused');
    assert.equal(weightIn.value, '42');
    globalThis.document.activeElement = null;
    mwView._cleanup?.();

    // 3. app-shell notifyTxReverted gates ferro:tx-reverted when shellMounted && !canRefreshActiveViewOnRevert()
    let shellReverted = 0;
    const onShellRev = () => { shellReverted += 1; };
    winEt.addEventListener('ferro:tx-reverted', onShellRev);
    const gStore = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      route: { domain: 'security', subRoute: 'firewall', hash: '#security/firewall' },
      txStatus: { tx_id: 'tx-gate-1', tx_kind: 'ferro_tx', domains: ['firewall_core'], phase: 'pending_confirm', deadline_remaining_s: 30 },
    });
    gStore.bindHooks({ refreshTxStatus: async () => null, navigate: () => {}, refreshOverview: async () => ({}) });
    const gRoot = document.createElement('div');
    const gShell = mountAppShell({
      rootEl: gRoot,
      store: gStore,
      api: {
        isReplayMode: () => false,
        clearCache: () => {},
        get: async () => ({ defaults: {}, zones: [], rules: [] }),
        post: async () => ({ ok: true }),
        authStatus: async () => ({ password_empty: false }),
      },
    });
    await ft.advanceBy(100);
    gStore.openModal('编辑', document.createElement('div'));
    gStore.setState({ txStatus: { tx_id: 'tx-gate-1', phase: 'rolled_back', pending: false } });
    await ft.flushMicrotasks();
    assert.equal(shellReverted, 0, 'notifyTxReverted must NOT dispatch ferro:tx-reverted while modal/input is busy');
    gStore.closeModal();
    winEt.removeEventListener('ferro:tx-reverted', onShellRev);
    gShell.destroy();

    // 4. Logout / 401 during pending tx clears txTickTimer and NEVER wipes #ferro-login-pass
    let txStatusChecks = 0;
    const authStore = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 'tok', error: '' },
      route: { domain: 'overview', subRoute: 'overview', hash: '#overview' },
      txStatus: { tx_id: 'tx-logout-1', tx_kind: 'ferro_tx', domains: ['network_core'], phase: 'pending_confirm', deadline_remaining_s: 5 },
    });
    const authApi = createApiClient({
      store: authStore,
      fetchImpl: async (url) => {
        if (url === '/api/tx/status') {
          txStatusChecks += 1;
          return {
            ok: false,
            status: 401,
            headers: new Map([['content-type', 'application/json']]),
            text: async () => JSON.stringify({ code: 'UNAUTHORIZED', message: 'session expired' }),
          };
        }
        return {
          ok: true,
          status: 200,
          headers: new Map([['content-type', 'application/json']]),
          text: async () => JSON.stringify({ password_empty: false }),
        };
      },
    });
    authStore.bindHooks({
      refreshTxStatus: async () => {
        const res = await authApi.get('/api/tx/status');
        authStore.setState({ txStatus: res });
        return res;
      },
      navigate: () => {},
      refreshOverview: async () => ({}),
    });
    const loginRoot = document.createElement('div');
    const authShell = mountAppShell({ rootEl: loginRoot, store: authStore, api: authApi });
    await ft.flushMicrotasks();
    assert.equal(ft.intervalCount(), 1, 'pending tx must have active txTickTimer before logout');

    // Simulate logout / 401 auth transition
    authStore.setState({
      auth: { checked: true, authenticated: false, username: '', csrfToken: '', error: '' },
      txStatus: null,
    });
    await ft.flushMicrotasks();
    assert.equal(ft.intervalCount(), 0, 'logout/401 must clear txTickTimer immediately');

    const passInput = dom.findAll(loginRoot, (n) => n.tagName === 'INPUT' && n.attrs?.id === 'ferro-login-pass')[0];
    assert.ok(passInput, 'login screen must render #ferro-login-pass');
    passInput.value = 'MySecretAdminPass!';

    // Advance well past original 5s deadline + 5 * 3s retries
    await ft.advanceBy(30_000);
    assert.equal(txStatusChecks, 0, 'orphaned expiry timer must NEVER fire GET /api/tx/status after logout/401');
    const passInputAfter = dom.findAll(loginRoot, (n) => n.tagName === 'INPUT' && n.attrs?.id === 'ferro-login-pass')[0];
    assert.equal(passInputAfter, passInput, '#ferro-login-pass DOM node must not be destroyed');
    assert.equal(passInputAfter.value, 'MySecretAdminPass!', '#ferro-login-pass value must remain intact');

    authShell.destroy();
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('P2-1 & P2-3: non-LAN save during chained tx skips blank-IP redirect modal, and ledger card disables both buttons in flight', async () => {
  const dom = installMiniDom();
  try {
    // 1. P2-1: Non-LAN (wan PPPoE) save while chained tx inherits redirect_url must NOT open blank-IP modal
    const ifStore = createStore();
    let ifGetCount = 0;
    const mkJson = (b) => ({ ok: true, status: 200, headers: new Map([['content-type', 'application/json']]), text: async () => JSON.stringify(b) });
    const ifApi = createApiClient({
      store: ifStore,
      fetchImpl: async (url, init) => {
        if ((init?.method || 'GET') === 'POST') {
          return mkJson({
            ok: true,
            tx: { id: 'tx-chain-1', kind: 'ferro_tx', domains: ['network_core'], phase: 'pending', remaining_secs: 90, redirect_url: 'http://192.168.50.1/#wan/interfaces' },
          });
        }
        if (url === '/api/wan/interfaces') {
          ifGetCount += 1;
          return mkJson({
            devices: [],
            interfaces: [
              { name: 'wan', device: 'pon.41', config_device: 'pon.41', proto: 'pppoe', username: 'isp-user', zone: 'wan', up: true },
            ],
            zones: ['lan', 'wan'],
          });
        }
        return mkJson({});
      },
    });
    const ifView = await renderInterfacesTab({ store: ifStore, api: ifApi }, 'interfaces');
    assert.equal(ifGetCount, 1);
    await dom.findAll(ifView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '编辑')[0].click();
    await dom.findAll(ifStore.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存并应用'))[0].click();
    assert.equal(ifStore.getState().modal.open, false, 'non-LAN save must NOT pop blank-IP redirect modal');
    assert.equal(ifGetCount, 2, 'non-LAN save must complete onReload()');
    ifView._cleanup?.();

    // 2. P2-3: system/index.js netTxLedgerCard disables BOTH cfBtn and rbBtn while in flight and re-enables both on error
    let rejectPost;
    const ledStore = createStore();
    ledStore.bindHooks({ refreshTxStatus: async () => null });
    const ledView = await renderSystemView({
      store: ledStore,
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/tx/ledger'
          ? {
              current_phase: 'pending_confirm',
              package_count: 6,
              live_config_sha256: '1234567890abcdef',
              pending_tx: { tx_id: 'tx-mut-1', tx_kind: 'ferro_tx', domains: ['network_core'], phase: 'pending_confirm', remaining_sec: 80 },
            }
          : {}),
        post: () => new Promise((_res, rej) => { rejectPost = rej; }),
      },
    }, 'ledger');
    const cfBtn = dom.findAll(ledView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认保留改动'))[0];
    const rbBtn = dom.findAll(ledView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('立即回滚'))[0];
    assert.equal(cfBtn.disabled, false);
    assert.equal(rbBtn.disabled, false);

    const p = cfBtn.click();
    assert.equal(cfBtn.disabled, true, 'cfBtn must be disabled while confirm is in flight');
    assert.equal(rbBtn.disabled, true, 'rbBtn must ALSO be disabled while confirm is in flight');
    rejectPost(new Error('temporary error'));
    await p;
    assert.equal(cfBtn.disabled, false, 'cfBtn must re-enable after error');
    assert.equal(rbBtn.disabled, false, 'rbBtn must ALSO re-enable after error');
    ledView._cleanup?.();
  } finally {
    dom.restore();
  }
});

// ============================================================================
// FerroOS 6.0 Frontend Regression Tests
// ============================================================================

test('overview: 24/24 versus 0 hits, single forwarding gauge, engine status and health-to-ledger navigation', async () => {
  const dom = installMiniDom();
  try {
    const navTargets = [];
    const store = createStore();
    store.bindHooks({ navigate: (t) => navTargets.push(t) });
    const fullOv = {
      board_id: 'g100s-17n3',
      compatible: 'zte,g100s-17n3',
      home: {
        device: { model: 'G100S-17N3', fw_version: 'FerroOS 6.0.0' },
        wan: { up: true, rx_bps: 120_000_000, tx_bps: 35_000_000, rtt_ms: 4.2 },
        pon: { online: true, mode: 'XG-PON', state: 'O5', rx_dbm: -16.5 },
        npu: {
          flowtable_hw: 24,
          flowtable_total: 24,
          flowtable_hw_pct: 100,
          conntrack_total: 104,
          ct_total: 104,
          ddr_flows: 24,
          zcam_used: 24,
          zcam_capacity: 5120,
          fullcone: true,
        },
        engines: {
          npu: { flowtable_hw: 24, flowtable_total: 24, flowtable_hw_pct: 100, conntrack_total: 104 },
          woe: { active: true, enabled: true, stas: 4, errors: 0 },
          sec: { present: true, active: true, hw_packets: 12800, hw_errors: 0 },
        },
        ferro6: { version: '6.0.0', schema_version: 14, tx_domains: 8 },
        wifi: { mlo_active: true, woe_enabled: true, stas: 4 },
      },
      memory: { total_kb: 405504, available_kb: 245760, buffers_kb: 16384, cached_kb: 32768, slab_kb: 12288 },
    };
    const mkCtx = (ov) => ({
      store,
      board: { board_id: 'g100s-17n3', compatible: 'zte,g100s-17n3', capabilities: {} },
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url.startsWith('/api/overview')) return ov;
          if (url.startsWith('/api/clients/list')) return { clients: [{ mac: 'aa:bb:cc:11:22:33', online: true, access: 'MLO' }] };
          if (url.startsWith('/api/wireless/fttr')) return { onus: [] };
          return {};
        },
        post: async () => ({ ok: true }),
      },
    });

    const v1 = await renderOverviewView(mkCtx(fullOv), 'overview');
    const txt1 = dom.collectText(v1);
    const gauges = dom.findAll(v1, n => n.className?.includes('gauge-npu'));
    assert.equal(gauges.length, 1);
    assert.match(dom.collectText(gauges[0]), /硬件转发\s+100%.*ZCAM 24 \/ 5120/);
    assert.doesNotMatch(txt1, /硬件流 24|NPU 转发|自动回滚保护|8 域事务护盾|Schema v14/);
    assert.match(txt1, /FullCone 全锥形/);
    assert.match(txt1, /活跃连接\s+104/);
    await gauges[0].click();
    const forwarding = dom.collectText(store.getState().modal.content);
    assert.match(forwarding, /转发硬解 100% \(24\/24\)/);
    assert.match(forwarding, /活跃连接 104/);
    assert.match(forwarding, /FullCone/);
    store.closeModal();
    const chips = dom.findAll(v1, n => n.className === 'engine-chip');
    assert.equal(chips.length, 4);
    assert.match(dom.collectText(chips[0]), /NPU 流表\s+24\/24/);
    assert.match(dom.collectText(chips[1]), /WOE Wi-Fi 7\s+4 台/);
    assert.match(dom.collectText(chips[2]), /BTTL 硬加密\s+硬解在线/);
    assert.match(dom.collectText(chips[3]), /微休眠守护/);
    assert.equal(dom.findAll(v1, n => n.className === 'ferro6-shield').length, 0);
    const audit = dom.findAll(v1, n => n.attrs?.['aria-label'] === '全链路健康体检');
    assert.equal(audit.length, 1);
    await audit[0].click();
    assert.equal(store.getState().modal.open, true);
    assert.equal(store.getState().modal.title, '全链路健康体检');
    const modalTxt = dom.collectText(store.getState().modal.content);
    assert.ok(modalTxt.includes('NPU 转发硬解') && modalTxt.includes('WOE Wi-Fi 7') && modalTxt.includes('BTTL SEC'));
    const ledgerLink = dom.findAll(store.getState().modal.footer, n => n.tagName === 'BUTTON' && dom.collectText(n).includes('配置记录'))[0];
    await ledgerLink.click();
    assert.equal(navTargets.at(-1), 'system/ledger');
    assert.equal(store.getState().modal.open, false);
    v1._cleanup?.();

    // Anti-false-green 0/0 invariant
    const zeroOv = {
      board_id: 'g100s-17n3',
      home: {
        npu: { flowtable_hw: 0, flowtable_total: 0, flowtable_hw_pct: 0, conntrack_total: 40, ct_total: 40, ct_hw_offload: 0, ddr_flows: 0, zcam_used: 0, zcam_capacity: 5120 },
      },
      npu: { zcam_used: 0, zcam_capacity: 5120, conntrack_complete: true, ct_total: 40, ct_hw_offload: 0, ct_sw_offload: 40 },
    };
    const v0 = await renderOverviewView(mkCtx(zeroOv), 'overview');
    const txt0 = dom.collectText(v0);
    assert.match(txt0, /硬件转发\s+0% 未命中/);
    const emptyGauge = dom.findAll(v0, n => n.className?.includes('gauge-npu'))[0];
    assert.match(emptyGauge.attrs.title, /0 \(未命中硬解\)/);
    assert.equal(dom.findAll(emptyGauge, n => n.attrs?.class === 'ring-arc')[0].attrs.opacity, '0');
    assert.equal(txt0.includes('转发硬解 100%'), false, '0/0 must never render fake 100%');
    v0._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('FerroOS 6.0 Flow C: Force HTTPS rollback immediately unchecks checkbox and keeps saveB enabled on #security/access', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const prevLoc = globalThis.location;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  globalThis.location = { protocol: 'http:', hostname: '192.168.10.1', port: '', pathname: '/', search: '', hash: '#security/access' };
  try {
    let httpsEnabled = false;
    let accessGets = 0;
    const mkJson = (b) => ({ ok: true, status: 200, headers: new Map([['content-type', 'application/json']]), text: async () => JSON.stringify(b) });
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      route: { domain: 'security', subRoute: 'access', hash: '#security/access' },
    });
    const api = createApiClient({
      store,
      fetchImpl: async (url, init) => {
        if ((init?.method || 'GET') === 'POST') {
          const body = init?.body ? JSON.parse(init.body) : {};
          if (url === '/api/security/access') {
            httpsEnabled = Boolean(body.redirect_https);
            return mkJson({
              ok: true,
              reloading_http_plane: true,
              tx: { id: 'tx-flowc-https', kind: 'ferro_tx', domains: ['system_access'], phase: 'pending', remaining_secs: 90, redirect_url: 'https://192.168.10.1/#security/access' },
            });
          }
          if (url === '/api/tx/rollback') {
            httpsEnabled = false;
            return mkJson({ ok: true, tx_id: 'tx-flowc-https', phase: 'rolled_back', pending: false });
          }
        }
        if (url === '/api/security/access') {
          accessGets += 1;
          return mkJson({ dropbear: { port: 22, interface: 'lan', password_auth: true, root_password_auth: true }, uhttpd: { redirect_https: httpsEnabled }, ssh_keys: [] });
        }
        return mkJson({ sessions: [], password_empty: false });
      },
    });
    store.bindHooks({ refreshTxStatus: async () => null, navigate: () => {}, refreshOverview: async () => ({}) });

    const root = document.createElement('div');
    const shell = mountAppShell({ rootEl: root, store, api });
    try {
      await ft.flushMicrotasks(40);

      // Switch #security/access to SSH 与 HTTPS sub-tab
      const sshTabBtn = dom.findAll(root, (n) => n.attrs?.role === 'tab' && dom.collectText(n).includes('SSH 与 HTTPS'))[0];
      assert.ok(sshTabBtn, 'expected SSH 与 HTTPS tab');
      await sshTabBtn.click();
      await ft.flushMicrotasks(40);
      const getsBeforeSubmit = accessGets;

      const getHttpsChk = () => dom.findAll(root, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'checkbox')[2];
      const getSaveB = () => dom.findAll(root, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存访问策略'))[0];
      assert.equal(getHttpsChk().checked, false);
      getHttpsChk().checked = true;
      await getHttpsChk().dispatch('change');
      const sshForm = dom.findAll(root, (n) => n.tagName === 'FORM')[0];
      await sshForm.dispatch('submit');
      await ft.flushMicrotasks(40);

      // Modal opened for protocol switch, saveB must be re-enabled immediately (not stuck disabled)
      assert.equal(store.getState().modal.open, true);
      assert.equal(getSaveB().disabled, false, 'saveB must be re-enabled immediately after opening HTTPS protocol modal');
      store.closeModal();
      await ft.flushMicrotasks(16);

      // Rollback via centered tx-banner modal -> immediately reloads #security/access, unchecks Force HTTPS, and keeps saveB enabled
      const rbBtn = dom.findAll(root, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('立即回退'))[0];
      assert.ok(rbBtn, 'expected 立即回退 button on tx-banner');
      await rbBtn.click();
      await ft.flushMicrotasks(40);

      assert.ok(accessGets > getsBeforeSubmit, 'rollback must immediately re-fetch /api/security/access');
      assert.equal(getHttpsChk().checked, false, 'Force HTTPS checkbox must uncheck immediately after rollback');
      assert.equal(getSaveB().disabled, false, 'saveB must stay enabled after rollback');
    } finally {
      shell.destroy();
    }
  } finally {
    globalThis.window = prevWin;
    globalThis.location = prevLoc;
    ft.restore();
    dom.restore();
  }
});

test('FerroOS 6.5 #system/ledger 2-tab view, ⌘K EXTRA_SEARCH_ENTRIES (system/ledger, services/socat), and 47/34 unified wireless hub route invariants', async () => {
  assert.equal(getAllCanonicalRoutes().length, 47, 'canonical route count must remain 47');
  const sidebarRoutes = Object.values(SIDEBAR_SUBMENUS).flat();
  assert.equal(sidebarRoutes.length, 33, 'sidebar submenu route count must remain 33 (plus direct top-level overview & store = 35)');
  assert.equal(Object.keys(ROUTE_TOPIC_MAP).length, 37, 'ROUTE_TOPIC_MAP count must be 37');

  const searchable = getSearchableRoutes();
  assert.ok(searchable.some((r) => r.route === 'overview' && r.title === '运行总览'), '⌘K search must include top-level overview');
  assert.ok(searchable.some((r) => r.route === 'overview/connections' && r.domain === 'traffic' && r.domainTitle === '流控与加速'), '⌘K search must group overview/connections under 流控与加速');
  assert.ok(searchable.some((r) => r.route === 'overview/resources' && r.domain === 'lab' && r.domainTitle === '诊断中心'), '⌘K search must group overview/resources under 诊断中心');
  assert.ok(searchable.some((r) => r.route === 'system/ledger' && r.title.includes('事务账本')), '⌘K search must include system/ledger');
  assert.ok(searchable.some((r) => r.route === 'security/nat?tab=ipv6' && r.title.includes('socat')), '⌘K search must route socat to security/nat?tab=ipv6');

  const dom = installMiniDom();
  try {
    const store = createStore();
    const fetched = [];
    const ctx = {
      store,
      viewState: {},
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          fetched.push(url);
          if (url === '/api/tx/ledger') return { current_phase: 'idle', package_count: 8, live_config_sha256: 'deadbeef00112233', history: [] };
          if (url === '/api/system/backup') return { uci_files: [] };
          return {};
        },
        post: async () => ({ ok: true }),
      },
    };
    const ledView = await renderSystemView(ctx, 'ledger');
    const tabBtns = dom.findAll(ledView, (n) => n.attrs?.role === 'tab');
    assert.deepEqual(tabBtns.map((b) => dom.collectText(b).trim()), ['备份与维护', '事务账本']);
    assert.ok(fetched.includes('/api/tx/ledger'), '#system/ledger must open directly on 事务账本 tab');
    assert.ok(dom.collectText(ledView).includes('deadbeef'), 'ledger view must render tx ledger card');

    await tabBtns[0].click();
    assert.ok(fetched.includes('/api/system/backup'), 'clicking 备份与维护 must switch to backup tab');
    ledView._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('FerroOS 6.0 PR #40 SMB password validation/badges, single-owner DDNS view & hardened structured socat panel in security/nat?tab=ipv6', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    const posts = [];
    const navigated = [];
    store.bindHooks({ navigate: (t) => navigated.push(t) });
    const ctx = {
      store,
      viewState: {},
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/services/storage') {
            return {
              disks: [],
              mounts: [{ mountpoint: '/mnt/sda1', fstype: 'ext4' }],
              shares: [
                { name: 'pub', path: '/mnt/sda1/pub', read_only: false, guest_ok: true, browseable: true },
                { name: 'work', path: '/mnt/sda1/work', read_only: false, guest_ok: false, has_password: true, users: 'alice', browseable: true },
                { name: 'tmp', path: '/mnt/sda1/tmp', read_only: true, guest_ok: false, has_password: false, users: 'bob', browseable: true },
              ],
              smb_users: ['alice'],
            };
          }
          if (url === '/api/services/ddns') return { installed: true, services: [] };
          if (url === '/api/services/upnp') return { installed: true, enabled: false, leases: [] };
          if (url === '/api/security/nat') return { redirects: [], dmz: { enabled: false } };
          if (url === '/api/clients/list') return { clients: [] };
          if (url === '/api/services/socat') {
            return {
              installed: true,
              enabled: true,
              running: true,
              active_instances: 1,
              rules: [{ id: 'rule_1', name: 'NAS-HTTPS', proto: 'tcp6', listen_addr: '', listen_port: 8443, dest_addr: '192.168.10.50', dest_port: 443, open_wan: true, enabled: true }],
            };
          }
          return {};
        },
        post: async (url, body) => { posts.push({ url, body }); return { ok: true }; },
      },
    };

    // 1. SMB badges & password validation
    const stView = await renderServicesView(ctx, 'storage');
    const stTxt = dom.collectText(stView);
    assert.ok(stTxt.includes('免密'), 'guest share badge missing');
    assert.ok(stTxt.includes('认证 · 已设密'), 'has_password badge missing');
    assert.ok(stTxt.includes('认证 · 未设密'), 'missing-password badge missing');

    const addShareB = dom.findAll(stView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('添加共享目录'))[0];
    await addShareB.click();
    const shContent = store.getState().modal.content;
    const shFooter = store.getState().modal.footer;
    const shInputs = dom.findAll(shContent, (n) => n.tagName === 'INPUT');
    const [nameIn, pathIn, userIn, pwIn, _roChk, guestChk] = shInputs;
    nameIn.value = 'media';
    pathIn.value = '/mnt/sda1/media';
    guestChk.checked = false;
    await guestChk.dispatch('change');
    userIn.value = 'alice';
    // Control char in password must be rejected without POST
    pwIn.value = 'bad\x07pass';
    const saveShareB = dom.findAll(shFooter, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('添加'))[0];
    await saveShareB.click();
    assert.equal(posts.length, 0, 'SMB password with control chars must be rejected client-side');

    pwIn.value = 'StrongPass#60';
    await saveShareB.click();
    assert.equal(posts.length, 1);
    assert.equal(posts[0].url, '/api/services/storage');
    assert.equal(posts[0].body.action, 'add_share');
    assert.equal(posts[0].body.guest_ok, false);
    assert.equal(posts[0].body.users, 'alice');
    assert.equal(posts[0].body.password, 'StrongPass#60');

    // 2. services/ddns owns DDNS cleanly (no duplicate socat tab or UPnP panel; canonical jump links)
    const ddnsView = await renderServicesView(ctx, 'ddns');
    assert.equal(dom.findAll(ddnsView, (n) => n.attrs?.role === 'tab').length, 0, 'services/ddns must not duplicate socat/UPnP sub-tabs');
    assert.equal(dom.collectText(ddnsView).includes('UPnP 自动端口映射'), false, 'services/ddns must not duplicate UPnP panel');
    const ipv6Jump = dom.findAll(ddnsView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('IPv6 端口转发'))[0];
    const upnpJump = dom.findAll(ddnsView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('UPnP 映射'))[0];
    assert.ok(ipv6Jump && upnpJump, 'services/ddns must provide jump links to security/nat');
    await ipv6Jump.click();
    await upnpJump.click();
    assert.deepEqual(navigated, ['security/nat?tab=ipv6', 'security/nat?tab=upnp']);

    // 3. Hardened structured socat panel in its canonical home security/nat?tab=ipv6
    store.setState({ route: { domain: 'security', subRoute: 'nat', hash: '#security/nat?tab=ipv6', tab: 'ipv6', initialTab: 'ipv6' } });
    const scView = await renderSecurityView(ctx, 'nat');
    await new Promise((r) => setTimeout(r, 20));
    const natTabs = dom.findAll(scView, (n) => n.attrs?.role === 'tab');
    assert.deepEqual(natTabs.map((b) => dom.collectText(b).trim()), ['IPv4 端口转发', 'IPv6 端口转发 (socat)', 'UPnP 自动映射', 'DMZ 宿主机']);
    assert.ok(dom.collectText(scView).includes('NAS-HTTPS'), 'security/nat?tab=ipv6 must render socat rules');

    const addRuleB = dom.findAll(scView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('新增规则'))[0];
    await addRuleB.click();
    const scContent = store.getState().modal.content;
    const scFooter = store.getState().modal.footer;
    const scInputs = dom.findAll(scContent, (n) => n.tagName === 'INPUT');
    const [rNameIn, _lAddrIn, lPortIn, dAddrIn, dPortIn, owChk] = scInputs;
    const protoSel = dom.findAll(scContent, (n) => n.tagName === 'SELECT')[0];
    rNameIn.value = 'Web-V6';
    protoSel.value = 'tcp6';
    lPortIn.value = '9443';
    dAddrIn.value = '192.168.10.20,exec:sh'; // Injection attempt rejected
    dPortIn.value = '443';
    owChk.checked = true;
    const saveRuleB = dom.findAll(scFooter, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('添加转发规则'))[0];
    await saveRuleB.click();
    assert.equal(posts.length, 1, 'socat injection payload must be blocked client-side');

    dAddrIn.value = '192.168.10.20';
    await saveRuleB.click();
    assert.equal(posts.length, 2);
    assert.equal(posts[1].url, '/api/services/socat');
    assert.deepEqual(posts[1].body, {
      action: 'add',
      name: 'Web-V6',
      proto: 'tcp6',
      listen_addr: '',
      listen_port: 9443,
      dest_addr: '192.168.10.20',
      dest_port: 443,
      enabled: true,
      open_wan: true,
    });
    assert.equal('spec' in posts[1].body, false, 'socat must use structured fields, never raw spec');
  } finally {
    dom.restore();
  }
});

test('FerroOS 6.0 Issue #50: Tailscale netfilter_mode selector defaults off, renders saved mode, and posts updated value', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    let saved = null;
    const api = {
      get: async (url) => {
        if (url === '/api/system/packages') return { packages: [], catalog: [] };
        if (url.endsWith('app=all')) return { apps: [{ id: 'tailscale', installed: true, zh_name: 'Tailscale' }] };
        return { app: 'tailscale', installed: true, accept_dns: false, netfilter_mode: 'nodivert' };
      },
      post: async (_url, body) => { saved = body; return { ok: true, app: 'tailscale', ...body }; },
    };
    const host = await renderAppStoreTab({ api, store }, async () => {}, {}, { mkPills: () => document.createElement('div') });
    const btnBy = (node, text) => dom.findAll(node, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === text)[0];
    await btnBy(host, '配置').click();
    const { content, footer } = store.getState().modal;
    const nfSel = dom.findAll(content, (n) => n.tagName === 'SELECT')[0];
    assert.ok(nfSel, 'expected netfilter_mode <select> in Tailscale modal');
    assert.equal(nfSel.value, 'nodivert');
    assert.deepEqual(nfSel.options.map((o) => o.attrs?.value ?? o.value), ['off', 'nodivert', 'on']);
    nfSel.value = 'on';
    await btnBy(footer, '应用并上线').click();
    assert.equal(saved.action, 'save');
    assert.equal(saved.netfilter_mode, 'on');
  } finally {
    dom.restore();
  }
});

test('FerroOS 6.0 ZMesh PR #543: switch_bands + warnings/tx, null-safe radio pills, set_node_radio & wireless-backhaul guard', async () => {
  const dom = installMiniDom();
  try {
    // 1. summarizeRadio null-safety & states
    assert.equal(summarizeRadio({ subband: '2g', channel: 6, bw_mhz: 20, live: true, up: true }).text, '2.4G ch6 · 20M');
    assert.equal(summarizeRadio({ subband: '5g', channel: 149, bw_mhz: 80, live: true, up: true, cfg_state: 'pending' }).text, '5G ch149 · 80M · 待生效');
    assert.equal(summarizeRadio({ subband: '2g', disabled: true, mesh_off: true }).text, '2.4G 已关');
    const offlineSum = summarizeRadio({ subband: '5g', live: false, channel: null, bw_mhz: null, htmode: null, txpower: null, cfg_state: 'rejected', cfg_error: 'caps' });
    assert.equal(offlineSum.text, '5G 被拒绝');
    assert.equal(offlineSum.tone, 'danger');

    // 2. renderMeshTab mesh-wide band switch + node list live radio pills
    const store = createStore();
    const posts = [];
    const mkJson = (b) => ({ ok: true, status: 200, headers: new Map([['content-type', 'application/json']]), text: async () => JSON.stringify(b) });
    const meshPayload = {
      enabled: true,
      running: true,
      arch_mode: 'zmesh_hybrid',
      role: 'controller',
      al_mac: '02:5a:4d:00:00:01',
      backhaul_policy: 'auto',
      band_2g_disabled: false,
      band_5g_disabled: true,
      nodes: [
        {
          al_mac: 'aa:bb:cc:dd:ee:01',
          name: 'Study-AP',
          role: 'agent',
          online: true,
          backhaul_type: 'ethernet',
          radios: [
            { subband: '2g', band: '2.4G', live: true, up: true, channel: 6, bw_mhz: 20, htmode: 'HE20', txpower: 17, chan_util_pct: 18, sta_count: 3, disabled: false, mesh_off: false, cfg_state: 'applied', cfg_error: '', supported_channels: ['auto', '1', '6', '11'], supported_htmodes: ['HT20', 'HE20', 'HE40'] },
            { subband: '5g', band: '5G', live: false, up: false, channel: null, bw_mhz: null, htmode: null, txpower: null, chan_util_pct: null, sta_count: null, disabled: false, mesh_off: true, cfg_state: 'pending', cfg_error: '' },
          ],
        },
        {
          al_mac: 'aa:bb:cc:dd:ee:02',
          name: 'Bedroom-Wireless',
          role: 'agent',
          online: true,
          backhaul_type: 'wireless',
          radios: [
            { subband: '5g', band: '5G', live: true, up: true, channel: 149, bw_mhz: 80, htmode: 'HE80', txpower: 20, chan_util_pct: 25, sta_count: 1, disabled: false, mesh_off: false, cfg_state: 'rejected', cfg_error: 'caps' },
          ],
        },
      ],
      discovered: [],
    };
    const api = createApiClient({
      store,
      fetchImpl: async (url, init) => {
        if ((init?.method || 'GET') === 'POST') {
          const body = init?.body ? JSON.parse(init.body) : {};
          posts.push({ url, body });
          if (body.action === 'switch_bands') {
            return mkJson({
              ok: true,
              saved: true,
              tx_id: 'tx-zmesh-543',
              tx: { id: 'tx-zmesh-543', kind: 'ferro_tx', domains: ['wireless_core'], phase: 'pending', remaining_secs: 90 },
              band_2g_disabled: body.band === '2g' ? body.disabled : meshPayload.band_2g_disabled,
              band_5g_disabled: body.band === '5g' ? body.disabled : meshPayload.band_5g_disabled,
              warnings: body.disabled ? ['已跳过非有线回程节点 Bedroom-Wireless 的 2g 关闭操作'] : [],
            });
          }
          return mkJson({ ok: true, saved: true, queued: false, online: true });
        }
        if (url === '/api/wireless/mesh') return mkJson(meshPayload);
        return mkJson({ clients: [] });
      },
    });
    const ctx = { store, api };
    const mView = await renderMeshTab(ctx);

    const sw2g = dom.findAll(mView, (n) => n.tagName === 'INPUT' && n.dataset?.meshBand === '2g')[0];
    const sw5g = dom.findAll(mView, (n) => n.tagName === 'INPUT' && n.dataset?.meshBand === '5g')[0];
    assert.ok(sw2g && sw5g, 'expected 全网 2.4G & 全网 5G switches');
    assert.equal(sw2g.checked, true, '2.4G enabled => checked=true');
    assert.equal(sw5g.checked, false, '5G disabled => checked=false');

    // Switch to 节点列表 tab and verify null-safe radio summary pills
    const listTab = dom.findAll(mView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '节点列表')[0];
    await listTab.click();
    const listTxt = dom.collectText(mView);
    assert.ok(listTxt.includes('2.4G ch6 · 20M'), `expected live 2.4G pill: ${listTxt}`);
    assert.ok(listTxt.includes('5G 已关') && listTxt.includes('待生效'), `expected mesh_off/pending pill: ${listTxt}`);
    assert.ok(listTxt.includes('5G ch149 · 80M · 被拒绝'), `expected rejected pill: ${listTxt}`);
    assert.equal(/\b(null|undefined|NaN)\b/.test(listTxt), false, `must never print null/undefined/NaN: ${listTxt}`);

    // Disabling 2.4G opens confirmation modal with wireless-backhaul warning -> confirm triggers switch_bands + txStatus + warning toast
    sw2g.checked = false;
    await sw2g.dispatch('change');
    assert.equal(store.getState().modal.open, true);
    assert.ok(dom.collectText(store.getState().modal.content).includes('无线回程'), 'disable modal must warn about wireless backhaul');
    const confirmDisableB = dom.findAll(store.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认关闭'))[0];
    await confirmDisableB.click();
    assert.deepEqual(posts[0], { url: '/api/wireless/mesh', body: { action: 'switch_bands', band: '2g', disabled: true } });
    assert.equal(store.getState().txStatus?.tx_id, 'tx-zmesh-543', 'Class A switch_bands must trigger global txStatus via api.js');
    assert.ok(store.getState().toasts.some((t) => t.tone === 'warn' && t.message.includes('Bedroom-Wireless')), 'warnings[] must surface as warn toast');

    // Enabling 5G directly sends switch_bands { band: '5g', disabled: false }
    const sw5gReloaded = dom.findAll(mView, (n) => n.tagName === 'INPUT' && n.dataset?.meshBand === '5g')[0];
    sw5gReloaded.checked = true;
    await sw5gReloaded.dispatch('change');
    assert.deepEqual(posts[1], { url: '/api/wireless/mesh', body: { action: 'switch_bands', band: '5g', disabled: false } });
    mView._cleanup?.();

    // 3. subont-drawer.js per-band set_node_radio + supported_channels/htmodes + null telemetry + wireless backhaul guard
    openSubOntConsole(ctx, { node: meshPayload.nodes[0], meshData: meshPayload, allNodes: meshPayload.nodes, initialTab: 'rf' });
    const drw = store.getState().drawer.content;
    const drwTxt = dom.collectText(drw);
    assert.ok(drwTxt.includes('全网已关') && drwTxt.includes('待生效'), `expected mesh_off & pending badges: ${drwTxt}`);
    assert.equal(/\b(null|undefined|NaN)\b/.test(drwTxt), false, `subont drawer must never render null/undefined/NaN: ${drwTxt}`);

    const card2g = dom.findAll(drw, (n) => n.className === 'subont-radio-card' && n.attrs?.['data-band'] === '2g')[0];
    const chSel2g = dom.findAll(card2g, (n) => n.dataset?.radioField === 'channel')[0];
    const htSel2g = dom.findAll(card2g, (n) => n.dataset?.radioField === 'htmode')[0];
    const plSel2g = dom.findAll(card2g, (n) => n.dataset?.radioField === 'power_level')[0];
    const enChk2g = dom.findAll(card2g, (n) => n.dataset?.radioEnable === '2g')[0];
    assert.deepEqual(chSel2g.options.map((o) => o.attrs?.value ?? o.value), ['auto', '1', '6', '11']);
    assert.deepEqual(htSel2g.options.map((o) => o.attrs?.value ?? o.value), ['auto', 'HT20', 'HE20', 'HE40']);
    chSel2g.value = '11';
    htSel2g.value = 'HE40';
    plSel2g.value = 'middle';
    enChk2g.checked = false;
    const apply2g = dom.findAll(card2g, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用射频设置'))[0];
    await apply2g.click();
    assert.deepEqual(posts[2], {
      url: '/api/wireless/mesh',
      body: {
        action: 'set_node_radio',
        al_mac: 'aa:bb:cc:dd:ee:01',
        band: '2g',
        channel: 11,
        htmode: 'HE40',
        disabled: true,
        is_local: false,
        power_level: 'middle',
      },
    });
    store.closeDrawer();

    // 4. Wireless backhaul satellite guard blocks disabling radio (0 POSTs)
    openSubOntConsole(ctx, { node: meshPayload.nodes[1], meshData: meshPayload, allNodes: meshPayload.nodes, initialTab: 'rf' });
    const wDrw = store.getState().drawer.content;
    assert.ok(dom.collectText(wDrw).includes('被拒绝') && dom.collectText(wDrw).includes('能力不支持'), 'rejected cfg_error must render clearly');
    const wCard5g = dom.findAll(wDrw, (n) => n.className === 'subont-radio-card' && n.attrs?.['data-band'] === '5g')[0];
    const wEnChk = dom.findAll(wCard5g, (n) => n.dataset?.radioEnable === '5g')[0];
    wEnChk.checked = false;
    await wEnChk.dispatch('change');
    assert.equal(wEnChk.checked, true, 'wireless backhaul guard must immediately revert disable toggle');
    wEnChk.checked = false;
    const wApply = dom.findAll(wCard5g, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用射频设置'))[0];
    const postsBeforeGuard = posts.length;
    await wApply.click();
    assert.equal(posts.length, postsBeforeGuard, 'wireless backhaul guard must block set_node_radio disabled:true POST');
    store.closeDrawer();
  } finally {
    dom.restore();
  }
});

test('FerroOS 6.0 sticky .tx-banner-progress countdown bar & clients live sparkline / quick actions', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  try {
    // 1. Sticky .tx-banner-progress countdown bar tracks remaining seconds
    const shellStore = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      txStatus: { tx_id: 'tx-prog-1', tx_kind: 'ferro_tx', domains: ['wireless_core'], phase: 'pending_confirm', deadline_remaining_s: 90 },
    });
    shellStore.bindHooks({ refreshTxStatus: async () => null, navigate: () => {}, refreshOverview: async () => ({}) });
    const root = document.createElement('div');
    const shell = mountAppShell({
      rootEl: root,
      store: shellStore,
      api: { isReplayMode: () => false, get: async () => ({}), post: async () => ({ ok: true }), authStatus: async () => ({ password_empty: false }) },
    });
    try {
      await ft.flushMicrotasks(24);
      const progWrap = dom.findAll(root, (n) => n.className === 'tx-banner-progress')[0];
      assert.ok(progWrap, 'expected .tx-banner-progress inside .tx-banner');
      assert.equal(progWrap.children[0].style.width, '100.0%');
      await ft.advanceBy(45_000);
      assert.equal(progWrap.children[0].style.width, '50.0%', 'progress bar must shrink to 50.0% after 45s of 90s countdown');
    } finally {
      shell.destroy();
    }

    // 2. Clients live rate emphasis, VIP/限速/拉黑 quick actions, and live SVG sparkline + offload breakdown in drawer
    const cliStore = createStore();
    const cliPosts = [];
    const clientRow = {
      mac: 'aa:bb:cc:11:22:33',
      hostname: 'MacBook-Pro',
      ip: '192.168.10.22',
      online: true,
      access: 'MLO',
      access_type: 'wifi',
      mld_sta: true,
      wifi_standard: 'Wi-Fi 7 MLO',
      signal_dbm: -52,
      rx_bit_s: 24_000_000,
      tx_bit_s: 4_000_000,
      hw_offload_conns: 18,
      active_conns: 20,
      member_groups: [],
    };
    const cliCtx = {
      store: cliStore,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/clients/list') return { clients: [clientRow] };
          if (url === '/api/clients/groups') return { groups: [] };
          if (url === '/api/traffic/limits') return { used: 0, max: 32, entries: [] };
          if (url === '/api/traffic/ikuai') return { conn_limits: [], schedules: [] };
          return {};
        },
        post: async (url, body) => { cliPosts.push({ url, body }); return { ok: true }; },
        del: async () => ({ ok: true }),
      },
    };
    const cView = await renderClientsView(cliCtx, 'list');
    const cTxt = dom.collectText(cView);
    assert.ok(cTxt.includes('↓') && cTxt.includes('↑'), 'active client must display live ↓/↑ rates');
    const vipBtn = dom.findAll(cView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === 'VIP')[0];
    const limBtn = dom.findAll(cView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '限速')[0];
    const blkBtn = dom.findAll(cView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '拉黑')[0];
    assert.ok(vipBtn && limBtn && blkBtn, 'expected VIP, 限速, 拉黑 quick action controls');

    await vipBtn.click();
    assert.equal(cliPosts[0].url, '/api/clients/groups');
    assert.equal(cliPosts[0].body.id, 'ferro_vip');
    assert.deepEqual(cliPosts[0].body.members, ['AA:BB:CC:11:22:33']);

    const mgrBtn = dom.findAll(cView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '管理')[0];
    await mgrBtn.click();
    const drawerContent = cliStore.getState().drawer.content;
    const svgs = dom.findAll(drawerContent, (n) => n.tagName === 'SVG');
    const polylines = dom.findAll(drawerContent, (n) => n.tagName === 'POLYLINE');
    assert.ok(svgs.length >= 1 && polylines.length >= 2, 'client drawer must render inline SVG DL/UL sparkline');
    const dTxt = dom.collectText(drawerContent);
    assert.ok(dTxt.includes('极佳'), `expected signal quality badge 极佳: ${dTxt}`);
    assert.ok(dTxt.includes('硬件卸载 18 (90%)'), `expected offload breakdown: ${dTxt}`);
    cliStore.closeDrawer();
    cView._cleanup?.();
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('FerroOS 6.0 final audit fixes: P1-1 backhaul_policy, P1-2 sticky .wb-banners, P1-3 isMeshOff override, P2-1 armed SSE guard, P2-2 cmdkOpen logout reset, P2-3 audit timer cleanup', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  try {
    // [P1-1] ZMesh backhaul_policy init (prefers backhaul_policy over legacy backhaul_mode, defaults to 'wired') & POST
    const meshPosts = [];
    const mkMeshCtx = (payload) => ({
      store: createStore(),
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/wireless/mesh' ? payload : { clients: [] }),
        post: async (url, body) => { meshPosts.push({ url, body }); return { ok: true }; },
      },
    });
    const mView1 = await renderMeshTab(mkMeshCtx({
      enabled: true, running: true, arch_mode: 'zmesh_hybrid', role: 'controller',
      backhaul_policy: 'wired', backhaul_mode: 'auto', smart_connect: true,
      ssid: 'MeshHome', encryption: 'sae-mixed', nodes: [], discovered: [],
    }));
    const findBhSel = (root) => dom.findAll(root, (n) => n.tagName === 'SELECT').find((s) =>
      dom.findAll(s, (o) => o.tagName === 'OPTION' && (o.attrs?.value ?? o.value) === 'wireless').length > 0
    );
    const bhSel1 = findBhSel(mView1);
    assert.ok(bhSel1, 'expected 回程策略 <select>');
    assert.equal(bhSel1.value, 'wired', 'P1-1: must read backhaul_policy (wired) over legacy backhaul_mode (auto)');
    bhSel1.value = 'wireless';
    await dom.findAll(mView1, (n) => n.tagName === 'FORM')[0].dispatch('submit');
    await ft.flushMicrotasks(24);
    assert.equal(meshPosts[0].body.backhaul_policy, 'wireless', 'P1-1: save payload must include backhaul_policy');
    assert.equal(meshPosts[0].body.backhaul_mode, 'wireless', 'P1-1: save payload must also keep backhaul_mode');
    mView1._cleanup?.();

    const mViewDef = await renderMeshTab(mkMeshCtx({
      enabled: true, running: true, arch_mode: 'zmesh_hybrid', role: 'controller',
      smart_connect: true, ssid: 'MeshHome', encryption: 'sae-mixed', nodes: [], discovered: [],
    }));
    assert.equal(findBhSel(mViewDef).value, 'wired', 'P1-1: missing backhaul_policy/backhaul_mode must default to wired');
    mViewDef._cleanup?.();

    // [P1-2] Sticky .tx-banner containing block: .wb-banners class + CSS display: contents & flex: none
    const readAllStyles = (dir) => fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name)).map((e) => e.isDirectory() ? readAllStyles(path.join(dir, e.name)) : (e.name.endsWith('.css') ? fs.readFileSync(path.join(dir, e.name), 'utf8') : '')).join('\n');
    const cssText = readAllStyles(path.join(WEB_ROOT, 'src/styles'));
    assert.match(cssText, /\.wb-banners\s*\{\s*display:\s*contents;\s*\}/, 'P1-2: src/styles/**/*.css must declare .wb-banners { display: contents; }');
    assert.match(cssText, /\.tx-banner,\s*\.replay-banner\s*\{[^}]*flex:\s*none;/, 'P1-2: .tx-banner, .replay-banner must declare flex: none;');

    const shellStore = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't1', error: '' },
      txStatus: { tx_id: 'tx-sticky-1', tx_kind: 'ferro_tx', domains: ['wireless_core'], phase: 'pending_confirm', deadline_remaining_s: 90 },
    });
    shellStore.bindHooks({ refreshTxStatus: async () => null, navigate: () => {}, refreshOverview: async () => ({}) });
    const shellRoot = document.createElement('div');
    const shell = mountAppShell({
      rootEl: shellRoot,
      store: shellStore,
      api: { isReplayMode: () => false, get: async () => ({}), post: async () => ({ ok: true }), authStatus: async () => ({ password_empty: false }) },
    });
    try {
      await ft.flushMicrotasks(24);
      const bannersHost = dom.findAll(shellRoot, (n) => n.className === 'wb-banners')[0];
      assert.ok(bannersHost, 'P1-2: bannerHost must have class wb-banners');
      assert.ok(dom.findAll(bannersHost, (n) => n.className === 'tx-banner').length === 1, 'P1-2: .tx-banner must render inside .wb-banners');

      // [P2-2] cmdkOpen must reset on logout/401 so re-login does not pop stale ⌘K palette
      shellStore.setCmdkOpen(true);
      await ft.flushMicrotasks(16);
      assert.equal(shellStore.getState().cmdkOpen, true);
      assert.ok(dom.findAll(shellRoot, (n) => String(n.className).includes('cmdk-box')).length === 1, 'P2-2: cmdk box should render while open');

      shellStore.setState({ auth: { checked: true, authenticated: false, username: '', csrfToken: '', error: '' }, txStatus: null });
      await ft.flushMicrotasks(16);
      assert.equal(shellStore.getState().cmdkOpen, false, 'P2-2: cmdkOpen must reset to false on logout/401');

      shellStore.setState({ auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't2', error: '' } });
      await ft.flushMicrotasks(24);
      assert.equal(shellStore.getState().cmdkOpen, false, 'P2-2: cmdkOpen must remain false after re-login');
      assert.equal(dom.findAll(shellRoot, (n) => String(n.className).includes('cmdk-box')).length, 0, 'P2-2: stale ⌘K palette must NOT re-open upon re-login');
    } finally {
      shell.destroy();
    }

    // [P1-3] subont-drawer.js isMeshOff: omit disabled when reqOv.disabled == null, preserve explicit reqOv.disabled, allow wireless-backhaul edits
    const rfStore = createStore();
    const rfPosts = [];
    const rfCtx = {
      store: rfStore,
      api: {
        isReplayMode: () => false,
        get: async () => ({}),
        post: async (url, body) => { rfPosts.push({ url, body }); return { ok: true, saved: true, queued: false }; },
      },
    };
    const meshOffNode = {
      al_mac: 'aa:bb:cc:dd:ee:10',
      name: 'Wired-Sat',
      role: 'agent',
      online: true,
      backhaul_type: 'ethernet',
      radios: [
        { subband: '5g', band: '5G', live: true, up: false, channel: 36, bw_mhz: 80, htmode: 'HE80', txpower: 20, disabled: true, mesh_off: true, requested: { disabled: null }, supported_channels: ['auto', '36', '149'], supported_htmodes: ['HE40', 'HE80'] },
        { subband: '2g', band: '2.4G', live: true, up: false, channel: 6, bw_mhz: 20, htmode: 'HE20', txpower: 17, disabled: true, mesh_off: true, requested: { disabled: true }, supported_channels: ['auto', '1', '6', '11'], supported_htmodes: ['HE20', 'HE40'] },
      ],
    };
    const wirelessMeshOffNode = {
      al_mac: 'aa:bb:cc:dd:ee:11',
      name: 'Wireless-Sat',
      role: 'agent',
      online: true,
      backhaul_type: 'wireless',
      radios: [
        { subband: '2g', band: '2.4G', live: true, up: false, channel: 6, bw_mhz: 20, htmode: 'HE20', txpower: 17, disabled: true, mesh_off: true, requested: { disabled: null }, supported_channels: ['auto', '1', '6', '11'], supported_htmodes: ['HE20', 'HE40'] },
      ],
    };
    openSubOntConsole(rfCtx, { node: meshOffNode, meshData: { al_mac: '02:5a:4d:00:00:01', band_5g_disabled: true, band_2g_disabled: true }, allNodes: [meshOffNode, wirelessMeshOffNode], initialTab: 'rf' });
    const drwRf = rfStore.getState().drawer.content;
    const card5gOff = dom.findAll(drwRf, (n) => n.className === 'subont-radio-card' && n.attrs?.['data-band'] === '5g')[0];
    dom.findAll(card5gOff, (n) => n.dataset?.radioField === 'channel')[0].value = '149';
    await dom.findAll(card5gOff, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用射频设置'))[0].click();
    assert.equal(rfPosts.length, 1);
    assert.equal(rfPosts[0].body.channel, 149);
    assert.equal('disabled' in rfPosts[0].body, false, 'P1-3: isMeshOff with reqOv.disabled==null must omit disabled from set_node_radio payload');

    const card2gExplicit = dom.findAll(drwRf, (n) => n.className === 'subont-radio-card' && n.attrs?.['data-band'] === '2g')[0];
    dom.findAll(card2gExplicit, (n) => n.dataset?.radioField === 'channel')[0].value = '11';
    await dom.findAll(card2gExplicit, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用射频设置'))[0].click();
    assert.equal(rfPosts.length, 2);
    assert.equal(rfPosts[1].body.channel, 11);
    assert.equal(rfPosts[1].body.disabled, true, 'P1-3: isMeshOff with explicit reqOv.disabled=true must preserve disabled:true');
    rfStore.closeDrawer();

    openSubOntConsole(rfCtx, { node: wirelessMeshOffNode, meshData: { al_mac: '02:5a:4d:00:00:01', band_2g_disabled: true }, allNodes: [meshOffNode, wirelessMeshOffNode], initialTab: 'rf' });
    const wCard2gOff = dom.findAll(rfStore.getState().drawer.content, (n) => n.className === 'subont-radio-card' && n.attrs?.['data-band'] === '2g')[0];
    dom.findAll(wCard2gOff, (n) => n.dataset?.radioField === 'channel')[0].value = '11';
    await dom.findAll(wCard2gOff, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用射频设置'))[0].click();
    assert.equal(rfPosts.length, 3, 'P1-3: wireless-backhaul satellite channel edit under isMeshOff must NOT be falsely blocked');
    assert.equal(rfPosts[2].body.channel, 11);
    assert.equal('disabled' in rfPosts[2].body, false, 'P1-3: wireless-backhaul isMeshOff edit must omit disabled');
    rfStore.closeDrawer();

    // [P2-1] clients/list SSE clients.delta does NOT reset armed 拉黑 confirmBtn mid-confirmation, and flushes deferred repaint after disarm timeout
    const cliStore = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      route: { domain: 'clients', subRoute: 'list', hash: '#clients/list' },
    });
    const cliPosts = [];
    const baseClient = {
      mac: 'aa:bb:cc:11:22:33', hostname: 'Studio-Mac', ip: '192.168.10.25',
      online: true, access: 'MLO', access_type: 'wifi', rx_bit_s: 10_000_000, tx_bit_s: 2_000_000,
    };
    const cliView = await renderClientsView({
      store: cliStore,
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/clients/list' ? { clients: [baseClient] } : {}),
        post: async (url, body) => { cliPosts.push({ url, body }); return { ok: true }; },
      },
    }, 'list');
    cliView.isConnected = true;

    const getBlkBtn = () => dom.findAll(cliView, (n) => n.tagName === 'BUTTON' && (n.textContent === '确认拉黑?' || dom.collectText(n).trim() === '拉黑'))[0];
    const blk1 = getBlkBtn();
    assert.equal(dom.collectText(blk1).trim(), '拉黑');
    await blk1.click();
    assert.equal(blk1.textContent, '确认拉黑?');
    assert.equal(blk1.dataset.armed, '1');

    // Simulate 4s SSE clients.delta arriving while confirmBtn is armed
    cliStore.setState({ clients: [{ ...baseClient, hostname: 'Studio-Mac-SSE' }] });
    await ft.flushMicrotasks(12);
    assert.equal(getBlkBtn(), blk1, 'P2-1: SSE clients.delta must NOT destroy armed confirmBtn');
    assert.equal(blk1.textContent, '确认拉黑?', 'P2-1: armed confirmBtn label must stay intact across SSE frame');
    assert.equal(blk1.dataset.armed, '1');

    // Letting 3.5s disarm window expire flushes deferred SSE repaint cleanly
    await ft.advanceBy(3600);
    assert.ok(dom.collectText(cliView).includes('Studio-Mac-SSE'), 'P2-1: deferred SSE repaint must flush once confirmBtn disarms');

    // Arm again, survive SSE frame, and complete 2nd click -> POST block
    const blk2 = getBlkBtn();
    await blk2.click();
    assert.equal(blk2.textContent, '确认拉黑?');
    cliStore.setState({ clients: [{ ...baseClient, hostname: 'Studio-Mac-SSE2' }] });
    await ft.flushMicrotasks(12);
    assert.equal(getBlkBtn(), blk2);
    assert.equal(blk2.dataset.armed, '1');
    await blk2.click();
    await ft.flushMicrotasks(12);
    assert.equal(cliPosts.length, 1, 'P2-1: 2nd click after SSE frame must execute block POST');
    assert.equal(cliPosts[0].body.action, 'block');
    cliView.isConnected = false;
    cliView._cleanup?.();

    // [P2-3] overview/index.js tracks 40ms __ferroPendingHealthAudit timer in staggerTimers so _cleanup clears it
    globalThis.window.__ferroPendingHealthAudit = true;
    const ovStore = createStore({ route: { domain: 'overview', subRoute: 'overview', hash: '#overview' } });
    const timersBeforeOv = ft.pendingCount;
    const ovView = await renderOverviewView({
      store: ovStore,
      board: { board_id: 'g100s-17n3', compatible: 'zte,g100s-17n3', capabilities: {} },
      api: {
        isReplayMode: () => false,
        get: async () => ({ home: { device: { model: 'G100S-17N3' } } }),
      },
    }, 'overview');
    assert.equal(globalThis.window.__ferroPendingHealthAudit, false);
    assert.equal(ft.pendingCount, timersBeforeOv + 5, 'P2-3: 4 stagger timers + 40ms health audit timer must be scheduled');
    ovView._cleanup();
    assert.equal(ft.pendingCount, timersBeforeOv, 'P2-3: _cleanup() must cancel the 40ms health audit timer deterministically');
    await ft.advanceBy(100);
    assert.equal(ovStore.getState().modal.open, false, 'P2-3: cancelled 40ms timer must not open health audit modal');
  } finally {
    delete globalThis.window?.__ferroPendingHealthAudit;
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('FerroOS 6.0.1 Pillar 4C: app-icons-map, createAppMultiPicker, per-device multi-app control, ikuai multi-create & peak EQ bars', async () => {
  // 1. app-icons-map newly added apps + specific-before-general ordering
  assert.equal(matchAppIdentity('汽水音乐')?.code, '汽');
  assert.equal(matchAppIdentity('Kimi')?.code, 'KM');
  assert.equal(matchAppIdentity('腾讯元宝')?.code, '元');
  assert.equal(matchAppIdentity('通义千问')?.code, '问');
  assert.equal(matchAppIdentity('得物')?.code, '物');
  assert.equal(matchAppIdentity('BOSS直聘')?.code, '聘');
  assert.equal(matchAppIdentity('酷安')?.code, '酷');
  assert.equal(matchAppIdentity('懂车帝')?.code, '车');
  assert.equal(matchAppIdentity('百度贴吧')?.code, '吧', '百度贴吧 must match before generic 百度');
  assert.equal(matchAppIdentity('百度搜索')?.code, '度');

  const dom = installMiniDom();
  try {
    // 2. createAppMultiPicker: search, category filter, multi-select, select-all/clear, existingMap badges
    const sampleApps = [
      { id: 'oaf:5201', name: '抖音', category: '影音流媒' },
      { id: 'oaf:5210', name: '汽水音乐', category: '影音流媒' },
      { id: 'oaf:6101', name: '王者荣耀', category: '游戏对战' },
      { id: 'oaf:4103', name: 'Kimi', category: '办公协作' },
    ];
    let lastChanged = [];
    const existingMap = new Map([['oaf:5201', { action: 'block', enabled: true }]]);
    const picker = createAppMultiPicker({
      apps: sampleApps,
      existingMap,
      onChange: (ids) => { lastChanged = ids; },
    });
    assert.ok(dom.collectText(picker.el).includes('已阻断'), 'picker must render existing rule badge');

    // Category filter -> 影音流媒 (2 apps) -> 全选当前
    const mediaChip = dom.findAll(picker.el, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '影音流媒')[0];
    await mediaChip.click();
    assert.equal(dom.findAll(picker.el, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'checkbox').length, 2);
    const selectAllBtn = dom.findAll(picker.el, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '全选当前')[0];
    await selectAllBtn.click();
    assert.deepEqual(picker.getSelected(), ['oaf:5201', 'oaf:5210']);
    assert.deepEqual(lastChanged, ['oaf:5201', 'oaf:5210']);

    // Search filter -> Kimi -> toggle checkbox adds 3rd app
    const allChip = dom.findAll(picker.el, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '全部')[0];
    await allChip.click();
    const searchIn = dom.findAll(picker.el, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'search')[0];
    searchIn.value = 'Kimi';
    await searchIn.dispatch('input');
    const kimiChk = dom.findAll(picker.el, (n) => n.tagName === 'INPUT' && n.attrs?.['data-app-id'] === 'oaf:4103')[0];
    assert.ok(kimiChk, 'search must narrow checklist to Kimi');
    kimiChk.checked = true;
    await kimiChk.dispatch('change');
    assert.deepEqual(picker.getSelected(), ['oaf:5201', 'oaf:5210', 'oaf:4103']);
    assert.ok(dom.collectText(picker.el).includes('已选 3 个应用'));

    // Clear all
    const clearBtn = dom.findAll(picker.el, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '清空已选')[0];
    await clearBtn.click();
    assert.deepEqual(picker.getSelected(), []);

    // 3. clients/index.js: per-device app_policies badge + drawer 应用与时段管控 tab + + 多选添加应用 modal -> save_app_policies
    const cliStore = createStore();
    const cliPosts = [];
    const ikuaiState = {
      nft_active: true,
      connlimit_kmod_ready: true,
      conn_limits: [],
      schedules: [],
      builtin_apps: sampleApps,
      custom_apps: [{ id: 'c_lab', name: '内网云盘', category: '自定义', enabled: true }],
      app_policies: [
        { id: 'ap_1', app_id: 'oaf:5201', app_name: '抖音', target_mac: 'aa:bb:cc:11:22:33', action: 'block', rate_mbps: 0, wan_iface: '', enabled: true },
        { id: 'ap_all', app_id: 'oaf:6101', app_name: '王者荣耀', target_mac: 'all', action: 'limit', rate_mbps: 5, wan_iface: '', enabled: true },
      ],
    };
    const cliCtx = {
      store: cliStore,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/clients/list') {
            return { clients: [{ mac: 'aa:bb:cc:11:22:33', hostname: 'Kids-iPad', ip: '192.168.10.33', online: true, access_type: 'wifi' }] };
          }
          if (url === '/api/traffic/ikuai') return ikuaiState;
          if (url === '/api/wan/multiwan') return { lines: [{ logical_wan_id: 'wan', proto: 'pppoe', link_up: true }] };
          return {};
        },
        post: async (url, body) => {
          cliPosts.push({ url, body });
          if (url === '/api/traffic/ikuai' && body.action === 'save_app_policies') {
            for (const appId of body.app_ids) {
              if (!ikuaiState.app_policies.some((p) => p.app_id === appId && p.target_mac === body.target_mac)) {
                ikuaiState.app_policies.push({ id: `ap_${appId}`, app_id: appId, app_name: appId, target_mac: body.target_mac, action: body.policy_action, rate_mbps: body.rate_mbps, wan_iface: body.wan_iface, enabled: body.enabled });
              }
            }
            return { ok: true, applied: true, kernel_dpi_synced: true, saved_count: body.app_ids.length };
          }
          return { ok: true, applied: true };
        },
        del: async () => ({ ok: true }),
      },
    };
    const cView = await renderClientsView(cliCtx, 'list');
    assert.ok(dom.collectText(cView).includes('应用 1'), 'clients table must show 应用 1 badge');

    // Click status cell -> opens drawer directly on 应用与时段管控 tab
    const appBadge = dom.findAll(cView, (n) => n.className === 'badge badge-info' && dom.collectText(n).trim() === '应用 1')[0];
    const clickCell = dom.findAll(cView, (n) => String(n.className).includes('cli-click-cell') && dom.findAll(n, (x) => x === appBadge).length > 0)[0];
    await clickCell.click();
    const drwTxt = dom.collectText(cliStore.getState().drawer.content);
    assert.ok(drwTxt.includes('应用与时段管控') && drwTxt.includes('应用管控 (1)') && drwTxt.includes('抖音'), `drawer control tab must render per-device app policies: ${drwTxt}`);
    assert.ok(drwTxt.includes('另有 1 条全网应用策略'), 'drawer must show subtle global policy notice');

    // Open + 多选添加应用 modal, pick 2 apps, submit atomic save_app_policies
    const addMultiBtn = dom.findAll(cliStore.getState().drawer.content, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('多选添加应用'))[0];
    await addMultiBtn.click();
    const modalContent = cliStore.getState().modal.content;
    const modalFooter = cliStore.getState().modal.footer;
    assert.ok(dom.collectText(modalContent).includes('内网云盘'), 'modal picker must include enabled custom apps');
    const c1 = dom.findAll(modalContent, (n) => n.tagName === 'INPUT' && n.attrs?.['data-app-id'] === 'oaf:5210')[0];
    const c2 = dom.findAll(modalContent, (n) => n.tagName === 'INPUT' && n.attrs?.['data-app-id'] === 'oaf:4103')[0];
    c1.checked = true; await c1.dispatch('change');
    c2.checked = true; await c2.dispatch('change');
    const submitMulti = dom.findAll(modalFooter, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('批量生效 (2 个应用)'))[0];
    assert.ok(submitMulti, 'submit button must show 批量生效 (2 个应用)');
    await submitMulti.click();
    assert.equal(cliPosts.length, 1);
    assert.deepEqual(cliPosts[0], {
      url: '/api/traffic/ikuai',
      body: {
        action: 'save_app_policies',
        target_mac: 'aa:bb:cc:11:22:33',
        app_ids: ['oaf:5210', 'oaf:4103'],
        policy_action: 'block',
        rate_mbps: 0,
        wan_iface: '',
        enabled: true,
      },
    });
    assert.equal(cliStore.getState().modal.open, false);
    assert.ok(dom.collectText(cliStore.getState().drawer.content).includes('应用管控 (3)'), 'drawer must refresh with newly added policies');
    cliStore.closeDrawer();
    cView._cleanup?.();

    // 4. traffic/ikuai.js create drawer multi-select posts save_app_policies
    const ikStore = createStore();
    const ikPosts = [];
    const ikCtx = {
      store: ikStore,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/traffic/ikuai') return ikuaiState;
          if (url === '/api/wan/multiwan') return { lines: [{ logical_wan_id: 'wan', proto: 'pppoe', link_up: true }] };
          if (url === '/api/clients/list') return { clients: [] };
          return {};
        },
        post: async (url, body) => { ikPosts.push({ url, body }); return { ok: true, applied: true, saved_count: body.app_ids?.length || 1 }; },
      },
    };
    const ikView = await renderIkuaiPoliciesTab(ikCtx, false);
    const newPolBtn = dom.findAll(ikView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('+ 新建策略'))[0];
    await newPolBtn.click();
    const ikDrw = ikStore.getState().drawer.content;
    const ikC1 = dom.findAll(ikDrw, (n) => n.tagName === 'INPUT' && n.attrs?.['data-app-id'] === 'oaf:5201')[0];
    const ikC2 = dom.findAll(ikDrw, (n) => n.tagName === 'INPUT' && n.attrs?.['data-app-id'] === 'oaf:6101')[0];
    ikC1.checked = true; await ikC1.dispatch('change');
    ikC2.checked = true; await ikC2.dispatch('change');
    const createBatchBtn = dom.findAll(ikDrw, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('批量创建 (2 条策略)'))[0];
    assert.ok(createBatchBtn, 'ikuai create drawer must show 批量创建 (2 条策略)');
    await createBatchBtn.click();
    assert.equal(ikPosts.length, 1);
    assert.equal(ikPosts[0].body.action, 'save_app_policies');
    assert.deepEqual(ikPosts[0].body.app_ids, ['oaf:5201', 'oaf:6101']);
    ikView._cleanup?.();

    // 5. Carbon NPU 8-Queue EQ bar peak-relative --fill polish (exact pct text preserved, dominant 30% queue scales to 100% fill)
    const qosView = await renderTrafficView({
      store: createStore(),
      api: {
        isReplayMode: () => false,
        get: async () => ({
          enabled: true,
          profile: 'smart',
          sqm_live: {
            qos_available: true,
            queues: [
              { id: 0, flows: 5, bytes: 100 },
              { id: 1, flows: 20, bytes: 300 },
              { id: 2, flows: 10, bytes: 150 },
              { id: 3, flows: 10, bytes: 150 },
              { id: 4, flows: 10, bytes: 150 },
              { id: 5, flows: 10, bytes: 150 },
              { id: 6, flows: 0, bytes: 0 },
              { id: 7, flows: 0, bytes: 0 },
            ],
          },
        }),
      },
    }, 'qos');
    const meters = dom.findAll(qosView, (n) => n.className === 'npu-ch-meter');
    assert.equal(meters.length, 8);
    assert.equal(meters[1].style['--fill'], '100.0%', 'dominant 30% queue must scale --fill to 100.0%');
    assert.ok(dom.collectText(qosView).includes('30.0%'), 'exact 30.0% readout must be preserved');
    qosView._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('FerroOS 6.0.2 Apple 27 Liquid Glass Mandates: 1x8 ports strip, open App Store .apk dropzone + save_repos, System NTP/Syslog & zero banned jargon', async () => {
  const dom = installMiniDom();
  try {
    // The topology links to the dedicated clients view; don't duplicate its table.
    const ovStore = createStore({
      clients: [
        { mac: 'AA:BB:CC:DD:EE:01', ip: '192.168.10.21', hostname: 'iPhone', device_model: 'iPhone 18 Pro Max', vendor: 'Apple', online: true, access_type: 'wifi', mld_sta: true, signal_dbm: -46, rx_bit_s: 142000000, tx_bit_s: 12000000 },
        { mac: 'AA:BB:CC:DD:EE:02', ip: '240e:3b3:2f10:8a40:c8d2:7a9f:fe12:4b91', hostname: 'HEROICUS-MAC', vendor: 'Apple', online: true, access_type: 'wired', interface: 'lan1', rx_bit_s: 8800000, tx_bit_s: 2100000 },
      ],
    });
    const ovView = await renderOverviewView({
      store: ovStore,
      api: {
        isReplayMode: () => false,
        get: async () => ({
          board_id: 'g100s-17n3',
          home: {
            pon: { mode: 'xgpon', state: 'O5', rx_dbm: -18.4, tx_dbm: 2.3 },
            wan: { up: true, rx_bps: 120000000, tx_bps: 25000000, rtt_ms: 9 },
            npu: { flowtable_hw: 12, flowtable_total: 12, flowtable_hw_pct: 100, ct_total: 32 },
          },
          live_apps: [
            { app_id: 101, cat_id: 4, name: '视频 · 抖音', live_bps: 42000000, devices: [{ ip: '192.168.10.21', mac: 'AA:BB:CC:DD:EE:01', live_bps: 42000000 }] },
          ],
        }),
        post: async () => ({ ok: true }),
      },
    }, 'overview');
    assert.equal(dom.findAll(ovView, (n) => n.className === 'ports-strip-1x8').length, 1, 'expected 1x8 ports backplane');
    assert.equal(dom.findAll(ovView, (n) => n.className === 'port-diag-strip').length, 0, 'must remove persistent .port-diag-strip');
    assert.equal(dom.findAll(ovView, (n) => n.className === 'health-inline-strip').length, 1, 'expected inline health strip');
    assert.equal(dom.findAll(ovView, (n) => String(n.className || '').includes('ov-apps-activity-list')).length, 1, 'expected compact activity apps list');
    assert.equal(dom.findAll(ovView, (n) => String(n.className || '').includes('ov-app-meter-bar')).length, 1, 'expected slim progress bar on active app row');
    const bento = dom.findAll(ovView, (n) => String(n.className || '').includes('ov-bento'))[0];
    assert.equal(bento.children.length, 8, 'expected 8 overview cards in 5-row flagship bento');
    assert.deepEqual(
      bento.children.map((c) => dom.collectText(dom.findAll(c, (n) => n.tagName === 'H3')[0])),
      ['光路拓扑', '系统与铁核引擎', '实时流量驾驶舱', 'Wi-Fi 7 & MLO 无线概览', '快捷指挥台', '物理端口', '在线终端', '活跃应用'],
      'overview cards must follow the 5-row flagship bento order'
    );
    assert.equal(dom.findAll(ovView, (n) => String(n.className || '').includes('ov-clients-table')).length, 1, 'expected restored compact online clients table');
    const summary = dom.findAll(ovView, (n) => String(n.className || '').includes('ov-client-summary'));
    assert.equal(summary.length, 1);
    assert.match(dom.collectText(summary[0]), /在线 2 台/);
    const portStrip = dom.findAll(ovView, n => n.className === 'ports-strip-1x8')[0];
    assert.equal(portStrip.children.length, 8);
    assert.ok(!dom.collectText(portStrip).includes('USB'));
    const usb = dom.findAll(ovView, n => n.tagName === 'BUTTON' && dom.collectText(n) === 'USB 3.0')[0];
    await usb.click();
    assert.match(ovStore.getState().modal.title, /USB 3.0/);
    ovStore.closeModal();
    const firstPortBtn = dom.findAll(ovView, (n) => n.tagName === 'BUTTON' && String(n.className || '').includes('port-tile'))[0];
    await firstPortBtn.click();
    assert.equal(ovStore.getState().modal.open, true, 'clicking a physical port must open port detail modal directly');
    ovStore.closeModal();
    const ovTxt = dom.collectText(ovView);
    assert.ok(ovTxt.includes('iPhone 18 Pro Max'), 'active app tile must resolve friendly device model from clients');
    assert.equal(ovTxt.includes('延迟健康雷达') || ovTxt.includes('8 域事务护盾') || ovTxt.includes('Schema v14'), false);
    const iconsSrc = fs.readFileSync(path.join(WEB_ROOT, 'src/lib/icons.js'), 'utf8');
    const logoFnSrc = iconsSrc.slice(iconsSrc.indexOf('export function renderBrandLogoSvg'), iconsSrc.indexOf('export function renderForgeCheckSvg'));
    const idxHtml = fs.readFileSync(path.join(WEB_ROOT, 'index.html'), 'utf8');
    const wwwRootHtml = fs.readFileSync(path.join(WEB_ROOT, 'files/www-root-index.html'), 'utf8');
    for (const darkHex of ['#334155', '#1E293B', '#0F172A', '#0B1120']) {
      assert.equal(logoFnSrc.toUpperCase().includes(darkHex), false, `renderBrandLogoSvg must not contain dark logo hex ${darkHex}`);
      assert.equal(idxHtml.toUpperCase().includes(darkHex), false, `index.html must not contain dark logo hex ${darkHex}`);
      assert.equal(wwwRootHtml.toUpperCase().includes(darkHex), false, `www-root-index.html must not contain dark logo hex ${darkHex}`);
    }
    ovView._cleanup?.();

    // 2. Open App Store: .apk dropzone + custom save_repos + zero <text> monogram icons
    const storePosts = [];
    const storeState = createStore();
    const storeView = await renderAppStoreTab({
      store: storeState,
      api: {
        isReplayMode: () => false,
        get: async (url) =>
          url.includes('/api/system/packages')
            ? { ok: true, compatible: 'aarch64_cortex-a53', catalog: [], packages: [], repositories: ['https://downloads.openwrt.org/releases/25.12/packages/aarch64_cortex-a53/packages/packages.adb'] }
            : { ok: true, apps: {} },
        post: async (url, body) => {
          storePosts.push({ url, body });
          return { ok: true, results: [{ name: 'mosdns', version: '5.3.3-r1', zh_name: 'MosDNS 分流解析' }], message: '自定义软件源已保存' };
        },
      },
    }, async () => {});
    assert.ok(dom.findAll(storeView, (n) => String(n.className || '').includes('apk-dropzone')).length >= 1, 'expected .apk-dropzone');
    assert.equal(dom.findAll(storeView, (n) => n.tagName === 'TEXT').length, 0, 'store vector icons must have 0 <text> monogram fallbacks');
    const repoBtn = dom.findAll(storeView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('自定义软件源'))[0];
    assert.ok(repoBtn, 'expected 自定义软件源 button');
    await repoBtn.click();
    assert.equal(storeState.getState().modal.open, true);
    const saveRepoBtn = dom.findAll(storeState.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存软件源'))[0];
    await saveRepoBtn.click();
    assert.equal(storePosts.some((p) => p.body?.action === 'save_repos'), true);

    // 3. System General: zero "一键满速优化" button & exposes LAN NTP; Syslog lives cleanly under system/logs
    const sysApi = {
      isReplayMode: () => false,
      get: async (url) => {
        if (url === '/api/system/logs') return { lines: ['FerroOS boot ok'] };
        return {
          hostname: 'FerroOS',
          timezone: 'CST-8',
          zonename: 'Asia/Shanghai',
          ntp_enabled: true,
          ntp_server_enabled: true,
          ntp_servers: ['ntp.aliyun.com'],
          log_size_kb: 512,
          log_ip: '',
          log_port: 514,
          log_proto: 'udp',
        };
      },
      post: async () => ({ ok: true, saved: true }),
    };
    const sysView = await renderSystemView({ store: createStore(), api: sysApi }, 'general');
    const sysTxt = dom.collectText(sysView);
    assert.equal(sysTxt.includes('一键满速优化'), false, 'must remove 一键满速优化');
    assert.ok(sysTxt.includes('局域网内网 NTP 授时服务'));
    sysView._cleanup?.();

    const logsView = await renderSystemView({ store: createStore(), api: sysApi }, 'logs');
    const logsTxt = dom.collectText(logsView);
    assert.ok(logsTxt.includes('日志缓冲区与远程 Syslog 转发'), 'Syslog config must live in system/logs');
    logsView._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('NPU: live counters, transaction edges, replay, dependencies, rollback and write errors', async () => {
  const dom = installMiniDom();
  try {
    for (const mode of ['live', 'replay', 'missing', 'blocked', 'tunnels', 'disable', 'failed', 'idle']) {
      const store = createStore({ viewMode: mode === 'replay' ? 'replay' : 'live' });
      const posts = [], notices = [];
      store.toast = m => notices.push(m);
      const stats = { configuration_available: true, flow_offloading: !['blocked', 'disable'].includes(mode),
        flow_offloading_tunnels: mode !== 'tunnels', flow_offloading_xfrm: mode === 'disable',
        flow_op_available: mode === 'idle' ? null : true, zcam_ready: true, zcam_used: 24, zcam_capacity: 5120,
        bttl_active: true, bttl_hw_packets: 1234, bttl_hw_errors: 2,
        flowtable_present: true, flowtable_hw: mode === 'idle' ? 0 : 24, flowtable_total: mode === 'idle' ? 0 : 24 };
      let reads = 0;
      const api = {
        get: async url => {
          if (url !== '/api/traffic/npu') return { profile: 'smart', enabled: true };
          reads++;
          if (mode === 'missing') throw new Error('no endpoint');
          return stats;
        },
        post: async (url, body) => {
          posts.push({ url, body });
          if (mode === 'failed') throw new Error('reload failed');
          const tx = { id: 'local', phase: 'pending', pending: true, remaining_secs: 90 };
          store.setState({ txStatus: { tx } });
          return { saved: true, ...body, tx };
        },
      };
      const node = await renderTrafficView({ store, api }, 'qos');
      const control = dom.findAll(node, n => n.attrs?.['aria-label'] === 'NPU 隧道加速')[0];
      assert.ok(control, mode);
      assert.equal(reads, mode === 'replay' ? 0 : 1);
      const unavailable = ['replay', 'missing', 'blocked', 'tunnels'].includes(mode);
      assert.equal(control.disabled, unavailable);
      assert.equal(control.checked, mode === 'disable');
      const view = dom.collectText(node);
      if (mode === 'idle') {
        assert.match(view, /FLOW_OP 待确认/);
        assert.match(view, /等待转发样本/);
        assert.doesNotMatch(view, /100%/);
      } else if (!unavailable) {
        assert.match(view, /FLOW_OP 可用.*100%.*24 \/ 5120.*1,234 包.*2 错/);
      }
      const wanted = mode !== 'disable';
      control.checked = wanted;
      await control.dispatch('change');
      if (unavailable) {
        assert.deepEqual(posts, []);
        assert.equal(control.checked, false);
      } else {
        assert.deepEqual(posts, [{ url: '/api/traffic/npu', body: { flow_offloading_xfrm: wanted } }]);
        if (mode === 'failed') {
          assert.equal(control.checked, false);
          assert.equal(control.disabled, false);
          assert.match(notices.at(-1), /reload failed/);
        } else {
          assert.equal(control.checked, wanted);
          assert.equal(control.disabled, true);
          await control.dispatch('change');
          assert.equal(posts.length, 1);
          store.setState({ txStatus: { phase: 'rolled_back', rolled_back: true } });
          await new Promise(resolve => setImmediate(resolve));
          assert.equal(control.checked, !wanted);
          assert.equal(reads, 2);
        }
      }
      node._cleanup?.();
      store.setState({ txStatus: { pending: true, tx_id: 'local' } });
      store.setState({ txStatus: null });
      assert.ok(reads <= 2, 'leaving page must unsubscribe from confirmations');
    }
  } finally { dom.restore(); }
});

test('TPROXY drawer: saved dual-stack CIDRs, opt-in, precise save and strict input/replay guards', async () => {
  const dom = installMiniDom();
  try {
    for (const mode of ['active', 'mixed', 'replay', 'unsupported']) {
      const store = createStore({ viewMode: mode === 'replay' ? 'replay' : 'live' });
      const posts = [], notices = [];
      store.toast = m => notices.push(m);
      const d = { id: 'mihomo', installed: true, running: true, has_saved_config: true, config_content: 'mode: rule',
        mode: 'tproxy', tproxy_port: 7893, webui_port: 9090, enabled: true,
        ...(mode === 'unsupported' ? {} : { direct_offload: mode === 'mixed', direct_cidrs_v4: ['10.1.0.0/16'], direct_cidrs_v6: ['fd00::/8'] }) };
      const ctx = { store, viewState: {}, api: {
        get: async url => url.endsWith('app=all') ? { apps: [d] } : url.endsWith('app=mihomo') ? d : {},
        post: async (url, body) => {
          posts.push({ url, body });
          return { ok: true, running: true, ...(body.restart ? { tx: { id: 'local', phase: 'pending', remaining_secs: 90 } } : {}) };
        },
      } };
      const find = (root, label) => dom.findAll(root, n => n.attrs?.['aria-label'] === label)[0];
      const button = (root, label) => dom.findAll(root, n => n.tagName === 'BUTTON' && dom.collectText(n).trim() === label)[0];
      const host = await renderGlobalProxyView(ctx);
      await button(host, '配置与启停').click();
      const drawer = store.getState().drawer.content;
      const control = find(drawer, 'TPROXY 直连硬件旁路');
      const v4 = find(drawer, 'IPv4 直连网段'), v6 = find(drawer, 'IPv6 直连网段');
      assert.equal(control.disabled, ['replay', 'unsupported'].includes(mode));
      assert.equal(control.checked, mode === 'mixed');
      if (mode === 'unsupported') {
        await button(drawer, '保存配置').click();
        assert.equal(Object.hasOwn(posts[0].body, 'direct_offload'), false);
        continue;
      }
      assert.equal(v4.value, '10.1.0.0/16');
      assert.equal(v6.value, 'fd00::/8');
      if (mode === 'replay') {
        await button(drawer, '保存配置').click();
        assert.equal(posts.length, 0);
        continue;
      }
      if (mode === 'mixed') {
        await button(drawer, 'Mixed 本地端口').click();
        assert.ok(dom.findAll(drawer, n => n.className === 'direct-bypass')[0].hidden);
        await button(drawer, '保存配置').click();
        assert.equal(posts[0].body.direct_offload, false);
        assert.equal(Object.hasOwn(posts[0].body, 'direct_cidrs_v4'), false);
        continue;
      }
      await button(drawer, '国内直连').click();
      assert.equal(control.checked, true);
      const save = button(drawer, '保存并应用');
      for (const [field, value] of [[v4, '0.0.0.0/0'], [v4, '10.0.0.0/33'], [v4, 'fd00::/8'],
        [v4, '10.0.0.0/8\n'.repeat(4097)], [v6, '::/0'], [v6, 'fd00::::/8'], [v6, '10.0.0.0/8'], [v6, 'fd00::/129']]) {
        const old = field.value;
        field.value = value;
        await save.click();
        assert.equal(posts.length, 0);
        assert.match(notices.at(-1), /IPv[46]/);
        field.value = old;
      }
      v4.value = ' 10.1.0.0/16\n\n10.2.0.0/16\n10.1.0.0/16';
      v6.value = 'fd00::/8\nfd00:1::/48';
      await save.click();
      assert.equal(posts.length, 1);
      assert.equal(posts[0].url, '/api/system/app-config');
      const body = posts[0].body;
      assert.deepEqual([body.app, body.action, body.mode, body.direct_offload, body.restart], ['mihomo', 'save', 'tproxy', true, true]);
      assert.deepEqual(body.direct_cidrs_v4, ['10.1.0.0/16', '10.2.0.0/16']);
      assert.deepEqual(body.direct_cidrs_v6, ['fd00::/8', 'fd00:1::/48']);
      assert.equal(body.config_content, 'mode: rule');
      assert.equal(store.getState().drawer.open, false, 'pending edits must expose global confirmation');
    }
  } finally { dom.restore(); }
});

test('DNS fast cache edits are bounded, preserve managed upstream and never bypass replay/override checks', async () => {
  const dom = installMiniDom();
  try {
    const create = async (settings, replay = false) => {
      const store = createStore({ viewMode: replay ? 'replay' : 'live' });
      const posts = [], messages = [];
      store.toast = m => messages.push(m);
      const data = { optimistic_cache: false, stale_window_sec: 60, rebind_protection: true, servers: [], ...settings };
      const root = await renderServicesView({ store, api: {
        get: async () => data,
        post: async (url, body) => { posts.push({ url, body }); Object.assign(data, body); return { saved: true }; },
      } }, 'dns');
      const get = pred => dom.findAll(root, pred)[0];
      const control = () => get(n => n.attrs?.['aria-label'] === 'DNS 极速缓存');
      const form = get(n => n.tagName === 'FORM');
      const size = get(n => n.attrs?.type === 'number');
      const toggle = async () => { control().checked = !control().checked; await control().dispatch('change'); };
      return { root, control, toggle, size, submit: () => form.dispatch('submit'), posts, messages };
    };
    const managed = await create({ cachesize: '4096', noresolv: true, servers: ['127.0.0.1#1053'], managed_by: 'ipsec-gw' });
    assert.equal(managed.control().checked, false);
    await managed.toggle();
    assert.equal(managed.root._sseBusy(), true);
    await managed.submit();
    assert.deepEqual(managed.posts, [{ url: '/api/services/dns', body: { action: 'update_dns', optimistic_cache: true } }]);
    assert.equal(managed.control().checked, true);
    const off = await create({ cachesize: '2048', optimistic_cache: true });
    await off.toggle();
    await off.submit();
    assert.deepEqual(off.posts[0].body, { action: 'update_dns', optimistic_cache: false });
    const zero = await create({ cachesize: '0' });
    await zero.toggle();
    assert.equal(zero.size.value, '2000');
    await zero.toggle();
    assert.equal(zero.size.value, '0');
    await zero.toggle();
    for (const invalid of ['0', '-1', '1.5', '', '0x10', '50001', '12\nno-resolv']) {
      zero.size.value = invalid;
      await zero.submit();
      assert.equal(zero.posts.length, 0, invalid);
    }
    zero.size.value = '2000';
    await zero.submit();
    assert.deepEqual(zero.posts[0].body, { action: 'update_dns', optimistic_cache: true, cachesize: '2000' });
    const dnssec = await create({ dnssec: true, cachesize: '300' });
    dnssec.size.value = '149';
    await dnssec.submit();
    assert.match(dnssec.messages.at(-1), /DNSSEC/);
    assert.equal(dnssec.posts.length, 0);
    const protectedDns = await create({ managed_by: 'ipsec-gw', servers: ['127.0.0.1'] });
    const resolver = dom.findAll(protectedDns.root, n => n.tagName === 'LABEL' && dom.collectText(n).includes('停用运营商'))[0];
    dom.findAll(resolver, n => n.tagName === 'INPUT')[0].checked = true;
    await protectedDns.submit();
    assert.equal(protectedDns.posts.length, 0);
    assert.match(protectedDns.messages.at(-1), /确认覆盖/);
    const legacy = await create({ optimistic_cache: undefined, stale_window_sec: undefined });
    assert.equal(legacy.control().disabled, true);
    const replay = await create({ cachesize: '4096' }, true);
    assert.equal(replay.control().disabled, true);
    await replay.toggle();
    await replay.submit();
    assert.equal(replay.posts.length, 0);
  } finally { dom.restore(); }
});

test('FerroOS 6.1.1 Shadcn Alert Popup: tunnel/proxy failure popup, retry, route nav, session dedup, and recovery toast', async () => {
  const dom = installMiniDom();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1440,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  try {
    const navs = [];
    const posts = [];
    const alerts1 = [{
      id: 'ipsec-blackhole-1798310000',
      source: 'ipsec_gw',
      severity: 'error',
      state: 'degraded_bypass',
      title: 'VPS IPsec 隧道无响应（已自动旁路直连）',
      message: '检测到隧道持续发出无回包，已自动切回宽带直连保障正常上网；请检查对端 VPS 或启用 UDP 4500 封装。',
      action_label: '检查 IPsec 设置',
      action_route: '#security/ipsec-gw',
      can_retry: true,
      since_ts: 1798310000,
      tunnel_encap: 'esp',
      in_packets: 0,
      out_packets: 2584,
    }];
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'admin', csrfToken: 'tok', error: '' },
      overview: { board_id: 'g100s-17n3', home: {}, network_alerts: alerts1 },
      networkAlerts: alerts1,
    });
    store.bindHooks({
      navigate: (t) => navs.push(t),
      refreshOverview: async () => store.getState().overview,
      refreshTxStatus: async () => ({ pending: false }),
    });
    const api = {
      isReplayMode: () => false,
      get: async () => ({}),
      post: async (url, body) => { posts.push({ url, body }); return { ok: true }; },
      authStatus: async () => ({ password_empty: false }),
    };
    const root = document.createElement('div');
    const shell = mountAppShell({ rootEl: root, store, api });
    await new Promise((r) => setImmediate(r));

    const cards = dom.findAll(root, (n) => String(n.className || '').includes('net-alert-card'));
    assert.equal(cards.length, 1, 'must display active error alert popup');
    const txt = dom.collectText(cards[0]);
    assert.match(txt, /VPS IPsec 隧道无响应/);
    assert.match(txt, /已自动旁路直连/);
    assert.match(txt, /原生 ESP \(50\)/);
    assert.match(txt, /发 2,584 \/ 收 0 包/);

    // Retry button triggers IPsec restart
    const retryBtn = dom.findAll(cards[0], (n) => String(n.className || '').includes('net-alert-retry'))[0];
    await retryBtn.click();
    assert.deepEqual(posts[0], { url: '/api/security/ipsec-gw', body: { action: 'restart' } });

    // Inspect button navigates to security/ipsec-gw
    const inspectBtn = dom.findAll(cards[0], (n) => String(n.className || '').includes('net-alert-inspect'))[0];
    await inspectBtn.click();
    assert.equal(navs.at(-1), 'security/ipsec-gw');

    // Dismissing deduplicates the same alert id and exposes topbar reopen pill
    const closeBtn = dom.findAll(cards[0], (n) => String(n.className || '').includes('net-alert-close'))[0];
    await closeBtn.click();
    assert.equal(dom.findAll(root, (n) => String(n.className || '').includes('net-alert-card')).length, 0);
    assert.equal(dom.findAll(root, (n) => String(n.className || '').includes('net-alert-reopen-pill')).length, 1);

    // Re-emitting same alert id must not spam popup again
    store.setNetworkAlerts([{ ...alerts1[0], out_packets: 2600 }]);
    assert.equal(dom.findAll(root, (n) => String(n.className || '').includes('net-alert-card')).length, 0);

    // Resolved alert triggers one emerald recovery toast
    store.setNetworkAlerts([{
      id: 'ipsec-recovered-1798310120',
      source: 'ipsec_gw',
      severity: 'resolved',
      state: 'recovered',
      title: '隧道已恢复',
      message: '隧道已恢复，已自动切回加密加速',
    }]);
    assert.ok(store.getState().toasts.some((t) => t.tone === 'ok' && t.message.includes('隧道已恢复')));

    // Verify route alias #security/ipsec-gw resolves cleanly
    assert.deepEqual(parseHash('#security/ipsec-gw'), { domain: 'security', subRoute: 'ipsec-gw', hash: '#security/ipsec-gw' });
    shell.destroy();
  } finally {
    globalThis.window = prevWin;
    dom.restore();
  }
});

test('FerroOS 6.1.1 IPsec Gateway: UDP 4500 encap switch defaults ON, live badges & failover callout', async () => {
  const dom = installMiniDom();
  try {
    const posts = [];
    const store = createStore();
    const gwResp = {
      installed: true,
      enabled: true,
      tunnel_up: true,
      encap: true,
      tunnel_encap_mode: 'esp',
      sa_in_packets: 0,
      sa_out_packets: 2584,
      dataplane_blackhole: true,
      failover_active: true,
      failover_reason: '检测到原生 ESP 协议 50 黑洞，已自动切换直连',
      network_alerts: [{
        id: 'ipsec-bh-1',
        source: 'ipsec_gw',
        severity: 'error',
        state: 'degraded_bypass',
        title: 'IPsec 黑洞',
        message: '已自动旁路直连',
      }],
    };
    const ctx = {
      store,
      viewState: {},
      api: {
        isReplayMode: () => false,
        get: async (url) => (url.includes('ipsec-gw') ? gwResp : { apps: [] }),
        post: async (url, body) => { posts.push({ url, body }); Object.assign(gwResp, body); return { ok: true }; },
      },
    };
    const host = await renderGlobalProxyView(ctx, 'ipsec');
    const txt = dom.collectText(host);
    assert.ok(txt.includes('TUNNEL (ESP)'), 'must display live ESP encap badge');
    assert.ok(txt.includes('收 0 / 发 2,584 包'), 'must display SA packet counters');
    assert.equal(dom.findAll(host, (n) => String(n.className || '').includes('ipsec-failover-callout')).length, 1, 'must display blackhole failover callout');
    assert.equal(store.getState().networkAlerts.length, 1, 'must sync network_alerts into store');

    const encapSw = dom.findAll(host, (n) => n.attrs?.['aria-label'] === 'UDP 4500 封装 (encap)')[0];
    assert.ok(encapSw, 'expected UDP 4500 encap switch');
    assert.equal(encapSw.checked, true, 'encap switch must default ON');
    encapSw.checked = false;
    await encapSw.dispatch('change');
    assert.deepEqual(posts[0], { url: '/api/security/ipsec-gw', body: { action: 'save', encap: false } });
  } finally {
    dom.restore();
  }
});

test('FerroOS 6.1.1 Bespoke 16-piece SVG pack: pure SVG DOM & unique ferroos-mark gradient IDs', () => {
  const dom = installMiniDom();
  try {
    assert.equal(BESPOKE_SVG_KEYS.length, 16);
    for (const key of BESPOKE_SVG_KEYS) {
      const svg = renderBespokeSvg(key, { width: 24 });
      assert.equal(svg.tagName, 'SVG', `${key} must return an SVG element`);
      assert.ok(svg.attrs?.viewBox, `${key} must carry a viewBox`);
      assert.equal(svg.attrs?.['aria-hidden'], 'true');
    }
    const m1 = renderBespokeSvg('ferroos-mark', { width: 28, badge: true });
    const m2 = renderBespokeSvg('ferroos-mark', { width: 32, badge: true });
    const g1 = dom.findAll(m1, (n) => n.tagName === 'LINEARGRADIENT')[0]?.attrs?.id;
    const g2 = dom.findAll(m2, (n) => n.tagName === 'LINEARGRADIENT')[0]?.attrs?.id;
    assert.ok(g1 && g2 && g1 !== g2, `expected unique gradient IDs for repeated ferroos-mark (${g1} vs ${g2})`);
  } finally {
    dom.restore();
  }
});

test('FerroOS Multi-Board UI Gating: hides unavailable PON/FTTR/Wi-Fi tabs, renders dynamic ports & NPU labels, preserves G100S 100%', async () => {
  const dom = installMiniDom();
  try {
    // 1. G100S-17N3 (default / full optical + FTTR + Wi-Fi 7): 0 hidden routes!
    const g100Caps = { board_id: 'g100s-17n3', has_pon: true, has_fttr: true, has_wifi: true, npu_backend: 'zx279133', crypto_backend: 'bttl_sec' };
    assert.equal(filterDomainsForCaps(g100Caps).length, NAV_DOMAINS.length);
    assert.equal(filterSubmenusForCaps('wan', g100Caps).length, SIDEBAR_SUBMENUS.wan.length);
    assert.equal(filterSubmenusForCaps('wireless', g100Caps).length, SIDEBAR_SUBMENUS.wireless.length);
    assert.equal(defaultRouteForDomain(NAV_DOMAINS.find((d) => d.key === 'wan'), g100Caps), 'wan/multiwan');

    // 2. BPI-R4 (MT7988A: no PON, no FTTR, has Wi-Fi 7): hides wan/pon & wireless/fttr, keeps wireless domain!
    const bpiCaps = {
      board_id: 'bpi-r4', has_pon: false, has_fttr: false, has_wifi: true,
      npu_backend: 'mtk_wed', crypto_backend: 'armv8_ce', has_usb: true,
      ports: [
        { ifname: 'sfp-wan', label: 'SFP+ WAN (10G)', kind: 'sfp', max_speed_mbps: 10000 },
        { ifname: 'sfp-lan', label: 'SFP+ LAN (10G)', kind: 'sfp', max_speed_mbps: 10000 },
        { ifname: 'lan1', label: 'LAN1 (1G)', kind: 'rj45', max_speed_mbps: 1000 },
      ],
    };
    assert.equal(isSubVisibleForCaps('wan/pon', bpiCaps), false);
    assert.equal(isSubVisibleForCaps('wireless/fttr', bpiCaps), false);
    assert.equal(isSubVisibleForCaps('wireless/radios', bpiCaps), true);
    assert.equal(defaultRouteForDomain(NAV_DOMAINS.find((d) => d.key === 'wan'), bpiCaps), 'wan/multiwan');
    assert.ok(!getSearchableRoutes(bpiCaps).some((r) => r.route === 'wan/pon'));

    // 3. Wired-only F7015TV3 / x86_64: hides wireless domain completely!
    const x86Caps = {
      board_id: 'x86-64-generic', has_pon: false, has_fttr: false, has_wifi: false,
      npu_backend: 'software_flowtable', crypto_backend: 'aes_ni',
      ports: [
        { ifname: 'eth0', label: 'ETH0 (2.5G)', kind: 'rj45', max_speed_mbps: 2500 },
        { ifname: 'eth1', label: 'ETH1 (2.5G)', kind: 'rj45', max_speed_mbps: 2500 },
      ],
    };
    assert.ok(!filterDomainsForCaps(x86Caps).some((d) => d.key === 'wireless'));
    assert.equal(filterSubmenusForCaps('wireless', x86Caps).length, 0);

    // 3b. F7005MV3 (wired-only, single-WAN): hides access-auth (guest portal / PPPoE server)
    const f7005Caps = {
      board_id: 'f7005mv3', compatible: 'zte,f7005mv3', has_pon: true, has_fttr: false, has_wifi: false,
      npu_backend: 'zx279133', crypto_backend: 'bttl_sec',
    };
    assert.equal(isSubVisibleForCaps('services/access', f7005Caps), false);
    assert.equal(isSubVisibleForCaps('services/access-pppoe', f7005Caps), false);
    assert.ok(!filterSubmenusForCaps('services', f7005Caps).some((it) => it.route === 'services/access'));
    assert.ok(!getSearchableRoutes(f7005Caps).some((r) => r.route === 'services/access'));
    assert.equal(isSubVisibleForCaps('services/access', g100Caps), true);

    // 4. Overview dynamic ports & topology gating on BPI-R4 (no fake PON/FTTR/LAN5)
    const store = createStore();
    store.setState({ capabilities: bpiCaps, auth: { authenticated: true } });
    const ctx = {
      store,
      board: { board_id: 'bpi-r4', compatible: 'bananapi,bpi-r4', model: 'Banana Pi BPI-R4', capabilities: bpiCaps },
      viewState: {},
      api: {
        isReplayMode: () => false,
        get: async () => ({
          board_id: 'bpi-r4',
          capabilities: bpiCaps,
          home: {
            device: { model: 'Banana Pi BPI-R4', uptime_sec: 1200 },
            wan: { ifname: 'sfp-wan', up: true, default_route: true, rx_bps: 1000000, tx_bps: 500000 },
            ports: [
              { name: 'sfp-wan', up: true, speed: 10000 },
              { name: 'sfp-lan', up: true, speed: 10000 },
              { name: 'lan1', up: false, speed: 0 },
            ],
            clients: { online: 2, wired: 1, wireless: 1, list: [] },
          },
        }),
      },
    };
    const host = await renderOverviewView(ctx, 'overview');
    const tiles = dom.findAll(host, (n) => String(n.className || '').includes('port-tile'));
    assert.equal(tiles.length, 3, 'BPI-R4 must render exactly its 3 dynamic physical ports');
    const txt = dom.collectText(host);
    assert.ok(txt.includes('网络拓扑'), 'non-PON board must show 网络拓扑 instead of 光路拓扑');
    assert.ok(txt.includes('SFP+ WAN') && !txt.includes('LAN5'), 'must render SFP+ WAN without fake G100 LAN5');

    // 5. NPU panel adapts labels for mtk_wed / software_flowtable while preserving G100S ZCAM/BTTL SEC
    const npuBpi = createNpuPanel(ctx, { npu_backend: 'mtk_wed', crypto_backend: 'armv8_ce', mtk_wed: { ppe_bind_entries: 42, wed_enabled: true } }, true);
    const npuBpiTxt = dom.collectText(npuBpi);
    assert.ok(npuBpiTxt.includes('MTK PPE / WED') && npuBpiTxt.includes('ARMv8-CE 硬解') && npuBpiTxt.includes('42 条'));
    const npuX86 = createNpuPanel({ ...ctx, board: { capabilities: x86Caps } }, { npu_backend: 'software_flowtable', crypto_backend: 'aes_ni', flowtable_sw: 18, flowtable_total: 20 }, true);
    const npuX86Txt = dom.collectText(npuX86);
    assert.ok(npuX86Txt.includes('Linux 流表卸载') && npuX86Txt.includes('AES-NI 硬解'));
  } finally {
    dom.restore();
  }
});

test('blackbox: frozen JSON status, directions, nulls, and SSE completion without polling', async () => {
  const dom = installMiniDom();
  try {
    const { captureState, summarizeWindowHealth, telemetryRows, renderView } =
      await import('../../package/zte/ferro-web/src/views/lab/index.js');
    const freeze = { freeze_id: 4, active: true, sealed: false, post_trigger_count: 1,
      post_trigger_target: 60, trigger_seq: 50, pre_trigger_count: 50, final_ready: false };
    const f = { seq: 50, ts_sec: 100, uptime_ms: 100000, frame_version: 1, detail: {
      interval_ms: 1000, cpu: [{ core: 0, busy_pct: 5.5, softirq_pct: 1.0 }],
      interfaces: [{ slot: 1, kind: 'ppp', rx_kbps: 1000, tx_kbps: 20, primary: true },
        { slot: 2, kind: 'mld', rx_kbps: 20, tx_kbps: 1000 }],
      mlo_links: [{ link_id: 1, band_index: 1, members: 1, direct_reasons: { ps: 1 } }],
    } };
    const final = { ...freeze, active: false, sealed: true, post_trigger_count: 60, final_ready: true };
    assert.equal(captureState(freeze).final, false);
    assert.equal(captureState(final).final, true);
    assert.equal(captureState({ sealed: true, post_trigger_count: 1 }).final, false);
    assert.equal(summarizeWindowHealth([f]).peakText, '--');
    assert.match(summarizeWindowHealth([f]).errText, /— RED/);
    assert.match(summarizeWindowHealth([{ ppu_red_drop_delta: 0 }]).errText, /0 RED/);
    assert.equal(telemetryRows(f).filter(([, text]) => text === '↓ 1.00 Mbps · ↑ 0.02 Mbps').length, 2);
    const store = createStore();
    let calls = 0;
    const ctx = { store, api: { get: async () => {
      calls++;
      return { source: 'freeze', freeze: calls === 1 ? freeze : final, frames: [f] };
    } } };
    const view = await renderView(ctx, 'blackbox');
    assert.match(dom.collectText(view), /下载即时 JSON/);
    assert.match(dom.collectText(view), /CPU0/);
    store.setState({ recentEvents: [{ freeze: { ...freeze, post_trigger_count: 5 } }] });
    await new Promise((r) => setImmediate(r));
    assert.equal(calls, 1);
    assert.match(dom.collectText(view), /5\/60/);
    store.setState({ recentEvents: [{ freeze: final }] });
    await new Promise((r) => setImmediate(r));
    assert.equal(calls, 2);
    assert.match(dom.collectText(view), /下载完整 JSON/);
    view._cleanup();

    // Regression: idle ring (freeze_id === 0) must evaluate postC without ReferenceError.
    const idleCtx = { store: createStore(), api: { get: async () => ({
      source: 'ring',
      freeze: { freeze_id: 0, active: false, sealed: false, pre_trigger_count: 0, post_trigger_count: 0 },
      frames: [f],
    }) } };
    const idleView = await renderView(idleCtx, 'blackbox');
    assert.match(dom.collectText(idleView), /捕获当前现场/);
    assert.doesNotMatch(dom.collectText(idleView), /postC is not defined/);
    assert.match(dom.collectText(idleView), /CPU0/);
    idleView._cleanup();
  } finally { dom.restore(); }
});

test('dom.js morphNode & patchChildren preserve node identity, delegated handlers, details open, focused controls, and keyed order', async () => {
  const dom = installMiniDom();
  try {
    const { h, onEvent, morphNode, patchChildren, isSubtreeEqual } =
      await import('../../package/zte/ferro-web/src/lib/dom.js');

    const host = h('div', { class: 'wrap' });
    let clicks = [];
    const buildTree = (label, count, rows) => [
      h('section', { 'data-key': 'hero', class: 'card' },
        h('span', { class: 'val' }, `${label}:${count}`),
        h('button', { type: 'button', onClick: () => clicks.push(`${label}:${count}`) }, '触发'),
        h('details', { 'data-key': 'det' }, h('summary', null, '高级'), h('div', null, `内容 ${count}`)),
        h('input', { type: 'text', value: `init-${count}` }),
        h('select', null,
          h('option', { value: 'a', selected: count % 2 === 1 }, 'A'),
          h('option', { value: 'b', selected: count % 2 === 0 }, 'B'))),
      h('ul', { 'data-key': 'list' }, ...rows.map((r) => h('li', { 'data-key': r.id }, `${r.id}=${r.v}`))),
    ];

    patchChildren(host, buildTree('v1', 1, [{ id: 'r1', v: 'one' }, { id: 'r2', v: 'two' }]));
    const sec0 = host.children[0];
    const val0 = sec0.children[0];
    const btn0 = sec0.children[1];
    const det0 = sec0.children[2];
    const inp0 = sec0.children[3];
    const sel0 = sec0.children[4];
    const ul0 = host.children[1];
    const liR1 = ul0.children[0];
    const liR2 = ul0.children[1];

    // User opens <details>, focuses & types into <input>, and triggers first delegated handler
    det0.setAttribute('open', '');
    det0.open = true;
    inp0.value = 'user-typing';
    globalThis.document.activeElement = inp0;
    await btn0.click();
    assert.deepEqual(clicks, ['v1:1']);

    // Second patch: update text, swap delegated handler, reorder keyed <li>, attempt to overwrite focused <input>
    patchChildren(host, buildTree('v2', 2, [{ id: 'r2', v: 'TWO' }, { id: 'r1', v: 'ONE' }]));

    // Node identity preserved everywhere
    assert.equal(host.children[0], sec0, 'section DOM identity preserved');
    assert.equal(sec0.children[0], val0, 'span DOM identity preserved');
    assert.equal(sec0.children[1], btn0, 'button DOM identity preserved');
    assert.equal(sec0.children[2], det0, 'details DOM identity preserved');
    assert.equal(sec0.children[3], inp0, 'focused input DOM identity preserved');
    assert.equal(sec0.children[4], sel0, 'select DOM identity preserved');
    assert.equal(host.children[1], ul0, 'ul DOM identity preserved');

    // Text patched in-place & delegated handler updated without duplicate firing
    assert.equal(dom.collectText(val0).trim(), 'v2:2');
    assert.equal(btn0.listeners.click.length, 1, 'single delegating proxy listener prevents accumulation');
    await btn0.click();
    assert.deepEqual(clicks, ['v1:1', 'v2:2'], 'morphed button executes latest closure');

    // <details open> and focused <input> value preserved
    assert.equal(det0.getAttribute('open'), '', '<details open> preserved across morph');
    assert.equal(inp0.value, 'user-typing', 'focused input value preserved across morph');
    assert.equal(sel0.value, 'b', 'unfocused select synced to latest value');

    // Keyed reordering reused exact <li> DOM nodes in new order
    assert.equal(ul0.children[0], liR2, 'keyed r2 reused and moved to index 0');
    assert.equal(ul0.children[1], liR1, 'keyed r1 reused and moved to index 1');
    assert.equal(dom.collectText(liR2).trim(), 'r2=TWO');
    assert.equal(dom.collectText(liR1).trim(), 'r1=ONE');

    // Focus blur allows subsequent morph to sync <input> value and verifies onEvent + isSubtreeEqual
    globalThis.document.activeElement = null;
    patchChildren(host, buildTree('v3', 3, [{ id: 'r2', v: 'TWO' }, { id: 'r1', v: 'ONE' }]));
    assert.equal(inp0.value, 'init-3', 'unfocused input syncs to latest value');
    let extraCount = 0;
    const rawBtn = h('button', { type: 'button' }, 'x');
    onEvent(rawBtn, 'click', () => { extraCount += 1; });
    const nextBtn = h('button', { type: 'button' }, 'x');
    onEvent(nextBtn, 'click', () => { extraCount += 10; });
    assert.equal(isSubtreeEqual(rawBtn, nextBtn), true);
    morphNode(rawBtn, nextBtn);
    await rawBtn.click();
    assert.equal(extraCount, 10, 'onEvent handler rebinds cleanly across morphNode');
  } finally {
    dom.restore();
  }
});

test('radios.js: SSE morphs in-place, atomic 2.4G save_band (EHT20->EHT40) skips /ssids, attaches ssid_patch when needed, gates Wi-Fi 6 EHT*, and recovers on transient errors', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  try {
    const { renderRadiosTab } = await import('../../package/zte/ferro-web/src/views/wireless/radios.js');

    const makeRadiosPayload = (overrides = {}) => ({
      wifi_mlo_supported: true,
      wifi7_live: { mlo: { supported: true, enabled: false, active: false, state: 'off', can_enable: true } },
      mru_live: { supported: true, enabled: false },
      radios: [
        { name: 'radio0', band: '2g', disabled: false, ap_enabled: true, channel: '6', active_channel: 6, htmode: 'EHT20', active_width_mhz: 20, txpower: 'auto', country: 'CN' },
        { name: 'radio1', band: '5g', disabled: false, ap_enabled: true, channel: '36', active_channel: 36, htmode: 'EHT160', active_width_mhz: 160, txpower: 'auto', country: 'CN' },
      ],
      ...overrides,
    });
    const makeSsidsPayload = () => ({
      ssids: [
        { name: 'default_radio0', uci_section: 'default_radio0', device: 'radio0', band: '2g', ssid: 'Ferro-2G', encryption: 'sae-mixed', has_key: true, hidden: false, isolate: false, network: 'lan', disabled: false },
        { name: 'default_radio1', uci_section: 'default_radio1', device: 'radio1', band: '5g', ssid: 'Ferro-5G', encryption: 'sae-mixed', has_key: true, hidden: false, isolate: false, network: 'lan', disabled: false },
      ],
    });

    let radiosData = makeRadiosPayload();
    let ssidsData = makeSsidsPayload();
    let failNextRadiosGet = false;
    let failNextPost = false;
    const posts = [];
    const topics = new Map();
    const store = createStore();
    const ctx = {
      store,
      sse: {
        onTopic(name, fn) {
          topics.set(name, fn);
          return () => topics.delete(name);
        },
      },
      api: {
        isReplayMode: () => false,
        primeCache() {},
        async get(url) {
          if (url === '/api/wireless/radios') {
            if (failNextRadiosGet) {
              failNextRadiosGet = false;
              throw new Error('503 hostapd restarting');
            }
            return radiosData;
          }
          if (url === '/api/wireless/ssids') return ssidsData;
          if (url === '/api/wireless/roaming') return { enabled: true, ieee80211r: false };
          return {};
        },
        async post(url, body) {
          posts.push({ url, body });
          if (failNextPost) {
            failNextPost = false;
            throw new Error('simulated radio save failure');
          }
          if (url === '/api/wireless/radios' && body.action === 'save_band' && body.name === 'radio0') {
            radiosData = makeRadiosPayload({
              radios: [
                { ...radiosData.radios[0], htmode: body.htmode, channel: body.channel, disabled: body.disabled, active_width_mhz: /40/.test(body.htmode) ? 40 : 20 },
                radiosData.radios[1],
              ],
            });
            if (body.ssid_patch) {
              ssidsData = {
                ssids: [
                  { ...ssidsData.ssids[0], ssid: body.ssid_patch.ssid, encryption: body.ssid_patch.encryption, disabled: body.ssid_patch.disabled },
                  ssidsData.ssids[1],
                ],
              };
            }
          }
          return { ok: true };
        },
      },
    };

    const view = await renderRadiosTab(ctx);
    view.isConnected = true;

    const getCard2g = () => dom.findAll(view, (n) => n.getAttribute?.('data-key') === 'band-2g')[0];
    const card2gInitial = getCard2g();
    assert.ok(card2gInitial, '2.4G band card rendered');
    const form2gInitial = dom.findAll(card2gInitial, (n) => n.tagName === 'FORM')[0];
    const getHt2Select = () => dom.findAll(card2gInitial, (n) => n.tagName === 'SELECT' && n.options.some((o) => o.value === 'EHT40'))[0];
    const getSave2gBtn = () => dom.findAll(card2gInitial, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存 2.4G 设置'))[0];
    const ht2Sel0 = getHt2Select();
    assert.equal(ht2Sel0.value, 'EHT20');

    // 1. SSE radios.delta morphs in-place preserving exact card/form/select DOM node identity
    radiosData = makeRadiosPayload({
      radios: [
        { ...radiosData.radios[0], active_channel: 11, channel: '11' },
        radiosData.radios[1],
      ],
    });
    topics.get('radios.delta')?.(radiosData);
    await ft.flushMicrotasks(12);
    assert.equal(getCard2g(), card2gInitial, 'SSE radios.delta must preserve 2.4G card DOM identity');
    assert.equal(dom.findAll(card2gInitial, (n) => n.tagName === 'FORM')[0], form2gInitial, 'SSE radios.delta must preserve form DOM identity');
    assert.equal(getHt2Select(), ht2Sel0, 'SSE radios.delta must preserve htmode select DOM identity');
    assert.match(dom.collectText(card2gInitial), /CH 11/, 'SSE radios.delta updates live telemetry text in-place');

    // 2. Switch 2.4G EHT20 -> EHT40: shows bandwidth-hold hint (without raw noscan=1 jargon), marks localDirty, sends ONE atomic save_band with NO /ssids POST
    ht2Sel0.value = 'EHT40';
    await ht2Sel0.dispatch('change');
    await form2gInitial.dispatch('change');
    assert.match(dom.collectText(card2gInitial), /已开启频宽保持/, '2.4G 40 MHz must show bandwidth-hold hint');
    assert.doesNotMatch(dom.collectText(card2gInitial), /noscan=1/, '2.4G 40 MHz hint must not leak raw UCI noscan=1');
    assert.equal(view._sseBusy(), true, 'htmode edit marks form dirty so SSE cannot clobber it');

    // Trigger post-save transient silent GET failure to verify form stays intact + warning banner shown
    failNextRadiosGet = true;
    await form2gInitial.dispatch('submit');
    await ft.flushMicrotasks(12);
    assert.equal(posts.length, 1, 'must send exactly ONE atomic POST for pure RF width change');
    assert.equal(posts[0].url, '/api/wireless/radios');
    assert.equal(posts[0].body.action, 'save_band');
    assert.equal(posts[0].body.name, 'radio0');
    assert.equal(posts[0].body.htmode, 'EHT40');
    assert.equal(posts[0].body.ssid_patch, undefined, 'must omit ssid_patch when SSID/encryption/password/enabled unchanged');
    assert.equal(getSave2gBtn().disabled, false, 'save button restored after submit');
    assert.equal(getSave2gBtn().textContent, '保存 2.4G 设置');

    await ft.advanceBy(1600);
    await ft.flushMicrotasks(12);
    assert.equal(getCard2g(), card2gInitial, 'transient silent GET error must NOT wipe rendered 2.4G form');
    assert.match(dom.collectText(view), /无线配置正在重启同步中/, 'transient silent GET error renders non-destructive banner');
    // Automatic retry after 2500ms succeeds and clears banner
    await ft.advanceBy(2600);
    await ft.flushMicrotasks(12);
    assert.doesNotMatch(dom.collectText(view), /无线配置正在重启同步中/, 'silent retry clears transient banner');

    // 3. Changing SSID or toggling radio switch attaches ssid_patch in ONE atomic save_band (still 0 /ssids POSTs)
    const ssid2In = dom.findAll(card2gInitial, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'text')[0];
    const enSw2 = dom.findAll(card2gInitial, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'checkbox')[0];
    enSw2.checked = false;
    await enSw2.dispatch('change');
    assert.equal(view._sseBusy(), true, 'enSw change marks localDirty');
    enSw2.checked = true;
    ssid2In.value = 'Ferro-2G-40M';
    await form2gInitial.dispatch('input');
    await form2gInitial.dispatch('submit');
    await ft.flushMicrotasks(12);
    assert.equal(posts.length, 2, 'SSID + RF update still uses ONE atomic POST');
    assert.equal(posts[1].url, '/api/wireless/radios');
    assert.equal(posts[1].body.action, 'save_band');
    assert.equal(posts[1].body.ssid_patch?.action, 'save');
    assert.equal(posts[1].body.ssid_patch?.ssid, 'Ferro-2G-40M');
    assert.equal(posts[1].body.ssid_patch?.uci_section, 'default_radio0');
    assert.equal(posts.filter((p) => p.url === '/api/wireless/ssids').length, 0, 'zero separate /api/wireless/ssids POSTs');

    // 4. Failed POST restores save button cleanly in finally
    failNextPost = true;
    await form2gInitial.dispatch('submit');
    await ft.flushMicrotasks(12);
    assert.equal(getSave2gBtn().disabled, false, 'failed POST restores save button enabled');
    assert.equal(getSave2gBtn().textContent, '保存 2.4G 设置', 'failed POST restores save button label');
    view._cleanup?.();

    // 5. Wi-Fi 6 board (wifi_mlo_supported: false) gates EHT* htmode options
    radiosData = makeRadiosPayload({
      wifi_mlo_supported: false,
      wifi7_live: { mlo: { supported: false, enabled: false, active: false, state: 'unsupported', can_enable: false } },
      radios: [
        { name: 'radio0', band: '2g', disabled: false, ap_enabled: true, channel: '6', active_channel: 6, htmode: 'HE40', active_width_mhz: 40, txpower: 'auto', country: 'CN' },
        { name: 'radio1', band: '5g', disabled: false, ap_enabled: true, channel: '36', active_channel: 36, htmode: 'HE160', active_width_mhz: 160, txpower: 'auto', country: 'CN' },
      ],
    });
    const wf6View = await renderRadiosTab(ctx);
    const wf6Sels = dom.findAll(wf6View, (n) => n.tagName === 'SELECT');
    const allOptVals = wf6Sels.flatMap((s) => s.options.map((o) => o.value));
    assert.equal(allOptVals.some((v) => v.startsWith('EHT')), false, 'Wi-Fi 6 board must hide EHT* htmode options');
    assert.ok(allOptVals.includes('HE40') && allOptVals.includes('HE160'), 'Wi-Fi 6 board keeps HE40/HE160 options');
    wf6View._cleanup?.();
  } finally {
    ft.restore();
    dom.restore();
  }
});

test('review #1932 regressions: svgEl style objects, focused checkbox/radio morph sync, history.js live trend hover, and radios.js enSw/empty-SSID isolation', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  try {
    const { h, svgEl, morphNode } = await import('../../package/zte/ferro-web/src/lib/dom.js');
    const { renderHistoryTab } = await import('../../package/zte/ferro-web/src/views/traffic/history.js');
    const { renderRadiosTab } = await import('../../package/zte/ferro-web/src/views/wireless/radios.js');

    // [P2-3] svgEl handles style objects without "[object Object]" and morphs CSS custom properties cleanly
    const svgA = svgEl('svg', { viewBox: '0 0 18 18', style: { '--fo-alert': 'var(--danger)', opacity: '0.9' } });
    assert.equal(svgA.getAttribute('style'), undefined, 'svgEl must not stringify style object into attrs.style');
    assert.equal(svgA.style['--fo-alert'], 'var(--danger)');
    assert.equal(svgA.style.opacity, '0.9');
    const svgB = svgEl('svg', { viewBox: '0 0 18 18', style: { '--fo-alert': 'var(--warn)' } });
    morphNode(svgA, svgB);
    assert.equal(svgA.style['--fo-alert'], 'var(--warn)', 'morphNode updates SVG CSS custom property');
    assert.equal(svgA.style.opacity, undefined, 'morphNode removes stale SVG style key');

    // [P2-4] Focused checkbox/radio still syncs authoritative checked state during morphNode
    const chk = h('input', { type: 'checkbox', checked: true });
    const rad = h('input', { type: 'radio', checked: true });
    globalThis.document.activeElement = chk;
    morphNode(chk, h('input', { type: 'checkbox', checked: false }));
    assert.equal(chk.checked, false, 'focused checkbox must sync reverted checked=false');
    globalThis.document.activeElement = rad;
    morphNode(rad, h('input', { type: 'radio', checked: false }));
    assert.equal(rad.checked, false, 'focused radio must sync reverted checked=false');
    globalThis.document.activeElement = null;

    // [P1-1] history.js renderChart hover/touch closures update across range switch (24h -> 7d)
    const histStore = createStore();
    const histCtx = {
      store: histStore,
      api: {
        isReplayMode: () => false,
        async get(url) {
          if (url.includes('range=7d')) {
            return {
              range: '7d',
              summary: { total_rx_bytes: 4096, total_tx_bytes: 2048 },
              series: [
                { label: '7D-Day1', rx_bytes: 1024, tx_bytes: 512 },
                { label: '7D-Day2', rx_bytes: 1024, tx_bytes: 512 },
                { label: '7D-Day3', rx_bytes: 1024, tx_bytes: 512 },
                { label: '7D-Day4', rx_bytes: 1024, tx_bytes: 512 },
              ],
              clients: [],
              interfaces: [],
            };
          }
          return {
            range: '24h',
            summary: { total_rx_bytes: 2048, total_tx_bytes: 1024 },
            series: [
              { label: '24H-00', rx_bytes: 1024, tx_bytes: 512 },
              { label: '24H-12', rx_bytes: 1024, tx_bytes: 512 },
            ],
            clients: [],
            interfaces: [],
          };
        },
      },
    };
    const histView = await renderHistoryTab(histCtx, () => {}, false);
    const plotWrap0 = dom.findAll(histView, (n) => n.className === 'hist-plot-wrap')[0];
    const svg0 = dom.findAll(plotWrap0, (n) => n.tagName === 'SVG')[0];
    const readout0 = dom.findAll(histView, (n) => String(n.className || '').includes('hist-readout'))[0];
    const band0 = dom.findAll(svg0, (n) => n.getAttribute?.('data-key') === 'hist-hover-band')[0];
    svg0.getBoundingClientRect = () => ({ left: 0, width: 400 });

    // Hover on 24h (75% across -> bucket index 1 = 24H-12)
    await plotWrap0.dispatch('mousemove', { clientX: 300 });
    assert.match(dom.collectText(readout0), /24H-12/);
    assert.equal(band0.getAttribute('x'), '360.0');

    // Switch range to 7d (4 buckets -> slotW = 180)
    const tab7d = dom.findAll(histView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('7 天'))[0];
    await tab7d.click();
    await ft.flushMicrotasks(12);
    assert.equal(dom.findAll(histView, (n) => n.className === 'hist-plot-wrap')[0], plotWrap0, 'plotWrap preserved across range switch');
    assert.equal(plotWrap0.listeners.mousemove.length, 1, 'single delegating mousemove listener');

    // Hover at 75% across on 7d -> bucket index 3 = 7D-Day4 (x = 3 * 180 = 540.0)
    await plotWrap0.dispatch('mousemove', { clientX: 350 });
    assert.match(dom.collectText(readout0), /7D-Day4/, 'morphed trend chart must display latest 7d bucket, not stale 24h closure');
    assert.equal(band0.getAttribute('x'), '540.0');
    await plotWrap0.dispatch('mouseleave');
    assert.equal(band0.style.display, 'none');
    assert.match(dom.collectText(readout0), /7 天 合计/);
    histView._cleanup?.();

    // [P1-2] radios.js enSw radio isolation (no silent pSsid re-enable / permanent disable) + empty SSID guard
    const radioPosts = [];
    const rStore = createStore();
    let rState = {
      wifi_mlo_supported: true,
      wifi7_live: { mlo: { supported: true, enabled: false, active: false, state: 'off', can_enable: true } },
      radios: [
        { name: 'radio0', band: '2g', disabled: false, ap_enabled: true, channel: '6', active_channel: 6, htmode: 'EHT20', active_width_mhz: 20, txpower: 'auto', country: 'CN' },
      ],
    };
    let sState = {
      ssids: [
        { name: 'default_radio0', uci_section: 'default_radio0', device: 'radio0', band: '2g', ssid: 'GuestHost-2G', encryption: 'sae-mixed', has_key: true, hidden: false, isolate: false, network: 'lan', disabled: true },
      ],
    };
    const rCtx = {
      store: rStore,
      api: {
        isReplayMode: () => false,
        async get(url) {
          if (url === '/api/wireless/radios') return rState;
          if (url === '/api/wireless/ssids') return sState;
          return {};
        },
        async post(url, body) { radioPosts.push({ url, body }); return { ok: true }; },
      },
    };
    const rView = await renderRadiosTab(rCtx);
    const card2g = dom.findAll(rView, (n) => n.getAttribute?.('data-key') === 'band-2g')[0];
    const form2g = dom.findAll(card2g, (n) => n.tagName === 'FORM')[0];
    const ht2 = dom.findAll(card2g, (n) => n.tagName === 'SELECT' && n.options.some((o) => o.value === 'EHT40'))[0];
    const en2 = dom.findAll(card2g, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'checkbox')[0];
    const ssid2 = dom.findAll(card2g, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'text')[0];

    // Case A: Radio ON + disabled pSsid + RF-only EHT20->EHT40 must NOT emit ssid_patch or silently re-enable pSsid
    ht2.value = 'EHT40';
    await form2g.dispatch('submit');
    await ft.flushMicrotasks(12);
    assert.equal(radioPosts.length, 1);
    assert.equal(radioPosts[0].body.action, 'save_band');
    assert.equal(radioPosts[0].body.htmode, 'EHT40');
    assert.equal(radioPosts[0].body.ssid_patch, undefined, 'RF-only save must not silently re-enable disabled pSsid');

    // Case B: Toggling radio enSw OFF must NOT attach ssid_patch forcing pSsid.disabled = true
    en2.checked = false;
    await form2g.dispatch('submit');
    await ft.flushMicrotasks(12);
    assert.equal(radioPosts.length, 2);
    assert.equal(radioPosts[1].body.disabled, true);
    assert.equal(radioPosts[1].body.ssid_patch, undefined, 'toggling radio off must not write ssid_patch.disabled=true');

    // Case C: Clearing SSID on an existing pSsid rejects with toast instead of silently dropping edits
    en2.checked = true;
    ssid2.value = '   ';
    await form2g.dispatch('submit');
    await ft.flushMicrotasks(12);
    assert.equal(radioPosts.length, 2, 'empty SSID on existing pSsid must block POST');
    assert.ok(rStore.getState().toasts.some((t) => t.message.includes('无线名称不能为空')));
    rView._cleanup?.();

    // Case D: Radio OFF + disabled pSsid -> toggling enSw ON cleanly revives both radio and pSsid
    rState = {
      ...rState,
      radios: [{ ...rState.radios[0], disabled: true, ap_enabled: false }],
    };
    const rView2 = await renderRadiosTab(rCtx);
    const card2g2 = dom.findAll(rView2, (n) => n.getAttribute?.('data-key') === 'band-2g')[0];
    const form2g2 = dom.findAll(card2g2, (n) => n.tagName === 'FORM')[0];
    const en2b = dom.findAll(card2g2, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'checkbox')[0];
    en2b.checked = true;
    await form2g2.dispatch('submit');
    await ft.flushMicrotasks(12);
    assert.equal(radioPosts.length, 3);
    assert.equal(radioPosts[2].body.disabled, false);
    assert.equal(radioPosts[2].body.ssid_patch?.disabled, false, 're-enabling radio from off cleanly revives disabled pSsid');
    rView2._cleanup?.();
  } finally {
    ft.restore();
    dom.restore();
  }
});

test('security/npu-proxy: 3rd zero-CPU plan card, ferro-npu:// import, carrier switch, Clash split-brain & Mihomo coexistence', async () => {
  const dom = installMiniDom();
  try {
    const parsed = parseHash('#security/npu-proxy');
    assert.equal(parsed.domain, 'security');
    assert.equal(parsed.subRoute, 'npu-proxy');

    const store = createStore();
    const posts = [];
    const npuState = {
      enabled: true,
      tunnel_up: true,
      name: 'SG-ZeroCPU',
      carrier: 'fou',
      dev_name: 'npu0',
      server_v4: '203.0.113.55',
      server_v6: '2001:db8:cafe::1',
      udp_port: 51820,
      ctrl_port: 51821,
      tunnel_v4: '10.251.0.2/30',
      fwmark: '0x0300',
      route_mode: 'split',
      clash_split_brain: true,
      clash_vps_group: 'NPU-VPS',
      clash_vps_domains: 42,
      clash_airport_domains: 12,
      zcam_ready: true,
      hw_flows: 128,
      hw_bytes: 2 * 1024 * 1024 * 1024,
      routed_packets: 987654,
      heartbeat_rtt_ms: 28,
      has_psk: true,
      failover_active: false,
      tproxy_coexist: true,
      network_alerts: [],
    };
    const api = {
      isReplayMode: () => false,
      get: async (url) => {
        if (url === '/api/security/npu-proxy') return { ...npuState };
        if (url === '/api/security/ipsec-gw') return { installed: true, enabled: false, tunnel_up: false, route_mode: 'split' };
        if (url === '/api/system/app-config?app=all') {
          return {
            ok: true,
            apps: [
              { id: 'mihomo', zh_name: 'Mihomo', installed: true, running: true, enabled: true, mode: 'tproxy', tproxy_port: 7893 },
            ],
          };
        }
        return {};
      },
      post: async (url, body) => {
        posts.push({ url, body });
        if (body.action === 'save') {
          if (body.carrier) npuState.carrier = body.carrier;
          if (typeof body.clash_split_brain === 'boolean') npuState.clash_split_brain = body.clash_split_brain;
        }
        return { ok: true, ...npuState, message: 'ok' };
      },
    };
    const ctx = { api, store, viewState: {}, board: { board_id: 'g100s-17n3' } };

    const host = await renderGlobalProxyView(ctx, 'npu');
    const txt = dom.collectText(host);

    // 1. 3-column plan chooser with NPU zero-CPU card active
    const planBtns = dom.findAll(host, (n) => String(n.className || '').includes('sec-plan-btn'));
    assert.equal(planBtns.length, 3, 'global proxy chooser must render 3 plan cards');
    assert.ok(dom.collectText(planBtns[0]).includes('NPU 硬件隧道 · 零 CPU'));
    assert.equal(planBtns[0].attrs?.['aria-pressed'], 'true');

    // 2. Live ZCAM HW flow/byte telemetry, Clash split-brain counts, and Mihomo coexistence badge
    assert.ok(txt.includes('128 条流'), `must show ZCAM hw_flows: ${txt}`);
    assert.ok(txt.includes('2.00 GiB'), `must show ZCAM hw_bytes: ${txt}`);
    assert.ok(txt.includes('VPS 42 域名'), `must show Clash VPS domain count: ${txt}`);
    assert.ok(txt.includes('机场共存 12 域名'), `must show Clash airport coexistence count: ${txt}`);
    assert.ok(txt.includes('与 Mihomo 零冲突共存'), `must display Mihomo coexistence badge: ${txt}`);
    assert.ok(txt.includes('28 ms'), `must display heartbeat RTT: ${txt}`);

    // 3. ferro-npu:// URI import rejects invalid prefix without POST, then imports valid URI
    const uriInput = dom.findAll(host, (n) => n.attrs?.['aria-label'] === 'ferro-npu 导入链接')[0];
    const importBtn = dom.findAll(host, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '一键导入')[0];
    assert.ok(uriInput && importBtn, 'URI input and import button must exist');
    uriInput.value = 'https://not-npu.example/';
    await importBtn.click();
    assert.equal(posts.length, 0, 'invalid URI scheme must not issue POST');

    uriInput.value = 'ferro-npu://eyJ2IjoxLCJjYXJyaWVyIjoiZm91In0';
    await importBtn.click();
    assert.equal(posts.length, 1);
    assert.deepEqual(posts[0], {
      url: '/api/security/npu-proxy',
      body: { action: 'import_uri', uri: 'ferro-npu://eyJ2IjoxLCJjYXJyaWVyIjoiZm91In0' },
    });

    // 4. Carrier selector change saves new carrier (`ip6tnl`) and reverts UI value on POST error
    const carrierSel = dom.findAll(host, (n) => n.attrs?.['aria-label'] === '切换隧道载体')[0];
    assert.ok(carrierSel, 'carrier selector must exist');
    carrierSel.value = 'ip6tnl';
    await carrierSel.dispatch('change');
    assert.deepEqual(posts.at(-1), {
      url: '/api/security/npu-proxy',
      body: { action: 'save', carrier: 'ip6tnl' },
    });

    const origPost = api.post;
    api.post = async () => { throw new Error('missing server_v6'); };
    const carrierSelAfter = dom.findAll(host, (n) => n.attrs?.['aria-label'] === '切换隧道载体')[0];
    assert.equal(carrierSelAfter.value, 'ip6tnl');
    carrierSelAfter.value = 'gue';
    await carrierSelAfter.dispatch('change');
    assert.equal(carrierSelAfter.value, 'ip6tnl', 'carrier select must revert to previous value on POST failure');
    api.post = origPost;

    // 5. Clash Split-Brain switch toggles `clash_split_brain`
    const splitChk = dom.findAll(host, (n) => n.attrs?.['aria-label'] === 'Clash 大脑分流开关')[0];
    assert.ok(splitChk, 'Clash split-brain switch must exist');
    assert.equal(splitChk.checked, true);
    splitChk.checked = false;
    await splitChk.dispatch('change');
    assert.deepEqual(posts.at(-1), {
      url: '/api/security/npu-proxy',
      body: { action: 'save', clash_split_brain: false },
    });

    // 6. Node config modal opens and never echoes PSK
    const cfgBtn = dom.findAll(host, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '节点配置')[0];
    assert.ok(cfgBtn, '节点配置 button must exist');
    await cfgBtn.click();
    const modal = store.getState().modal;
    assert.ok(modal && modal.open && modal.content, 'NPU proxy modal must open');
    const modalText = dom.collectText(modal.content);
    assert.ok(modalText.includes('控制面 HMAC 密钥 (PSK)'), `modal must include PSK field: ${modalText}`);
    const pwInputs = dom.findAll(modal.content, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'password');
    assert.equal(pwInputs.length, 1);
    assert.equal(pwInputs[0].value, '', 'saved PSK must never be prefilled or echoed');
    store.closeModal();
  } finally {
    dom.restore();
  }
});

test('FerroOS 6.2.3 Overview IPv6 PD prefix skips link-local fe80:: on PPPoE wan and reads global wan6 prefix + modal', async () => {
  const wanIfaces = {
    interfaces: [
      {
        name: 'wan',
        zone: 'wan',
        proto: 'pppoe',
        up: true,
        uptime: 12345,
        ipaddr: '116.228.142.87',
        ipv6addr: 'fe80::e124:ac91:ff6a:f7c6/128',
        ipv6_prefixes: [],
      },
      {
        name: 'wan6',
        zone: 'wan',
        proto: 'dhcpv6',
        up: true,
        ipv6addr: '240e:304:4b02:8fac::1/64',
        ipv6_prefixes: ['240e:304:4bf6:3200::/56'],
      },
    ],
  };

  // Unit check: never let fe80:: on wan shadow global wan6 PD prefix & global address
  const snap = pickPrimaryWanSnapshot(wanIfaces, {});
  assert.equal(snap.ipv4, '116.228.142.87');
  assert.equal(snap.ipv6, '240e:304:4bf6:3200::/56');
  assert.equal(snap.ipv6Prefix, '240e:304:4bf6:3200::/56');
  assert.equal(snap.ipv6Addr, '240e:304:4b02:8fac::1/64');
  assert.equal(snap.ipv6IsPrefix, true);

  // End-to-end Overview DOM + Internet diagnostic modal check
  const dom = installMiniDom();
  const prevWin = globalThis.window;
  globalThis.window = {
    location: { hash: '#overview' },
    addEventListener() {},
    removeEventListener() {},
  };
  try {
    const store = createStore({ route: { domain: 'overview', subRoute: 'overview' }, clients: [] });
    const view = await renderOverviewView({
      store,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wan/interfaces') return wanIfaces;
          if (url === '/api/overview') {
            return {
              board_id: 'g100s-17n3',
              home: {
                pon: { mode: 'xgpon', state: 'O5', rx_dbm: -17.85, tx_dbm: 2.3 },
                wan: { up: true, proto: 'pppoe', ip: '116.228.142.87', rx_bps: 120000000, tx_bps: 25000000 },
                npu: { flowtable_hw: 12, flowtable_total: 12, flowtable_hw_pct: 100, ct_total: 24, fullcone: true },
              },
            };
          }
          return {};
        },
        post: async () => ({ ok: true }),
      },
    }, 'overview');

    // Wait for the 280ms staggered /api/wan/interfaces fetch to populate Broadband Live Strip
    await new Promise((r) => setTimeout(r, 340));
    const ovTxt = dom.collectText(view);
    assert.ok(ovTxt.includes('240e:304:4bf6:3200::/56'), `expected global IPv6 PD prefix in Overview strip, got: ${ovTxt.slice(0, 400)}`);
    assert.ok(!ovTxt.includes('fe80::e124'), 'must never display link-local fe80:: as WAN IPv6');

    // Clicking Internet topology node opens diagnostic modal showing both global IPv6 addr & PD prefix
    const inetBtn = dom.findAll(view, (n) => n.tagName === 'BUTTON' && String(n.className || '').includes('ov-topo-node') && dom.collectText(n).includes('互联网'))[0];
    assert.ok(inetBtn, 'expected Internet topology node button');
    await inetBtn.click();
    const modal = store.getState().modal;
    assert.equal(modal.open, true);
    const modalTxt = dom.collectText(modal.content);
    assert.ok(modalTxt.includes('240e:304:4b02:8fac::1/64'), `modal must display global IPv6 addr: ${modalTxt}`);
    assert.ok(modalTxt.includes('240e:304:4bf6:3200::/56'), `modal must display IPv6 PD prefix: ${modalTxt}`);
    store.closeModal();
    view._cleanup?.();
  } finally {
    if (prevWin === undefined) delete globalThis.window;
    else globalThis.window = prevWin;
    dom.restore();
  }
});

test('v6.2.4 reset-triggered onboarding wizard & regdb-bounded Wi-Fi channel/txpower guards', async () => {
  const flush = () => new Promise((r) => setTimeout(r, 0));
  const { maxTxpowerDbm, validateDbmValue } = await import('../../package/zte/ferro-web/src/views/wireless/wifi-smart.js');
  const { renderRadiosTab } = await import('../../package/zte/ferro-web/src/views/wireless/radios.js');

  // 1. Hardware + regulatory TX power caps reject 30 dBm everywhere
  assert.equal(maxTxpowerDbm('2g', 'CN', 6, 'EHT20'), 20);
  assert.equal(maxTxpowerDbm('5g', 'CN', 36, 'EHT80'), 23);
  assert.equal(maxTxpowerDbm('5g', 'CN', 36, 'EHT160'), 20);
  assert.equal(maxTxpowerDbm('5g', 'CN', 149, 'EHT80'), 28);
  assert.equal(maxTxpowerDbm('5g', 'DE', 149, 'EHT80'), 14);
  assert.equal(maxTxpowerDbm('2g', 'PA', 6, 'EHT20'), 26);
  assert.equal(maxTxpowerDbm('5g', 'PA', 44, 'EHT160'), 28);
  assert.equal(validateDbmValue('30').ok, false, 'default validator must reject 30 dBm');
  assert.equal(validateDbmValue('21', 20).ok, false, 'CN 2.4G cap must reject 21 dBm');
  assert.equal(validateDbmValue('20', 20).ok, true);

  const dom = installMiniDom();
  const prevWin = globalThis.window;
  const prevLs = globalThis.localStorage;
  const lsMap = new Map([['ferro_setup_done', '1']]);
  globalThis.localStorage = {
    getItem: (k) => (lsMap.has(k) ? lsMap.get(k) : null),
    setItem: (k, v) => lsMap.set(k, String(v)),
    removeItem: (k) => lsMap.delete(k),
  };
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    location: { hash: '#overview', hostname: '192.168.10.1' },
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  try {
    // 2. radios.js auto-corrects 5G CH149 -> CH36 when switching 80->160 MHz, excludes AU 120-128 & PA 144, and caps txpower slider
    const rStore = createStore();
    const rView = await renderRadiosTab({
      store: rStore,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wireless/radios') {
            return {
              wifi_mlo_supported: true,
              wifi7_live: { mlo: { supported: true, managed: false, configured: false, active: false, can_enable: true } },
              mru_live: { supported: true, configured: false },
              radios: [
                { name: 'radio0', band: '2g', disabled: false, ap_enabled: true, channel: '6', active_channel: 6, htmode: 'EHT20', txpower: 'auto', country: 'CN' },
                { name: 'radio1', band: '5g', disabled: false, ap_enabled: true, channel: '149', active_channel: 149, htmode: 'EHT80', txpower: '28', country: 'CN' },
              ],
            };
          }
          if (url === '/api/wireless/ssids') {
            return {
              ssids: [
                { name: 'default_radio0', uci_section: 'default_radio0', device: 'radio0', band: '2g', ssid: 'FerroOS', encryption: 'sae-mixed', has_key: true, disabled: false },
                { name: 'default_radio1', uci_section: 'default_radio1', device: 'radio1', band: '5g', ssid: 'FerroOS', encryption: 'sae-mixed', has_key: true, disabled: false },
              ],
            };
          }
          return { enabled: true, ieee80211r: false };
        },
        post: async () => ({ ok: true }),
      },
    });
    const card5g = dom.findAll(rView, (n) => n.getAttribute?.('data-key') === 'band-5g')[0];
    const selects5 = dom.findAll(card5g, (n) => n.tagName === 'SELECT');
    const ctry5 = selects5.find((s) => s.options.some((o) => o.value === 'PA'));
    const ch5 = selects5.find((s) => s.options.some((o) => o.value === '149'));
    const ht5 = selects5.find((s) => s.options.some((o) => o.value === 'EHT160'));
    assert.ok(ctry5 && ch5 && ht5, '5G country (with PA), channel, and htmode selects must exist');
    assert.equal(ch5.value, '149');

    // Switch 80MHz -> 160MHz on CN: must auto-switch CH149 -> CH36 (never leave zombie invalid CH149)
    ht5.value = 'EHT160';
    await ht5.dispatch('change');
    assert.equal(ch5.value, '36', 'switching CN CH149 to EHT160 must auto-correct channel to 36');
    assert.equal(ch5.options.some((o) => o.value === '149'), false, 'CH149 must not remain in 160MHz select options');

    // Switch country to AU @ EHT80: 120/124/128 must be excluded
    ht5.value = 'EHT80';
    await ht5.dispatch('change');
    ctry5.value = 'AU';
    await ctry5.dispatch('change');
    for (const badCh of ['120', '124', '128', '116']) {
      assert.equal(ch5.options.some((o) => o.value === badCh), false, `AU EHT80 must exclude ch ${badCh}`);
    }

    // Switch country to PA @ EHT80: 144 and 132/136/140 must be excluded
    ctry5.value = 'PA';
    await ctry5.dispatch('change');
    for (const badCh of ['132', '136', '140', '144']) {
      assert.equal(ch5.options.some((o) => o.value === badCh), false, `PA EHT80 must exclude ch ${badCh}`);
    }
    rView._cleanup?.();

    // 3. app-shell auto-redirects to system/setup when backend setup_completed=false (even with stale localStorage),
    //    suppresses interrupting standalone password modal, and clears pill on ferro:setup-done
    const navCalls = [];
    const shellStore = createStore({
      route: { domain: 'overview', subRoute: 'overview' },
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 'tok', passwordEmpty: true, error: '' },
    });
    shellStore.bindHooks({
      navigate: (target) => {
        navCalls.push(target);
        const [d, s] = String(target).split('/');
        shellStore.setState({ route: { domain: d, subRoute: s || d } });
      },
    });
    const rootEl = document.createElement('div');
    const shell = mountAppShell({
      rootEl,
      store: shellStore,
      api: {
        isReplayMode: () => false,
        authStatus: async () => ({ authenticated: true, password_empty: true }),
        get: async (url) => {
          if (url === '/api/system/setup/audit') return { setup_completed: false, score: 60, checks: [], current: {} };
          if (url === '/api/system/ota') return { update_available: false };
          return {};
        },
        post: async () => ({ ok: true }),
      },
    });
    await flush();
    await flush();
    assert.ok(navCalls.includes('system/setup'), `setup_completed=false must auto-navigate to system/setup: ${JSON.stringify(navCalls)}`);
    assert.equal(lsMap.has('ferro_setup_done'), false, 'stale ferro_setup_done in localStorage must be cleared on reset');
    assert.equal(shellStore.getState().modal.open, false, 'must NOT open interrupting standalone password modal during onboarding');
    winEt.dispatchEvent(new Event('ferro:setup-done'));
    shell.destroy();

    // 4. setup.js embeds admin password sync when passwordEmpty=true and never writes ferro_setup_done to localStorage
    const pwCalls = [];
    const setupPosts = [];
    const wizStore = createStore({
      auth: { checked: true, authenticated: true, username: 'root', passwordEmpty: true },
    });
    const wizView = await renderSetupWizardView({
      store: wizStore,
      api: {
        isReplayMode: () => false,
        setPassword: async (np, cp) => { pwCalls.push({ np, cp }); return { ok: true }; },
        get: async (url) => (url.includes('audit')
          ? {
              setup_completed: false, score: 75, issue_count: 1, optimal_count: 2,
              checks: [{ id: 'wifi', title: 'Wi-Fi 7', status: 'warn', current: 'auto', recommended: '36', auto_fixable: true }],
              current: { wifi_ssid: 'FerroOS', wifi7_live: { mlo: { managed: true, configured: true, active: true, can_disable: true } } },
            }
          : { targets: [] }),
        post: async (url, body) => {
          setupPosts.push({ url, body });
          return { ok: true, applied_live: true, setup_completed: true, applied_count: 2, skipped_count: 0, failed_count: 0, steps: [] };
        },
      },
    });
    await dom.findAll(wizView, (n) => n.tagName === 'BUTTON' && n.dataset?.step === '2')[0].click();
    const wifiPwIn = dom.findAll(wizView, (n) => n.tagName === 'INPUT' && n.attrs?.id === 'setup-wifi_password')[0];
    assert.ok(wifiPwIn, 'Step 2 must directly show Wi-Fi password input');
    wifiPwIn.value = 'MyNewPass888';
    await wifiPwIn.dispatch('input');
    await dom.findAll(wizView, (n) => n.tagName === 'BUTTON' && n.dataset?.step === '3')[0].click();
    await dom.findAll(wizView, (n) => n.tagName === 'BUTTON' && (dom.collectText(n).includes('应用当前配置') || dom.collectText(n).includes('应用推荐配置')))[0].click();
    await dom.findAll(wizStore.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认应用'))[0].click();
    await flush();
    await flush();
    assert.equal(pwCalls.length, 1, 'setup apply must sync admin password when same-as-wifi checked');
    assert.equal(pwCalls[0].np, 'MyNewPass888');
    assert.equal(wizStore.getState().auth.passwordEmpty, false);
    assert.equal(setupPosts[0].body.wifi_password, 'MyNewPass888');
    assert.equal(lsMap.has('ferro_setup_done'), false, 'setup.js must NOT write ferro_setup_done to localStorage');
  } finally {
    if (prevWin === undefined) delete globalThis.window;
    else globalThis.window = prevWin;
    if (prevLs === undefined) delete globalThis.localStorage;
    else globalThis.localStorage = prevLs;
    dom.restore();
  }
});

test('UI/UX fixes: unstuck .wb-topbar, centered TX confirm/rollback modal with change details, zero manual-refresh prompts & auto-dismiss toasts/alerts', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  try {
    // 1. Global right-pane .wb-topbar is unstuck (position: relative; top: auto;) across desktop & mobile
    const topbarCss = fs.readFileSync(path.join(WEB_ROOT, 'src/styles/shell/topbar.css'), 'utf8');
    const respCss = fs.readFileSync(path.join(WEB_ROOT, 'src/styles/responsive.css'), 'utf8');
    const bannersCss = fs.readFileSync(path.join(WEB_ROOT, 'src/styles/shell/banners.css'), 'utf8');
    assert.match(topbarCss, /\.wb-topbar\s*\{[^}]*position:\s*relative;[^}]*top:\s*auto;/, '.wb-topbar must use position: relative; top: auto;');
    assert.doesNotMatch(topbarCss, /\.wb-topbar\s*\{[^}]*position:\s*sticky;/, '.wb-topbar must NOT use position: sticky');
    assert.match(respCss, /\.wb-topbar\s*\{[^}]*position:\s*relative;[^}]*top:\s*auto;/, 'responsive .wb-topbar must stay position: relative; top: auto;');
    assert.match(bannersCss, /\.tx-modal-backdrop\s*\{[^}]*position:\s*fixed;[^}]*inset:\s*0;[^}]*place-items:\s*center;/, '.tx-modal-backdrop must center TX modal in viewport');
    assert.doesNotMatch(bannersCss, /\.tx-banner\s*\{[^}]*position:\s*sticky;/, '.tx-banner must NOT be sticky at top');

    // 2. Centered TX modal displays what changed (domains, summary, files, changed_keys, changes) & non-secret auto-derived summary
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
    });
    store.bindHooks({ refreshTxStatus: async () => null, navigate: () => {}, refreshOverview: async () => ({}) });
    const mkJson = (b) => ({ ok: true, status: 200, headers: new Map([['content-type', 'application/json']]), text: async () => JSON.stringify(b) });
    const api = createApiClient({
      store,
      fetchImpl: async (url) => {
        if (url === '/api/wireless/radios') {
          return mkJson({
            ok: true,
            tx: {
              id: 'tx-center-1',
              kind: 'ferro_tx',
              domains: ['wireless_core'],
              phase: 'pending_confirm',
              remaining_secs: 60,
              files: ['/etc/config/wireless'],
              changed_keys: ['radio1.channel', 'radio1.htmode'],
              changes: [{ label: '5 GHz 信道', from: '149', to: '36' }, { label: '无线密码', to: 'super-secret' }],
            },
          });
        }
        return mkJson({ ok: true });
      },
    });
    const root = document.createElement('div');
    const shell = mountAppShell({ rootEl: root, store, api });
    try {
      await ft.flushMicrotasks(16);
      await api.post('/api/wireless/radios', { action: 'save_band', band: '5g', channel: '36', htmode: 'EHT160', key: 'TopSecretPass!' });
      await ft.flushMicrotasks(16);

      const backdrop = dom.findAll(root, (n) => n.className === 'tx-modal-backdrop')[0];
      assert.ok(backdrop, 'pending TX must render inside .tx-modal-backdrop');
      const modalCard = dom.findAll(backdrop, (n) => n.className === 'tx-banner')[0];
      assert.ok(modalCard, '.tx-banner modal card must be inside .tx-modal-backdrop');
      const modalTxt = dom.collectText(modalCard);
      assert.ok(modalTxt.includes('配置变更确认 · 是否保留修改？'), `missing modal header: ${modalTxt}`);
      assert.ok(modalTxt.includes('无线配置'), `missing domain chip: ${modalTxt}`);
      assert.ok(modalTxt.includes('5 GHz 射频配置'), `missing auto-derived summary: ${modalTxt}`);
      assert.ok(modalTxt.includes('5 GHz 信道：149 → 36'), `missing change diff: ${modalTxt}`);
      assert.ok(modalTxt.includes('无线配置 (wireless)'), `missing formatted file label: ${modalTxt}`);
      assert.equal(modalTxt.includes('TopSecretPass!'), false, 'must NEVER leak raw password in TX summary');
      assert.equal(modalTxt.includes('super-secret'), false, 'must redact sensitive change values');

      // 1 Hz `tx.state` updates must only patch the countdown in place, never rebuild the modal
      // (rebuilding replays .tx-modal-backdrop/.tx-banner entrance animations every second).
      const curTx = store.getState().txStatus;
      for (let tick = 59; tick >= 57; tick--) {
        store.setState({ txStatus: { ...curTx, deadline_remaining_s: tick, remaining_secs: tick } });
        await ft.flushMicrotasks(4);
        const sameBackdrop = dom.findAll(root, (n) => n.className === 'tx-modal-backdrop')[0];
        const sameCard = dom.findAll(sameBackdrop || root, (n) => n.className === 'tx-banner')[0];
        assert.equal(sameBackdrop, backdrop, '1 Hz tx.state must reuse .tx-modal-backdrop DOM node');
        assert.equal(sameCard, modalCard, '1 Hz tx.state must reuse .tx-banner DOM node');
        assert.ok(dom.collectText(sameCard).includes(`剩余 ${tick} 秒`), `countdown must show 剩余 ${tick} 秒`);
      }

      const rollbackBtn = dom.findAll(modalCard, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '立即回退')[0];
      const confirmBtn = dom.findAll(modalCard, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '确认保留')[0];
      assert.ok(rollbackBtn && String(rollbackBtn.className).includes('btn-danger'), 'expected 立即回退 danger button');
      assert.ok(confirmBtn && String(confirmBtn.className).includes('btn-primary'), 'expected 确认保留 primary button');

      // Replay banner remains an inline top notice bar (NOT inside .tx-modal-backdrop)
      store.enterReplay({ seq: 9, ts_sec: 1700000000 });
      await ft.flushMicrotasks(8);
      const replayBar = dom.findAll(root, (n) => n.className === 'replay-banner')[0];
      assert.ok(replayBar, 'replay-banner must still render inline');
      assert.equal(dom.findAll(dom.findAll(root, (n) => n.className === 'tx-modal-backdrop')[0], (n) => n.className === 'replay-banner').length, 0);
      store.exitReplay();
      await ft.flushMicrotasks(8);

      // Confirm clears centered modal immediately and fires auto-dismissing toast (<= 4.5s with fade-out)
      const liveConfirm = dom.findAll(root, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '确认保留')[0];
      await liveConfirm.click();
      await ft.flushMicrotasks(16);
      assert.equal(dom.findAll(root, (n) => n.className === 'tx-modal-backdrop').length, 0, 'confirm must immediately dismiss centered TX modal');
      assert.equal(store.getState().toasts.length, 1);
      await ft.advanceBy(3400);
      assert.equal(store.getState().toasts[0]?.leaving, true, 'toast must enter leaving fade-out state before removal');
      await ft.advanceBy(300);
      assert.equal(store.getState().toasts.length, 0, 'toast must auto-dismiss cleanly');

      // Long/zero TTL toasts are clamped and still auto-dismiss within 4.5s
      store.toast('长期提示测试', 'info', 9000);
      store.toast('零时长提示测试', 'warn', 0);
      assert.equal(store.getState().toasts.length, 2);
      await ft.advanceBy(4600);
      assert.equal(store.getState().toasts.length, 0, 'all toasts must auto-dismiss within 4.5s');

      // Resolved network alert clears warning card automatically
      store.setNetworkAlerts([{ id: 'w-1', source: 'proxy', severity: 'warning', state: 'degraded_bypass', title: '代理异常', message: '暂不可用' }]);
      await ft.flushMicrotasks(8);
      assert.equal(dom.findAll(root, (n) => String(n.className || '').includes('net-alert-card')).length, 1);
      store.setNetworkAlerts([{ id: 'w-1-ok', source: 'proxy', severity: 'resolved', state: 'recovered', title: '代理已恢复', message: '代理已恢复' }]);
      await ft.flushMicrotasks(8);
      assert.equal(dom.findAll(root, (n) => String(n.className || '').includes('net-alert-card')).length, 0, 'resolved warning card must auto-dismiss');
      await ft.advanceBy(4500);
      assert.equal(store.getState().toasts.length, 0, 'recovery toast must auto-dismiss');
    } finally {
      shell.destroy();
    }

    // 3. MLO pending/timeout banner auto-clears the instant SSE radios.delta delivers active=true (zero manual refresh)
    const sseListeners = new Map();
    const mloSse = {
      onTopic: (ev, fn) => { sseListeners.set(ev, fn); return () => sseListeners.delete(ev); },
    };
    let mloReady = false;
    const readyRadios = [
      { name: 'radio0', band: '2g', disabled: false, country: 'CN', channel: '6', active_channel: '6', htmode: 'EHT40', active_width_mhz: 40, txpower: 'auto' },
      { name: 'radio1', band: '5g', disabled: false, country: 'CN', channel: '36', active_channel: '36', htmode: 'EHT160', active_width_mhz: 160, txpower: 'auto' },
    ];
    const mloRadiosResp = () => ({
      radios: readyRadios,
      wifi7_live: {
        mlo: mloReady
          ? { managed: true, configured: true, active: true, links: 2, pending: false, operation_id: 'op-auto', op_phase: 'succeeded', can_disable: true }
          : { managed: true, configured: true, active: false, links: 0, pending: true, operation_id: 'op-auto', op_target: 'enable', op_phase: 'pending', dfs_cac: true, cac_time_left_seconds: 30 },
      },
    });
    const mloView = await renderRadiosTab({
      store: createStore(),
      sse: mloSse,
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/wireless/radios' ? mloRadiosResp() : { ssids: [{ section: 'zte_wifi7_mlo', uci_section: 'zte_wifi7_mlo', name: 'zte_wifi7_mlo', device: 'radio0,radio1', role: 'mlo', managed: true, ssid: 'MyMLO', encryption: 'sae-mixed', has_key: true, disabled: false, ap_enabled: true }] }),
        post: async () => ({ ok: true }),
      },
    });
    mloView.isConnected = true;
    await ft.advanceBy(46_000);
    assert.ok(dom.collectText(mloView).includes('后台仍在应用配置，页面将自动同步最新状态'));
    assert.equal(dom.collectText(mloView).includes('手动刷新'), false);

    // SSE pushes active=true -> timeout & DFS CAC banners auto-clear immediately without manual refresh
    mloReady = true;
    sseListeners.get('radios.delta')?.(mloRadiosResp());
    await ft.flushMicrotasks(24);
    const syncedTxt = dom.collectText(mloView);
    assert.equal(syncedTxt.includes('后台仍在应用配置'), false, 'MLO timeout banner must auto-clear once active=true');
    assert.equal(syncedTxt.includes('5G DFS 雷达检测中'), false, 'DFS CAC banner must auto-clear once active=true');
    mloView._cleanup?.();
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});
