// SPDX-License-Identifier: GPL-2.0-only
// Replay notice bar & centered multi-domain transaction confirmation modal (.tx-modal-backdrop > .tx-banner + .tx-banner-progress).

import { h, clearEl as clear, renderAlert, fmtTimestamp } from '../lib/ui-kit.js';
import { normalizeTxPayload, isTxPending, isTxFailed, formatTxDomains, formatTxChangeDetails } from '../lib/api.js';
import { createTxTimerMachine } from './tx-timer.js';

export function createTxBannerController({
  store,
  api,
  getBannerHost,
  isShellMounted,
  isShellDestroyed,
  canRefreshActiveViewOnRevert,
  renderActiveView,
}) {
  const timer = createTxTimerMachine({
    store,
    api,
    isShellMounted,
    isShellDestroyed,
    canRefreshActiveViewOnRevert,
    renderActiveView,
  });

  const changeMetaCache = new Map();
  let txConfirmBtnEl = null;
  let txRollbackBtnEl = null;
  let txProgressBarEl = null;
  let txBannerEl = null;
  let txDotEl = null;
  let txTimerEl = null;
  let txCountdownEl = null;
  let renderScopeLabel = '';
  let ensureRetryBtnRef = null;
  let renderedHost = null;
  let renderedKey = '';
  let renderedMode = '';

  const syncTxProgress = (rem) => {
    if (!txProgressBarEl) return;
    const tot = Math.max(1, timer.getTotal() || 90);
    const pct = Math.max(0, Math.min(100, (Math.max(0, rem) / tot) * 100));
    txProgressBarEl.style.width = `${pct.toFixed(1)}%`;
  };

  const formatTxText = (sec, exhausted = timer.isExhausted()) => (
    sec <= 0
      ? (exhausted ? `${renderScopeLabel}自动回退核验超时，请点击「重新检测」确认状态。` : `${renderScopeLabel}确认已超时，正在自动核验回退恢复状态…`)
      : `如果当前网络连接正常，请点击「确认保留」；如配置有误可点击「立即回退」，倒计时结束未确认将自动回退原配置（剩余 ${sec} 秒）。`
  );
  const formatTimerChip = (sec, exhausted = timer.isExhausted()) => (
    sec <= 0 ? (exhausted ? '核验超时' : '核验中…') : `剩余 ${sec} 秒`
  );
  const syncUrgency = (sec) => {
    const urgent = sec > 0 && sec <= 15;
    if (txBannerEl) {
      if (urgent) txBannerEl.setAttribute?.('data-urgent', '1');
      else txBannerEl.removeAttribute?.('data-urgent');
    }
    if (txDotEl) txDotEl.className = `status-dot ${urgent ? 'is-danger' : 'is-warn'} tx-pulse-dot`;
  };
  const syncCountdownDom = (sec, exhausted = false) => {
    if (txCountdownEl) txCountdownEl.textContent = formatTxText(sec, exhausted);
    if (txTimerEl) txTimerEl.textContent = formatTimerChip(sec, exhausted);
    syncUrgency(sec);
    syncTxProgress(sec);
  };

  function clearDomRefs() {
    txConfirmBtnEl = txRollbackBtnEl = txProgressBarEl = null;
    txBannerEl = txDotEl = txTimerEl = txCountdownEl = null;
    ensureRetryBtnRef = null;
  }

  function mergeCachedChangeMeta(txId, tx) {
    if (!txId || !tx || typeof tx !== 'object') return tx;
    const prev = changeMetaCache.get(txId) || {};
    const merged = { ...prev, ...tx };
    for (const k of ['summary', 'detail', 'reason', 'label', 'message', 'action', 'files', 'changed_keys', 'changes', 'redirect_url']) {
      const cur = tx[k];
      const empty = cur === undefined || cur === null || cur === '' || (Array.isArray(cur) && cur.length === 0);
      if (empty && prev[k] !== undefined) merged[k] = prev[k];
    }
    const snap = {};
    for (const k of ['summary', 'detail', 'reason', 'label', 'message', 'action', 'files', 'changed_keys', 'changes', 'redirect_url']) {
      const v = merged[k];
      if (v !== undefined && v !== null && v !== '' && (!Array.isArray(v) || v.length > 0)) snap[k] = v;
    }
    if (Object.keys(snap).length) {
      changeMetaCache.set(txId, snap);
      if (changeMetaCache.size > 16) {
        const firstKey = changeMetaCache.keys().next().value;
        if (firstKey !== undefined) changeMetaCache.delete(firstKey);
      }
    }
    return merged;
  }

  function resetOnLogout() {
    timer.resetAll();
    changeMetaCache.clear();
    clearDomRefs();
    renderScopeLabel = '';
    renderedHost = null;
    renderedKey = '';
    renderedMode = '';
  }

  function renderReplayBanner(bannerHost, st) {
    const rf = st.replayFrame || null;
    const meta = rf ? `帧 #${rf.seq ?? '--'}${rf.ts_sec ? ` · ${fmtTimestamp(rf.ts_sec)}` : ''}` : '历史快照';
    bannerHost.appendChild(
      h(
        'div',
        { class: 'replay-banner', role: 'status' },
        h('span', null, `黑盒子只读回放模式（${meta}）· 当前已锁定所有修改操作`),
        h(
          'div',
          { class: 'row' },
          h('button', { type: 'button', class: 'btn btn-sm', onClick: () => store.navigate('lab/blackbox') }, '返回时间轴'),
          h('button', {
            type: 'button',
            class: 'btn btn-sm btn-primary',
            onClick: () => {
              store.exitReplay();
              renderActiveView(true);
              store.toast('已退出回放，恢复实时状态', 'ok');
            },
          }, '退出回放 · 返回实时')
        )
      )
    );
  }

  function renderFailedBanner(bannerHost, tx) {
    timer.clearIdleState({ revert: false });
    const scopeLabel = formatTxDomains(tx) || '配置';
    const errTitle = tx.phase === 'reload_failed' ? `${scopeLabel}重载失败` : `${scopeLabel}回滚失败`;
    const errDetail = String(tx.detail || tx.message || tx.error || '').trim();
    const errMeta = tx.tx_id ? `（记录 ${tx.tx_id}）` : '';
    const errBody = errDetail ? `${errDetail}${errMeta}` : `后台报告${errTitle}${errMeta}，请立即核验当前状态与备份。`;
    bannerHost.appendChild(
      h(
        'div',
        { class: 'tx-banner-alert', role: 'alert' },
        renderAlert(
          'danger',
          errTitle,
          h(
            'div',
            { class: 'spread', style: { gap: '8px', flexWrap: 'wrap' } },
            h('span', null, errBody),
            h(
              'div',
              { class: 'row', style: { gap: '6px' } },
              h('button', { type: 'button', class: 'btn btn-sm', onClick: () => { Promise.resolve(store.refreshTxStatus?.()).catch(() => {}); } }, '重新核验'),
              h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onClick: () => { store.setState({ txStatus: normalizeTxPayload({ phase: 'idle' }) }); } }, '关闭')
            )
          )
        )
      )
    );
  }

  function renderBanners(opts = {}) {
    const bannerHost = getBannerHost();
    if (!bannerHost || isShellDestroyed()) return;
    const st = store.getState();

    const rawTx = st.txStatus;
    const tx = normalizeTxPayload(rawTx);
    const isFailed = Boolean(tx && isTxFailed(tx));
    const isPending = Boolean(!isFailed && tx && isTxPending(tx));
    const mode = st.viewMode === 'replay' ? 'replay' : isFailed ? 'failed' : isPending ? 'pending' : 'idle';
    const txKey = isPending
      ? `${String(tx.tx_kind || '').trim()}:${String(tx.tx_id || '').trim()}:${tx.generation ?? ''}`
      : isFailed
        ? `${String(tx.phase || '').trim()}:${String(tx.tx_id || '').trim()}`
        : '';

    // Backend publishes `tx.state` at 1 Hz with a fresh `deadline_remaining_s`.
    // Reuse the existing modal for the same transaction and only patch the
    // countdown DOM in place, so the backdrop/modal entrance animation never
    // replays every second and buttons don't flicker.
    if (!opts.force && mode === 'pending' && renderedMode === 'pending'
      && renderedHost === bannerHost && renderedKey === txKey
      && txBannerEl && txBannerEl.isConnected !== false && txCountdownEl && txTimerEl) {
      const { cleanTxId } = timer.syncPendingTx(rawTx, tx);
      mergeCachedChangeMeta(cleanTxId, tx);
      const rem = timer.getRemaining();
      const exhausted = timer.isExhausted();
      syncCountdownDom(rem, exhausted);
      const disabled = timer.isActionInFlight() || rem <= 0;
      if (txConfirmBtnEl) txConfirmBtnEl.disabled = disabled;
      if (txRollbackBtnEl) txRollbackBtnEl.disabled = disabled;
      if (exhausted) ensureRetryBtnRef?.();
      return;
    }

    clear(bannerHost);
    clearDomRefs();
    renderedHost = bannerHost;
    renderedKey = txKey;
    renderedMode = mode;

    if (st.viewMode === 'replay') renderReplayBanner(bannerHost, st);

    if (isFailed) {
      renderFailedBanner(bannerHost, tx);
      return;
    }
    if (!isPending) {
      timer.clearIdleState({ revert: true });
      return;
    }

    const { key: checkKey, cleanTxId, cleanTxKind } = timer.syncPendingTx(rawTx, tx);
    const enrichedTx = mergeCachedChangeMeta(cleanTxId, tx);
    const txPayload = { tx_id: cleanTxId, ...(cleanTxKind ? { tx_kind: cleanTxKind } : {}) };
    const scopeLabel = formatTxDomains(enrichedTx) || '新配置';
    renderScopeLabel = scopeLabel;
    const domainChips = scopeLabel.split('、').filter(Boolean);
    const changeDetails = formatTxChangeDetails(enrichedTx, scopeLabel);

    const remNow = timer.getRemaining();
    const initUrgent = remNow > 0 && remNow <= 15;
    txDotEl = h('span', { class: `status-dot ${initUrgent ? 'is-danger' : 'is-warn'} tx-pulse-dot`, 'aria-hidden': 'true' });
    txTimerEl = h('span', { class: 'tx-timer-pill mono' }, formatTimerChip(remNow));
    txCountdownEl = h('p', { class: 'tx-banner-msg' }, formatTxText(remNow));
    txProgressBarEl = h('i', null);
    syncTxProgress(remNow);
    const txProgressWrap = h('div', { class: 'tx-banner-progress', 'aria-hidden': 'true' }, txProgressBarEl);

    const modalHead = h(
      'div',
      { class: 'tx-modal-head' },
      h(
        'div',
        { class: 'tx-modal-title-wrap' },
        txDotEl,
        h('h3', { class: 'tx-modal-title' }, '配置变更确认 · 是否保留修改？')
      ),
      txTimerEl
    );

    const changeBox = h(
      'div',
      { class: 'tx-change-box' },
      h(
        'div',
        { class: 'tx-banner-meta' },
        h('span', { class: 'tx-change-label' }, '本次变更内容'),
        ...domainChips.map((lbl) => h('span', { class: 'tx-domain-chip' }, lbl)),
        cleanTxId ? h('span', { class: 'tx-id-chip mono' }, `#${cleanTxId.slice(0, 12)}`) : null
      ),
      h('div', { class: 'tx-change-summary' }, changeDetails.summary),
      changeDetails.items.length
        ? h('ul', { class: 'tx-change-list' }, ...changeDetails.items.map((it) => h('li', null, it)))
        : null
    );

    const txMain = h('div', { class: 'tx-banner-main' }, modalHead, changeBox, txCountdownEl);

    const rollbackBtn = h('button', { type: 'button', class: 'btn btn-sm btn-danger' }, '立即回退');
    const confirmBtn = h('button', { type: 'button', class: 'btn btn-sm btn-primary' }, '确认保留');
    txConfirmBtnEl = confirmBtn;
    txRollbackBtnEl = rollbackBtn;
    confirmBtn.disabled = rollbackBtn.disabled = timer.isActionInFlight() || remNow <= 0;

    const redirectLink = enrichedTx.redirect_url
      ? h('a', { class: 'btn btn-sm', href: enrichedTx.redirect_url }, '前往新管理地址 ↗')
      : null;
    const actionsRow = h('div', { class: 'row tx-banner-actions' }, redirectLink, rollbackBtn, confirmBtn);

    let retryBtn = null;
    const ensureRetryBtn = () => {
      if (isShellDestroyed() || timer.getKey() !== checkKey) return;
      syncCountdownDom(0, true);
      if (!retryBtn) {
        retryBtn = h('button', {
          type: 'button',
          class: 'btn btn-sm',
          onClick: () => {
            if (isShellDestroyed() || timer.getKey() !== checkKey) return;
            retryBtn.disabled = true;
            retryBtn.textContent = '检测中…';
            syncCountdownDom(0, false);
            timer.manualRetry(checkKey, { onExhausted: ensureRetryBtn, onRelive: () => renderBanners({ force: true }) });
          },
        }, '重新检测');
        actionsRow.appendChild(retryBtn);
      } else {
        retryBtn.disabled = false;
        retryBtn.textContent = '重新检测';
      }
    };
    ensureRetryBtnRef = ensureRetryBtn;

    timer.armCountdown({
      checkKey,
      onTick: (sec, exhausted) => syncCountdownDom(sec, exhausted),
      onExpire: (exhausted) => {
        confirmBtn.disabled = rollbackBtn.disabled = true;
        syncCountdownDom(0, exhausted);
      },
      onExhausted: ensureRetryBtn,
      onRelive: () => renderBanners({ force: true }),
    });

    const sendTxAction = (url, okMsg, tone, errPrefix) => async () => {
      if (timer.isActionInFlight() || timer.getRemaining() <= 0) return;
      const isConfirm = url === '/api/tx/confirm';
      const isRollback = url === '/api/tx/rollback';
      timer.setActionInFlight(true);
      if (isConfirm) timer.setConfirmSucceeded(true);
      confirmBtn.disabled = rollbackBtn.disabled = true;
      try {
        const res = await api.post(url, txPayload);
        timer.setActionInFlight(false);
        const normRes = normalizeTxPayload(res);
        if (normRes && isTxFailed(normRes)) {
          if (isConfirm) timer.setConfirmSucceeded(false);
          if (store.getState().txStatus !== normRes) store.setState({ txStatus: normRes });
          store.toast(`${errPrefix}：${normRes.detail || normRes.phase}`, 'danger');
          return;
        }
        if (cleanTxId) changeMetaCache.delete(cleanTxId);
        store.toast(okMsg, tone);
        if (isTxPending(store.getState().txStatus)) {
          const term = normRes && !normRes.pending
            ? normRes
            : normalizeTxPayload({
              tx_id: cleanTxId,
              ...(cleanTxKind ? { tx_kind: cleanTxKind } : {}),
              phase: isConfirm ? 'confirmed' : 'rolled_back',
              confirmed: isConfirm,
              rolled_back: isRollback,
            });
          store.setState({ txStatus: term });
        }
        try { await store.refreshTxStatus?.(); } catch (_) {}
        if (isRollback) timer.notifyReverted();
        else if (isConfirm && typeof window !== 'undefined' && typeof window.dispatchEvent === 'function' && typeof CustomEvent === 'function') {
          window.dispatchEvent(new CustomEvent('ferro:tx-confirmed'));
        }
      } catch (err) {
        timer.setActionInFlight(false);
        if (isConfirm) timer.setConfirmSucceeded(false);
        if (timer.isStillAlive()) {
          confirmBtn.disabled = rollbackBtn.disabled = false;
          if (txConfirmBtnEl) txConfirmBtnEl.disabled = false;
          if (txRollbackBtnEl) txRollbackBtnEl.disabled = false;
        }
        store.toast(`${errPrefix}：${err?.message || err}`, 'danger');
      }
    };

    confirmBtn.addEventListener('click', sendTxAction('/api/tx/confirm', '配置已确认保留并生效', 'ok', '确认失败'));
    rollbackBtn.addEventListener('click', sendTxAction('/api/tx/rollback', '已回退并恢复原配置', 'warn', '回退失败'));

    txBannerEl = h(
      'div',
      {
        class: 'tx-banner',
        role: 'alertdialog',
        'aria-modal': 'true',
        'aria-label': '配置变更确认 · 是否保留修改？',
        ...(initUrgent ? { 'data-urgent': '1' } : {}),
      },
      txMain,
      actionsRow,
      txProgressWrap
    );
    syncUrgency(remNow);
    const modalBackdrop = h('div', { class: 'tx-modal-backdrop' }, txBannerEl);
    bannerHost.appendChild(modalBackdrop);
  }

  return {
    renderBanners,
    onDocVisibility: () => timer.onDocVisibility(() => renderBanners({ force: true })),
    resetOnLogout,
    destroy: () => {
      changeMetaCache.clear();
      timer.destroy();
    },
  };
}
