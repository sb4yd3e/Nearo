const icon = (body) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
const icons = {
  settings: icon('<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .34 1.88l.06.06-2.83 2.83-.06-.06a1.7 1.7 0 0 0-1.88-.34 1.7 1.7 0 0 0-1.03 1.56V21h-4v-.08A1.7 1.7 0 0 0 9 19.37a1.7 1.7 0 0 0-1.88.34l-.06.06-2.83-2.83.06-.06A1.7 1.7 0 0 0 4.63 15a1.7 1.7 0 0 0-1.55-1H3v-4h.08A1.7 1.7 0 0 0 4.63 9a1.7 1.7 0 0 0-.34-1.88l-.06-.06 2.83-2.83.06.06A1.7 1.7 0 0 0 9 4.63 1.7 1.7 0 0 0 10 3.08V3h4v.08A1.7 1.7 0 0 0 15 4.63a1.7 1.7 0 0 0 1.88-.34l.06-.06 2.83 2.83-.06.06A1.7 1.7 0 0 0 19.37 9 1.7 1.7 0 0 0 20.92 10H21v4h-.08A1.7 1.7 0 0 0 19.4 15Z"/>'),
  send: icon('<path d="m22 2-7 20-4-9-9-4Z"/><path d="M22 2 11 13"/>'),
  download: icon('<path d="M12 3v12m-5-5 5 5 5-5"/><path d="M5 21h14"/>'),
  file: icon('<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><path d="M14 2v6h6"/>'),
  folder: icon('<path d="M3 7a2 2 0 0 1 2-2h4l2 2.5h8a2 2 0 0 1 2 2V18a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z"/>'),
  refresh: icon('<path d="M20 7h-5V2"/><path d="M20 7a9 9 0 1 0 1 8"/>'),
  chevron: icon('<path d="m9 18 6-6-6-6"/>'),
  qr: icon('<rect x="3" y="3" width="6" height="6"/><rect x="15" y="3" width="6" height="6"/><rect x="3" y="15" width="6" height="6"/><path d="M15 15h2v2h-2zm4 0h2v6h-2zm-4 4h2v2h-2z"/>'),
  copy: icon('<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/>'),
  lock: icon('<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>'),
  close: icon('<path d="m6 6 12 12M18 6 6 18"/>'),
  check: icon('<path d="m5 12 4 4L19 6"/>'),
  camera: icon('<path d="M14.5 4 16 6h3a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h3l1.5-2Z"/><circle cx="12" cy="12" r="3"/>'),
  shield: icon('<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="m9 12 2 2 4-4"/>')
};

document.querySelectorAll('[data-icon]').forEach((element) => { element.innerHTML = icons[element.dataset.icon] || ''; });

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const modalBackdrop = $('#modalBackdrop');
const modal = $('.modal');
const modalContent = $('#modalContent');
let returnFocus = null;
let cameraStream = null;
let scannerFrame = null;
let selectedFiles = [];
let state = null;
let activeOfferId = null;
let currentMode = 'send';
let lastSend = null;
let pairingRequestedAt = 0;

function escapeHtml(value) {
  return String(value).replace(/[&<>'"]/g, (character) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' })[character]);
}

function safeText(value, maximum = 256) {
  return typeof value === 'string' ? value.trim().slice(0, maximum) : '';
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return '';
  return new Intl.NumberFormat('th-TH', { style: 'unit', unit: bytes >= 1_073_741_824 ? 'gigabyte' : bytes >= 1_048_576 ? 'megabyte' : bytes >= 1_024 ? 'kilobyte' : 'byte', maximumFractionDigits: 1 }).format(bytes >= 1_073_741_824 ? bytes / 1_073_741_824 : bytes >= 1_048_576 ? bytes / 1_048_576 : bytes >= 1_024 ? bytes / 1_024 : bytes);
}

function normalizeFile(file) {
  const id = safeText(file?.id, 128);
  const name = safeText(file?.name, 512);
  const size = Number(file?.size);
  const sha256 = safeText(file?.sha256, 64).toLowerCase();
  if (!id || !name || !Number.isSafeInteger(size) || size < 0 || !/^[a-f0-9]{64}$/.test(sha256)) throw new Error('Native runtime returned an invalid file manifest');
  return { id, name, size, sha256 };
}

function normalizePeer(peer) {
  const id = safeText(peer?.id, 128);
  const name = safeText(peer?.name, 256);
  if (!id || !name) return null;
  return { id, name, platform: safeText(peer.platform, 64), route: safeText(peer.route, 64), online: peer.online !== false, verificationCode: safeText(peer.verificationCode, 16).toUpperCase() };
}

function validQrDataUrl(value) {
  return typeof value === 'string' && value.length <= 1_500_000 && /^data:image\/(?:png|svg\+xml);base64,[A-Za-z0-9+/=]+$/.test(value);
}

const PAIRING_PREFIX = 'nearo://pair/v1/';
const MAX_PAIRING_PAYLOAD = 131_072;

function validPairingPayload(value) {
  return typeof value === 'string' && value.length <= MAX_PAIRING_PAYLOAD && value.startsWith(PAIRING_PREFIX) && !/\s/.test(value);
}

function normalizeState(raw) {
  if (!raw || typeof raw !== 'object') throw new Error('Native runtime returned an invalid state');
  const runtime = raw.runtime && typeof raw.runtime === 'object' ? raw.runtime : {};
  const device = raw.device && typeof raw.device === 'object' ? raw.device : {};
  const pairing = raw.pairing && typeof raw.pairing === 'object' ? raw.pairing : null;
  return {
    runtime: { ready: runtime.ready === true, status: safeText(runtime.status, 64), error: safeText(runtime.error, 512), platform: safeText(runtime.platform, 64), version: safeText(runtime.version, 64) },
    device: { id: safeText(device.id, 128), name: safeText(device.name, 256), discoverable: device.discoverable === true, requireAcceptance: device.requireAcceptance !== false },
    peers: Array.isArray(raw.peers) ? raw.peers.slice(0, 256).map(normalizePeer).filter(Boolean) : [],
    pairing: pairing ? { code: safeText(pairing.code, 32), expiresAt: Number(pairing.expiresAt), qrDataUrl: validQrDataUrl(pairing.qrDataUrl) ? pairing.qrDataUrl : '', payload: validPairingPayload(pairing.payload) ? pairing.payload : '' } : null,
    incomingOffers: Array.isArray(raw.incomingOffers) ? raw.incomingOffers.slice(0, 20) : [],
    transfer: raw.transfer && typeof raw.transfer === 'object' ? raw.transfer : null
  };
}

function createBridge() {
  if (window.__NEARO_NATIVE__ && typeof window.__NEARO_NATIVE__ === 'object') return window.__NEARO_NATIVE__;
  const tauri = window.__TAURI__;
  if (!tauri?.core?.invoke) return null;
  const invoke = tauri.core.invoke;
  const command = (name, payload) => invoke(`nearo_${name}`, payload);
  return {
    initialize: () => command('initialize'),
    getState: () => command('get_state'),
    pickFiles: () => command('pick_files'),
    pickFolder: () => command('pick_folder'),
    refreshPeers: () => command('refresh_peers'),
    refreshPairing: () => command('refresh_pairing'),
    sendFiles: (payload) => command('send_files', payload),
    pair: (payload) => command('pair', payload),
    updateSettings: (payload) => command('update_settings', payload),
    acceptOffer: (payload) => command('accept_offer', payload),
    declineOffer: (payload) => command('decline_offer', payload),
    cancelTransfer: (payload) => command('cancel_transfer', payload),
    forgetPeer: (payload) => command('forget_peer', payload),
    releaseFiles: (payload) => command('release_files', payload),
    subscribe: tauri.event?.listen ? (listener) => tauri.event.listen('nearo://state', (event) => listener(event.payload)) : undefined
  };
}

const bridgeApi = createBridge();

async function bridgeCall(method, payload) {
  if (!bridgeApi || typeof bridgeApi[method] !== 'function') throw new Error(`Native bridge method is unavailable: ${method}`);
  return bridgeApi[method](payload);
}

async function refreshState() {
  const snapshot = await bridgeCall('getState');
  state = normalizeState(snapshot);
  render();
}

function setRuntimeBanner(kind, text) {
  const banner = $('#runtimeBanner');
  banner.hidden = false;
  banner.className = `runtime-banner${kind ? ` ${kind}` : ''}`;
  $('#runtimeText').textContent = text;
}

function setControlsEnabled(enabled) {
  ['#settingsButton', '#chooseFilesButton', '#chooseFolderButton', '#refreshButton', '#pairDeviceButton'].forEach((selector) => { $(selector).disabled = !enabled; });
}

function fileMarkup(file) {
  return `<div class="file-row"><span class="file-copy"><strong>${escapeHtml(file.name)}</strong><small>SHA-256 · ${escapeHtml(file.sha256)}</small></span><span class="file-size">${escapeHtml(formatBytes(file.size))}</span></div>`;
}

function renderFiles() {
  $('#selectedSection').hidden = selectedFiles.length === 0;
  $('#selectedFiles').innerHTML = selectedFiles.map(fileMarkup).join('');
}

function renderPeers() {
  const list = $('#peerList');
  if (!state?.runtime.ready) {
    list.innerHTML = '<div class="empty-state">Native runtime ยังไม่พร้อม</div>';
    return;
  }
  if (!state.peers.length) {
    list.innerHTML = '<div class="empty-state">ยังไม่พบอุปกรณ์ใกล้เคียง</div>';
    return;
  }
  list.innerHTML = state.peers.map((peer) => `<button class="peer-row" type="button" data-peer-id="${escapeHtml(peer.id)}"><span class="peer-avatar">${escapeHtml(peer.name.slice(0, 1).toUpperCase())}</span><span class="peer-copy"><strong>${escapeHtml(peer.name)}</strong><small>${escapeHtml(peer.platform || 'Nearo device')}</small></span><span class="peer-route">${escapeHtml(peer.verificationCode ? `${peer.route || 'LAN'} · ${peer.verificationCode}` : peer.route || 'กำลังเลือกเส้นทาง')}</span><span data-icon="chevron" aria-hidden="true">${icons.chevron}</span></button>`).join('');
}

function renderPairing() {
  const pairing = state?.pairing;
  const hasPairing = Boolean(pairing && (pairing.qrDataUrl || pairing.payload) && Number.isFinite(pairing.expiresAt) && pairing.expiresAt > Date.now());
  $('#pairingLoading').hidden = hasPairing;
  $('#pairingCard').hidden = !hasPairing;
  if (!hasPairing) {
    $('#pairingLoading').textContent = state?.runtime.ready ? 'กำลังสร้างข้อมูลการจับคู่…' : 'Native runtime ยังไม่พร้อม';
    return;
  }
  const qr = $('#pairingQr');
  qr.hidden = !pairing.qrDataUrl;
  if (pairing.qrDataUrl) qr.src = pairing.qrDataUrl;
  else qr.removeAttribute('src');
  $('#pairingCode').textContent = pairing.code;
  $('#pairingCode').hidden = !pairing.code;
  $('#copyCodeButton').hidden = !pairing.payload;
  updatePairingTimer();
}

function normalizeOffer(raw) {
  const id = safeText(raw?.id, 128);
  const senderName = safeText(raw?.senderName, 256);
  if (!id || !senderName) return null;
  const files = Array.isArray(raw.files) ? raw.files.slice(0, 1000).map((file) => ({ name: safeText(file?.name, 512), size: Number(file?.size) })).filter((file) => file.name && Number.isSafeInteger(file.size) && file.size >= 0) : [];
  return { id, senderName, files };
}

function renderIncomingOffer() {
  const offer = normalizeOffer(state?.incomingOffers?.[0]);
  activeOfferId = offer?.id || null;
  $('#incomingSection').hidden = !offer;
  if (!offer) return;
  $('#incomingSender').textContent = offer.senderName;
  $('#incomingFiles').innerHTML = offer.files.length ? offer.files.map((file) => `<div>${escapeHtml(file.name)} · ${escapeHtml(formatBytes(file.size))}</div>`).join('') : '<div>ไม่มีรายละเอียดไฟล์</div>';
}

function renderTransfer() {
  const transfer = state?.transfer;
  const panel = $('#transferPanel');
  panel.hidden = !transfer;
  if (!transfer) return;
  const total = Number(transfer.totalBytes);
  const confirmed = Number(transfer.bytesConfirmed);
  const percent = Number.isFinite(total) && total > 0 && Number.isFinite(confirmed) ? Math.min(100, Math.max(0, Math.round((confirmed / total) * 100))) : 0;
  const status = safeText(transfer.status, 64);
  const peerName = safeText(transfer.peerName, 256);
  const route = safeText(transfer.route, 64);
  const error = safeText(transfer.error, 512);
  $('#transferTitle').textContent = status === 'completed' ? 'ส่งเรียบร้อย' : status === 'verifying' ? 'กำลังตรวจสอบไฟล์' : status === 'failed' ? 'ส่งไม่สำเร็จ' : 'กำลังส่งไฟล์';
  $('#transferPercent').textContent = `${percent}%`;
  $('#transferDetail').textContent = error || [peerName, route, Number.isFinite(confirmed) ? `${formatBytes(confirmed)} / ${formatBytes(total)}` : ''].filter(Boolean).join(' · ');
  const progress = $('#transferProgress');
  progress.value = percent;
  progress.textContent = `${percent}%`;
  $('#cancelTransferButton').hidden = !['connecting', 'awaiting_acceptance', 'transferring', 'verifying'].includes(status);
  // A cancelled transfer keeps its staging, so sending the same files again picks
  // up from the chunks already committed rather than starting over.
  const resumable = status === 'cancelled' && lastSend && lastSend.transferId === transfer.id;
  $('#resumeTransferButton').hidden = !resumable;
}

function render() {
  const ready = state?.runtime.ready === true;
  setControlsEnabled(ready);
  if (!bridgeApi) setRuntimeBanner('error', 'ต้องเปิดหน้านี้ผ่านแอป Nearo เพื่อใช้งานระบบรับส่งไฟล์');
  else if (state?.runtime.error) setRuntimeBanner('error', state.runtime.error);
  else if (!ready) setRuntimeBanner('', 'กำลังเริ่ม native runtime…');
  else if (state.runtime.status === 'ready-without-discovery') setRuntimeBanner('warning', 'ค้นหาอุปกรณ์ใกล้เคียงไม่ได้บนเครือข่ายนี้ — อนุญาต Local Network ในการตั้งค่าระบบ แล้วใช้ QR จับคู่ได้ตามปกติ');
  else $('#runtimeBanner').hidden = true;
  $('#deviceNameLabel').textContent = state?.device.name || 'อุปกรณ์นี้';
  const receiving = ready && state.device.discoverable;
  $('#receiveState').classList.toggle('ready', receiving);
  $('#receiveState').lastChild.textContent = receiving ? 'พร้อมรับ' : 'ไม่เปิดให้ค้นพบ';
  $('#receiveHelp').textContent = receiving ? 'เลือกชื่อนี้จากอีกเครื่อง หรือสแกน QR เมื่อค้นหาไม่เจอ' : 'เปิดการค้นพบในการตั้งค่าเพื่อรับไฟล์';
  renderFiles();
  renderPeers();
  renderPairing();
  renderIncomingOffer();
  renderTransfer();
  ensurePairingMaterial();
}

// The native runtime consumes its pairing window once a device is confirmed, so
// the receive tab has to ask for fresh material instead of waiting forever.
function ensurePairingMaterial() {
  if (currentMode !== 'receive' || !state?.runtime.ready || state.pairing) return;
  if (Date.now() - pairingRequestedAt < 5000) return;
  pairingRequestedAt = Date.now();
  bridgeCall('refreshPairing').then(refreshState).catch(showError);
}

function setMode(mode, syncUrl = true) {
  currentMode = mode;
  $$('[data-mode]').forEach((button) => {
    const active = button.dataset.mode === mode;
    button.classList.toggle('active', active);
    button.setAttribute('aria-selected', String(active));
    button.tabIndex = active ? 0 : -1;
  });
  $('#sendPanel').hidden = mode !== 'send';
  $('#receivePanel').hidden = mode !== 'receive';
  if (syncUrl) {
    const url = new URL(location.href);
    if (mode === 'receive') url.searchParams.set('mode', 'receive');
    else url.searchParams.delete('mode');
    window.history.replaceState(null, '', url);
  }
  ensurePairingMaterial();
}

$$('[data-mode]').forEach((button, index, tabs) => {
  button.addEventListener('click', () => setMode(button.dataset.mode));
  button.addEventListener('keydown', (event) => {
    if (!['ArrowLeft', 'ArrowRight'].includes(event.key)) return;
    event.preventDefault();
    const next = tabs[(index + (event.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length];
    setMode(next.dataset.mode);
    next.focus();
  });
});

function stopScanner() {
  if (scannerFrame) cancelAnimationFrame(scannerFrame);
  scannerFrame = null;
  cameraStream?.getTracks().forEach((track) => track.stop());
  cameraStream = null;
}

function openModal(markup, opener = document.activeElement) {
  stopScanner();
  returnFocus = opener instanceof HTMLElement ? opener : null;
  modalContent.innerHTML = markup;
  modalBackdrop.classList.add('open');
  modalBackdrop.setAttribute('aria-hidden', 'false');
  document.body.classList.add('modal-open');
  requestAnimationFrame(() => modal.focus());
}

function closeModal() {
  stopScanner();
  modalBackdrop.classList.remove('open');
  modalBackdrop.setAttribute('aria-hidden', 'true');
  document.body.classList.remove('modal-open');
  modalContent.innerHTML = '';
  returnFocus?.focus();
}

$('#modalClose').addEventListener('click', closeModal);
modalBackdrop.addEventListener('click', (event) => { if (event.target === modalBackdrop) closeModal(); });
document.addEventListener('keydown', (event) => {
  if (!modalBackdrop.classList.contains('open')) return;
  if (event.key === 'Escape') closeModal();
  if (event.key !== 'Tab') return;
  const focusable = $$('button:not([disabled]), input:not([disabled]), video[tabindex="0"]', modal);
  if (!focusable.length) return;
  const first = focusable[0];
  const last = focusable.at(-1);
  if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
  else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
});

function showToast(text) {
  $('#toastText').textContent = text;
  $('#toast').classList.add('show');
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => $('#toast').classList.remove('show'), 2600);
}

function showError(error) {
  const message = safeText(error?.message || error, 512) || 'เกิดข้อผิดพลาดจาก native runtime';
  showToast(message);
}

function releaseHandles(fileIds) {
  if (!fileIds.length || typeof bridgeApi?.releaseFiles !== 'function') return;
  bridgeCall('releaseFiles', { fileIds }).catch(() => {});
}

async function choose(method) {
  try {
    const result = await bridgeCall(method);
    const files = Array.isArray(result) ? result : result?.files;
    if (!Array.isArray(files)) throw new Error('Native file picker returned an invalid result');
    if (!files.length) return;
    // A new selection replaces the old one, so give its native handles back.
    const replaced = selectedFiles.map((file) => file.id);
    selectedFiles = files.slice(0, 4000).map(normalizeFile);
    renderFiles();
    releaseHandles(replaced);
  } catch (error) { showError(error); }
}

$('#chooseFilesButton').addEventListener('click', () => choose('pickFiles'));
$('#chooseFolderButton').addEventListener('click', () => choose('pickFolder'));

$('#clearFilesButton').addEventListener('click', async () => {
  const fileIds = selectedFiles.map((file) => file.id);
  selectedFiles = [];
  renderFiles();
  releaseHandles(fileIds);
});

$('#refreshButton').addEventListener('click', async (event) => {
  const button = event.currentTarget;
  button.classList.add('spinning');
  button.disabled = true;
  try { await bridgeCall('refreshPeers'); await refreshState(); }
  catch (error) { showError(error); }
  finally { button.classList.remove('spinning'); button.disabled = !state?.runtime.ready; }
});

$('#peerList').addEventListener('click', (event) => {
  const button = event.target.closest('.peer-row');
  if (!button) return;
  const peer = state?.peers.find((item) => item.id === button.dataset.peerId);
  if (!peer) return;
  if (!selectedFiles.length) { showToast('เลือกไฟล์ก่อนส่ง'); $('#chooseFilesButton').focus(); return; }
  openModal(`<div class="modal-heading"><h2 id="modalTitle">ส่งให้ ${escapeHtml(peer.name)}</h2><p>${selectedFiles.length} ไฟล์ · ${escapeHtml(formatBytes(selectedFiles.reduce((sum, file) => sum + file.size, 0)))}</p></div><div class="integrity-note">${icons.shield}<span>ปลายทางจะบันทึกไฟล์เมื่อ SHA-256 ใน authenticated manifest ตรงกันเท่านั้น</span></div>${peer.verificationCode ? `<div class="integrity-note">${icons.lock}<span>รหัสยืนยันอุปกรณ์ <strong translate="no">${escapeHtml(peer.verificationCode)}</strong> ต้องตรงกับที่แสดงบนเครื่องปลายทาง</span></div>` : ''}<div class="modal-actions"><button class="secondary-button" id="cancelSend" type="button">ยกเลิก</button><button class="primary-button" id="confirmSend" type="button">ส่งไฟล์</button></div>`);
  $('#cancelSend').addEventListener('click', closeModal);
  $('#confirmSend').addEventListener('click', async () => {
    const confirm = $('#confirmSend');
    confirm.disabled = true;
    try {
      const fileIds = selectedFiles.map((file) => file.id);
      await bridgeCall('sendFiles', { peerId: peer.id, fileIds });
      selectedFiles = [];
      closeModal();
      await refreshState();
      // Remember the handles so a cancelled transfer can be resumed, and let the
      // native side reclaim them if the user never does.
      lastSend = { peerId: peer.id, fileIds, transferId: state?.transfer?.id || null };
    } catch (error) { confirm.disabled = false; showError(error); }
  });
});

async function pairWith(payload) {
  await bridgeCall('pair', payload);
  closeModal();
  await refreshState();
  showToast('จับคู่อุปกรณ์แล้ว');
}

async function startQrScanner() {
  const status = $('#scanStatus');
  if (!('BarcodeDetector' in window) || !navigator.mediaDevices?.getUserMedia) { status.textContent = 'อุปกรณ์นี้ไม่รองรับการสแกนในเว็บ กรุณาใส่รหัสแทน'; return; }
  try {
    const formats = await BarcodeDetector.getSupportedFormats();
    if (!formats.includes('qr_code')) { status.textContent = 'อุปกรณ์นี้ไม่รองรับ QR กรุณาใส่รหัสแทน'; return; }
    cameraStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' } }, audio: false });
    const video = $('#cameraPreview');
    video.srcObject = cameraStream;
    video.classList.add('active');
    await video.play();
    $('#startScanner').hidden = true;
    status.textContent = 'หันกล้องไปที่ QR ของเครื่องผู้รับ';
    const detector = new BarcodeDetector({ formats: ['qr_code'] });
    const scan = async () => {
      if (!cameraStream) return;
      try {
        const result = (await detector.detect(video)).find((code) => code.rawValue.startsWith('nearo://pair/'));
        if (result) {
          stopScanner();
          status.textContent = 'พบ QR แล้ว กำลังตรวจสอบ…';
          try { await pairWith({ payload: result.rawValue }); }
          catch (error) { showError(error); }
          return;
        }
      } catch (error) { if (!cameraStream) return; }
      scannerFrame = requestAnimationFrame(scan);
    };
    scan();
  } catch { status.textContent = 'เปิดกล้องไม่สำเร็จ กรุณาอนุญาตกล้องหรือใส่รหัสแทน'; }
}

function showPairDialog() {
  openModal(`<div class="modal-heading"><h2 id="modalTitle">เชื่อมต่ออุปกรณ์</h2><p>สแกน QR ของเครื่องผู้รับ หรือวางลิงก์จับคู่ที่คัดลอกมา</p></div><div class="scan-area"><video id="cameraPreview" class="camera-preview" playsinline muted tabindex="0"></video><button class="secondary-button" id="startScanner" type="button">${icons.camera} เปิดกล้องสแกน QR</button><p class="scan-status" id="scanStatus" aria-live="polite">Nearo จะขอสิทธิ์กล้องเมื่อกดปุ่มเท่านั้น</p></div><div class="divider">หรือวางลิงก์จับคู่</div><form class="manual-form" id="manualPairForm"><input class="field-input" id="pairingLink" name="pairing-link" maxlength="131072" inputmode="text" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="วางลิงก์ nearo://pair/v1/…" aria-label="ลิงก์จับคู่" /><button class="primary-button" type="submit">เชื่อมต่อ</button></form>`);
  $('#startScanner').addEventListener('click', startQrScanner);
  $('#manualPairForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const entered = $('#pairingLink').value.trim();
    // Only the link works without a rendezvous service, so only the link is offered.
    if (!validPairingPayload(entered)) { showToast('ต้องเป็นลิงก์ที่ขึ้นต้นด้วย nearo://pair/v1/'); $('#pairingLink').focus(); return; }
    const submit = event.submitter;
    submit.disabled = true;
    try { await pairWith({ payload: entered }); }
    catch (error) { submit.disabled = false; showError(error); }
  });
}

$('#pairDeviceButton').addEventListener('click', showPairDialog);
$('#copyCodeButton').addEventListener('click', async () => {
  const payload = state?.pairing?.payload;
  if (!payload) return;
  try { await navigator.clipboard.writeText(payload); showToast('คัดลอกลิงก์จับคู่แล้ว'); }
  catch { showToast('คัดลอกไม่สำเร็จ กรุณาสแกน QR แทน'); }
});

function pairedListMarkup() {
  const peers = state?.peers ?? [];
  if (!peers.length) return '<div class="empty-state">ยังไม่มีอุปกรณ์ที่จับคู่</div>';
  return peers.map((peer) => `<div class="setting-row"><span class="setting-copy"><strong>${escapeHtml(peer.name)}</strong><small translate="no">${escapeHtml(peer.verificationCode || 'ยังส่งไปไม่ได้ · สแกน QR ของเครื่องนั้น')}</small></span><button class="text-button danger" type="button" data-forget-peer="${escapeHtml(peer.id)}">ลืมอุปกรณ์</button></div>`).join('');
}

function showSettings() {
  const device = state?.device;
  if (!device) return;
  openModal(`<div class="modal-heading"><h2 id="modalTitle">ตั้งค่าอุปกรณ์</h2></div><label class="field-label" for="deviceNameInput">ชื่ออุปกรณ์<input class="field-input" id="deviceNameInput" name="device-name" maxlength="80" autocomplete="off" spellcheck="false" value="${escapeHtml(device.name)}" /></label><div class="setting-list"><div class="setting-row"><span class="setting-copy"><strong>ให้คนใกล้เคียงค้นพบ</strong><small>แสดงเครื่องนี้ใน LAN เดียวกัน</small></span><label class="switch"><input id="discoverableInput" type="checkbox" aria-label="ให้คนใกล้เคียงค้นพบ" ${device.discoverable ? 'checked' : ''}><span></span></label></div><div class="setting-row"><span class="setting-copy"><strong>ถามก่อนรับทุกครั้ง</strong><small>ตรวจผู้ส่งและไฟล์ก่อนบันทึก</small></span><label class="switch"><input id="acceptanceInput" type="checkbox" aria-label="ถามก่อนรับทุกครั้ง" ${device.requireAcceptance ? 'checked' : ''}><span></span></label></div></div><div class="section-heading compact"><h3>อุปกรณ์ที่จับคู่ไว้</h3></div><div class="paired-list" id="pairedList">${pairedListMarkup()}</div><div class="modal-actions"><button class="primary-button" id="saveSettings" type="button">บันทึก</button></div>`);
  $('#pairedList').addEventListener('click', async (event) => {
    const button = event.target.closest('[data-forget-peer]');
    if (!button) return;
    button.disabled = true;
    try {
      await bridgeCall('forgetPeer', { peerId: button.dataset.forgetPeer });
      await refreshState();
      $('#pairedList').innerHTML = pairedListMarkup();
      showToast('ลบการจับคู่แล้ว');
    } catch (error) { button.disabled = false; showError(error); }
  });
  $('#saveSettings').addEventListener('click', async () => {
    const name = $('#deviceNameInput').value.trim();
    if (!name) { showToast('กรุณาใส่ชื่ออุปกรณ์'); $('#deviceNameInput').focus(); return; }
    const save = $('#saveSettings');
    save.disabled = true;
    try {
      await bridgeCall('updateSettings', { name, discoverable: $('#discoverableInput').checked, requireAcceptance: $('#acceptanceInput').checked });
      closeModal();
      await refreshState();
    } catch (error) { save.disabled = false; showError(error); }
  });
}

$('#settingsButton').addEventListener('click', showSettings);
$('#acceptOfferButton').addEventListener('click', async () => { if (!activeOfferId) return; try { await bridgeCall('acceptOffer', { offerId: activeOfferId }); await refreshState(); } catch (error) { showError(error); } });
$('#declineOfferButton').addEventListener('click', async () => { if (!activeOfferId) return; try { await bridgeCall('declineOffer', { offerId: activeOfferId }); await refreshState(); } catch (error) { showError(error); } });
$('#resumeTransferButton').addEventListener('click', async (event) => {
  if (!lastSend) return;
  const button = event.currentTarget;
  button.disabled = true;
  try {
    await bridgeCall('sendFiles', { peerId: lastSend.peerId, fileIds: lastSend.fileIds });
    await refreshState();
    lastSend = { ...lastSend, transferId: state?.transfer?.id || null };
  } catch (error) { showError(error); }
  finally { button.disabled = false; }
});

$('#cancelTransferButton').addEventListener('click', () => {
  const transferId = safeText(state?.transfer?.id, 128);
  if (!transferId) return;
  openModal(`<div class="modal-heading"><h2 id="modalTitle">ยกเลิกการส่ง?</h2><p>ไฟล์ที่ปลายทางยังตรวจสอบไม่เสร็จจะไม่ถูกบันทึก</p></div><div class="modal-actions"><button class="secondary-button" id="keepTransfer" type="button">ส่งต่อ</button><button class="primary-button" id="confirmCancel" type="button">ยกเลิกการส่ง</button></div>`);
  $('#keepTransfer').addEventListener('click', closeModal);
  $('#confirmCancel').addEventListener('click', async () => { try { await bridgeCall('cancelTransfer', { transferId }); closeModal(); await refreshState(); } catch (error) { showError(error); } });
});

function updatePairingTimer() {
  const expiresAt = state?.pairing?.expiresAt;
  if (!Number.isFinite(expiresAt)) { $('#pairTimer').textContent = '--:--'; return; }
  const remaining = Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000));
  $('#pairTimer').textContent = remaining ? `${Math.floor(remaining / 60).toString().padStart(2, '0')}:${(remaining % 60).toString().padStart(2, '0')}` : 'หมดอายุ';
  // An expired bundle must stop being offered for scanning, not just count to zero.
  if (!remaining && !$('#pairingCard').hidden) renderPairing();
}

setInterval(updatePairingTimer, 1000);

async function initialize() {
  if (!bridgeApi) { render(); return; }
  try {
    if (typeof bridgeApi.initialize === 'function') await bridgeCall('initialize');
    await refreshState();
    if (typeof bridgeApi.subscribe === 'function') {
      const subscription = await bridgeApi.subscribe((snapshot) => {
        try { state = normalizeState(snapshot); render(); }
        catch (error) { setRuntimeBanner('error', safeText(error?.message || error, 512)); }
      });
      if (typeof subscription === 'function') addEventListener('beforeunload', subscription, { once: true });
    } else {
      addEventListener('nearo:state', (event) => {
        try { state = normalizeState(event.detail); render(); }
        catch (error) { setRuntimeBanner('error', safeText(error?.message || error, 512)); }
      });
    }
  } catch (error) {
    state = normalizeState({ runtime: { ready: false, error: safeText(error?.message || error, 512) } });
    render();
  }
}

const initialMode = new URL(location.href).searchParams.get('mode') === 'receive' ? 'receive' : 'send';
setMode(initialMode, false);
addEventListener('popstate', () => setMode(new URL(location.href).searchParams.get('mode') === 'receive' ? 'receive' : 'send', false));
render();
initialize();

// The service worker exists for the browser preview. Inside the native shell it
// would sit between the app and its own bundled assets, so keep it out — and
// remove one that a previous build installed.
if ('serviceWorker' in navigator) {
  if (bridgeApi) navigator.serviceWorker.getRegistrations().then((registrations) => registrations.forEach((registration) => registration.unregister())).catch(() => {});
  else if (location.protocol !== 'file:') navigator.serviceWorker.register('./sw.js?v=8', { updateViaCache: 'none' }).catch(() => {});
}
