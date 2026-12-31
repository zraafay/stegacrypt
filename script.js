/* ==========================================================================
   StegaCrypt — Hide Secrets in Plain Sight
   Client-side LSB steganography · SHA-256 fingerprints · particle backdrop
   Format: 32-bit big-endian message length (bytes) followed by UTF-8 bytes,
   written LSB-first into the R, G, B channels of each pixel.
   ========================================================================== */

'use strict';

const MAX_FILE_BYTES = 25 * 1024 * 1024; // 25 MB
const HEADER_BITS = 32;

const state = {
  encode: { imageData: null, width: 0, height: 0, hash: '', name: '', size: 0, url: null, encodedUrl: null },
  decode: { imageData: null, width: 0, height: 0, hash: '', name: '', size: 0, url: null }
};

let toastTimer = null;

function $(id) {
  return document.getElementById(id);
}

/* ============================== INIT ============================== */

function init() {
  initCanvas();
  initTabs();
  setupDropzone('encode');
  setupDropzone('decode');

  $('messageInput').addEventListener('input', updateCapacity);
  $('encodeBtn').addEventListener('click', encodeMessage);
  $('decodeBtn').addEventListener('click', decodeMessage);
  $('encodeRemoveBtn').addEventListener('click', () => resetMode('encode'));
  $('decodeRemoveBtn').addEventListener('click', () => resetMode('decode'));

  // Copy buttons (hash chips, encoded hash, decoded message)
  document.addEventListener('click', (event) => {
    const btn = event.target && event.target.closest ? event.target.closest('[data-copy-target]') : null;
    if (!btn || btn.disabled) return;
    const target = $(btn.getAttribute('data-copy-target'));
    if (!target) return;
    const text = (target.textContent || '').trim();
    if (!text || text === '—') return;
    copyText(text, btn);
  });

  switchMode('encode');
  updateCapacity();
}

/* ============================== TABS ============================== */

function initTabs() {
  const tabs = Array.prototype.slice.call(document.querySelectorAll('.mode-tab'));
  tabs.forEach((tab) => {
    tab.addEventListener('click', () => switchMode(tab.dataset.mode));
    tab.addEventListener('keydown', (event) => {
      if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
      event.preventDefault();
      const next = tab.dataset.mode === 'encode' ? 'decode' : 'encode';
      switchMode(next);
      const nextTab = $(next === 'encode' ? 'encodeModeTab' : 'decodeModeTab');
      if (nextTab && typeof nextTab.focus === 'function') nextTab.focus();
    });
  });
}

function switchMode(mode) {
  if (mode !== 'encode' && mode !== 'decode') return;

  document.querySelectorAll('.mode-tab').forEach((tab) => {
    const active = tab.dataset.mode === mode;
    tab.classList.toggle('active', active);
    tab.setAttribute('aria-selected', active ? 'true' : 'false');
    tab.tabIndex = active ? 0 : -1;
  });

  ['encode', 'decode'].forEach((name) => {
    const panel = $(name + 'Panel');
    const active = name === mode;
    panel.classList.toggle('active', active);
    panel.hidden = !active;
  });
}

/* ============================== DROPZONES ============================== */

function setupDropzone(mode) {
  const zone = $(mode + 'Dropzone');
  const input = $(mode === 'encode' ? 'imageInput' : 'decodeImageInput');

  zone.addEventListener('click', (event) => {
    if (event.target === input) return;
    input.click();
  });

  zone.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      input.click();
    }
  });

  input.addEventListener('click', (event) => event.stopPropagation());

  input.addEventListener('change', () => {
    const file = input.files && input.files[0];
    input.value = '';
    if (file) loadImage(mode, file);
  });

  ['dragenter', 'dragover'].forEach((evt) => {
    zone.addEventListener(evt, (event) => {
      event.preventDefault();
      event.stopPropagation();
      zone.classList.add('drag-over');
    });
  });

  ['dragleave', 'dragend'].forEach((evt) => {
    zone.addEventListener(evt, (event) => {
      event.preventDefault();
      event.stopPropagation();
      zone.classList.remove('drag-over');
    });
  });

  zone.addEventListener('drop', (event) => {
    event.preventDefault();
    event.stopPropagation();
    zone.classList.remove('drag-over');
    const dt = event.dataTransfer;
    const file = dt && dt.files && dt.files[0];
    if (file) loadImage(mode, file);
  });
}

/* ============================== IMAGE LOADING ============================== */

function readArrayBuffer(file) {
  if (file && typeof file.arrayBuffer === 'function') return file.arrayBuffer();
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(new Error('Could not read that file.'));
    reader.readAsArrayBuffer(file);
  });
}

function loadImageElement(src) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error('That file could not be opened as an image.'));
    img.src = src;
  });
}

function isProbablyImage(file) {
  if (!file) return false;
  if (file.type && file.type.indexOf('image/') === 0) return true;
  return /\.(png|jpe?g|webp|gif|bmp)$/i.test(file.name || '');
}

async function loadImage(mode, file) {
  const zone = $(mode + 'Dropzone');

  if (!isProbablyImage(file)) {
    toast('Please choose an image file (PNG, JPG, WebP or GIF).', 'error');
    return;
  }
  if (file.size > MAX_FILE_BYTES) {
    toast('That image is larger than 25 MB. Please pick a smaller file.', 'error');
    return;
  }

  zone.classList.add('loading');
  zone.setAttribute('aria-busy', 'true');

  try {
    const buffer = await readArrayBuffer(file);
    const hash = await sha256Hex(new Uint8Array(buffer));
    const url = URL.createObjectURL(file);
    let img;
    try {
      img = await loadImageElement(url);
    } catch (err) {
      URL.revokeObjectURL(url);
      throw err;
    }

    const width = img.naturalWidth || img.width;
    const height = img.naturalHeight || img.height;
    if (!width || !height || width < 10 || height < 10) {
      URL.revokeObjectURL(url);
      throw new Error('Image is too small — please use one at least 10 × 10 pixels.');
    }

    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    if (!ctx) {
      URL.revokeObjectURL(url);
      throw new Error('Your browser could not read image pixels.');
    }
    ctx.drawImage(img, 0, 0);
    const imageData = ctx.getImageData(0, 0, width, height);

    const st = state[mode];
    if (st.url) URL.revokeObjectURL(st.url);
    if (mode === 'encode' && st.encodedUrl) {
      URL.revokeObjectURL(st.encodedUrl);
      st.encodedUrl = null;
    }

    st.imageData = imageData;
    st.width = width;
    st.height = height;
    st.hash = hash;
    st.name = file.name || 'image';
    st.size = file.size || 0;
    st.url = url;

    const prefix = mode;
    $(prefix + 'PreviewImg').src = url;
    $(prefix + 'FileName').textContent = st.name;
    $(prefix + 'FileMeta').textContent = width + ' × ' + height + ' px · ' + formatBytes(st.size);
    $(mode === 'encode' ? 'originalHash' : 'decodeImageHash').textContent = hash;
    $(prefix + 'Preview').hidden = false;

    if (mode === 'encode') {
      $('encodeResult').hidden = true;
      updateCapacity();
    } else {
      $('decodeResult').hidden = true;
    }

    toast('Image loaded — SHA-256 fingerprint ready.', 'success');
  } catch (err) {
    toast(err && err.message ? err.message : 'Could not load that image.', 'error');
  } finally {
    zone.classList.remove('loading');
    zone.setAttribute('aria-busy', 'false');
  }
}

function resetMode(mode) {
  const st = state[mode];

  ['url', 'encodedUrl'].forEach((key) => {
    if (st[key]) {
      URL.revokeObjectURL(st[key]);
      st[key] = null;
    }
  });

  st.imageData = null;
  st.width = 0;
  st.height = 0;
  st.hash = '';
  st.name = '';
  st.size = 0;

  $(mode + 'Preview').hidden = true;
  $(mode + 'PreviewImg').src = '';

  if (mode === 'encode') {
    $('encodeResult').hidden = true;
    $('encodeStatusDot').classList.remove('error');
    updateCapacity();
  } else {
    $('decodeResult').hidden = true;
    $('decodedMessage').textContent = '';
    $('decodeResultHash').textContent = '—';
    $('copyMessageBtn').disabled = false;
  }
}

/* ============================== CAPACITY ============================== */

function updateCapacity() {
  const text = $('messageInput').value || '';
  const bytes = new TextEncoder().encode(text);
  $('charCount').textContent = bytes.length + (bytes.length === 1 ? ' byte' : ' bytes');

  const info = $('capacityInfo');
  const s = state.encode;
  info.classList.remove('warn', 'over');

  if (!s.imageData) {
    info.textContent = 'Upload an image to see capacity';
    return;
  }

  const totalBits = s.width * s.height * 3;
  const maxBytes = Math.max(0, Math.floor((totalBits - HEADER_BITS) / 8));

  if (bytes.length > maxBytes) {
    info.classList.add('over');
    info.textContent = bytes.length + ' / ' + maxBytes + ' bytes — message too long';
  } else {
    if (maxBytes > 0 && bytes.length > maxBytes * 0.8) info.classList.add('warn');
    info.textContent = bytes.length + ' / ' + maxBytes + ' bytes usable';
  }
}

/* ============================== ENCODE ============================== */

async function encodeMessage() {
  const s = state.encode;

  if (!s.imageData) {
    toast('Upload a cover image first.', 'error');
    return;
  }

  const message = $('messageInput').value || '';
  if (!message) {
    toast('Type a secret message to hide first.', 'error');
    if (typeof $('messageInput').focus === 'function') $('messageInput').focus();
    return;
  }

  const bytes = new TextEncoder().encode(message);
  const totalBits = s.width * s.height * 3;
  const neededBits = HEADER_BITS + bytes.length * 8;
  const maxBytes = Math.max(0, Math.floor((totalBits - HEADER_BITS) / 8));

  if (neededBits > totalBits) {
    toast('Message is too long for this image — max ' + maxBytes + ' bytes at this resolution.', 'error');
    return;
  }

  setBusy('encodeBtn', true, 'Encoding…');

  try {
    const data = new Uint8ClampedArray(s.imageData.data);
    let bitPos = 0;

    const writeBit = (bit) => {
      const pixel = Math.floor(bitPos / 3);
      const channel = bitPos % 3;
      const index = pixel * 4 + channel;
      data[index] = (data[index] & 0xFE) | bit;
      bitPos++;
    };

    // 32-bit big-endian length prefix
    for (let i = 31; i >= 0; i--) writeBit((bytes.length >>> i) & 1);
    // UTF-8 message bytes, most significant bit first
    for (let i = 0; i < bytes.length; i++) {
      for (let j = 7; j >= 0; j--) writeBit((bytes[i] >>> j) & 1);
    }

    const canvas = document.createElement('canvas');
    canvas.width = s.width;
    canvas.height = s.height;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    if (!ctx) throw new Error('Your browser could not write image pixels.');
    ctx.putImageData(new ImageData(data, s.width, s.height), 0, 0);

    const blob = await new Promise((resolve, reject) => {
      canvas.toBlob((result) => {
        if (result) resolve(result);
        else reject(new Error('Could not export the encoded image as PNG.'));
      }, 'image/png');
    });

    const encodedBytes = new Uint8Array(await blob.arrayBuffer());
    const encodedHash = await sha256Hex(encodedBytes);

    if (s.encodedUrl) URL.revokeObjectURL(s.encodedUrl);
    const url = URL.createObjectURL(blob);
    s.encodedUrl = url;

    $('originalHashResult').textContent = s.hash;
    $('encodedHash').textContent = encodedHash;
    $('encodedPreview').src = url;
    $('encodedMeta').textContent = s.width + ' × ' + s.height + ' px · ' + formatBytes(blob.size) + ' · PNG';
    $('downloadBtn').href = url;
    $('downloadBtn').download = 'stegacrypt-encoded.png';
    $('encodeStatusDot').classList.remove('error');
    $('encodeStatusText').textContent = 'Hidden ' + bytes.length + (bytes.length === 1 ? ' byte' : ' bytes') + ' inside the image';

    const card = $('encodeResult');
    card.hidden = false;
    if (typeof card.scrollIntoView === 'function') {
      card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }

    toast('Message encoded successfully — download the PNG below.', 'success');
  } catch (err) {
    toast(err && err.message ? err.message : 'Encoding failed.', 'error');
  } finally {
    setBusy('encodeBtn', false, 'Encode Message');
  }
}

/* ============================== DECODE ============================== */

async function decodeMessage() {
  const s = state.decode;

  if (!s.imageData) {
    toast('Upload an image to decode first.', 'error');
    return;
  }

  setBusy('decodeBtn', true, 'Decoding…');

  try {
    const data = s.imageData.data;
    const totalBits = s.width * s.height * 3;
    const maxBytes = Math.max(0, Math.floor((totalBits - HEADER_BITS) / 8));
    let bitPos = 0;

    const readBit = () => {
      const pixel = Math.floor(bitPos / 3);
      const channel = bitPos % 3;
      bitPos++;
      return data[pixel * 4 + channel] & 1;
    };

    let length = 0;
    for (let i = 0; i < HEADER_BITS; i++) length = length * 2 + readBit();

    if (length <= 0 || length > maxBytes) {
      throw new Error('No hidden message found in this image.');
    }

    const bytes = new Uint8Array(length);
    for (let i = 0; i < length; i++) {
      let value = 0;
      for (let j = 0; j < 8; j++) value = (value << 1) | readBit();
      bytes[i] = value;
    }

    let message;
    try {
      message = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch (err) {
      throw new Error('No valid hidden message found in this image.');
    }

    showDecodeResult(true, 'Hidden message extracted', message, s.hash);
    toast('Message decoded successfully.', 'success');
  } catch (err) {
    const message = err && err.message ? err.message : 'Could not decode this image.';
    showDecodeResult(false, message, '', s.hash);
    toast(message, 'error');
  } finally {
    setBusy('decodeBtn', false, 'Decode Image');
  }
}

function showDecodeResult(ok, statusText, message, hash) {
  const card = $('decodeResult');
  card.hidden = false;
  card.classList.toggle('is-error', !ok);
  $('resultDot').classList.toggle('error', !ok);
  $('resultStatus').textContent = statusText;
  $('decodedMessage').textContent = ok ? message : 'Nothing could be extracted from this image.';
  $('decodeResultHash').textContent = hash || '—';
  $('copyMessageBtn').disabled = !ok;

  if (typeof card.scrollIntoView === 'function') {
    card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }
}

/* ============================== SHA-256 ============================== */

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

function sha256Fallback(bytes) {
  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ]);

  const len = bytes.length;
  const bitLen = len * 8;
  const paddedLen = (((len + 9 + 63) >> 6) << 6);
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[len] = 0x80;

  const view = new DataView(padded.buffer);
  const highBits = Math.floor(bitLen / 0x100000000);
  const lowBits = bitLen >>> 0;
  view.setUint32(paddedLen - 8, highBits);
  view.setUint32(paddedLen - 4, lowBits);

  const w = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(offset + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];

    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (hh + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      hh = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h[0] = (h[0] + a) >>> 0;
    h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0;
    h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0;
    h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0;
    h[7] = (h[7] + hh) >>> 0;
  }

  let out = '';
  for (let i = 0; i < 8; i++) out += h[i].toString(16).padStart(8, '0');
  return out;
}

async function sha256Hex(bytes) {
  try {
    if (typeof crypto !== 'undefined' && crypto.subtle && typeof crypto.subtle.digest === 'function') {
      const buffer = await crypto.subtle.digest('SHA-256', bytes);
      let out = '';
      const view = new Uint8Array(buffer);
      for (let i = 0; i < view.length; i++) out += view[i].toString(16).padStart(2, '0');
      return out;
    }
  } catch (err) {
    // Insecure context or blocked Web Crypto — fall back to pure JS below.
  }
  return sha256Fallback(bytes);
}

/* ============================== HELPERS ============================== */

function formatBytes(n) {
  if (!n || n < 0) return '0 B';
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
  return (n / (1024 * 1024)).toFixed(1) + ' MB';
}

function setBusy(buttonId, busy, label) {
  const btn = $(buttonId);
  btn.disabled = busy;
  btn.classList.toggle('loading', busy);
  btn.setAttribute('aria-busy', busy ? 'true' : 'false');
  const textEl = btn.querySelector('.btn-text');
  if (textEl) textEl.textContent = label;
}

function toast(message, type) {
  const el = $('toast');
  if (!el) return;
  el.textContent = message;
  el.className = 'toast show' + (type === 'error' ? ' error' : '');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    el.className = 'toast' + (type === 'error' ? ' error' : '');
  }, 3400);
}

async function copyText(text, btn) {
  let ok = false;
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(text);
      ok = true;
    }
  } catch (err) {
    ok = false;
  }

  if (!ok) {
    try {
      const helper = document.createElement('textarea');
      helper.value = text;
      helper.setAttribute('readonly', '');
      helper.style.position = 'fixed';
      helper.style.opacity = '0';
      document.body.appendChild(helper);
      helper.select();
      ok = document.execCommand('copy');
      document.body.removeChild(helper);
    } catch (err) {
      ok = false;
    }
  }

  if (!ok) {
    toast('Could not copy automatically — select the text and copy it manually.', 'error');
    return;
  }

  toast('Copied to clipboard.', 'success');

  if (btn) {
    const label = btn.textContent;
    btn.classList.add('copied');
    btn.textContent = 'Copied';
    setTimeout(() => {
      btn.classList.remove('copied');
      btn.textContent = label;
    }, 1400);
  }
}

/* ============================== PARTICLE BACKGROUND ============================== */

function initCanvas() {
  const canvas = $('bgCanvas');
  if (!canvas || typeof canvas.getContext !== 'function') return;

  let ctx;
  try {
    ctx = canvas.getContext('2d');
  } catch (err) {
    return;
  }
  if (!ctx) return;

  let width = 0;
  let height = 0;
  let particles = [];
  const pointer = { x: -9999, y: -9999 };
  const prefersReduced = typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function spawnParticle() {
    return {
      x: Math.random() * width,
      y: Math.random() * height,
      vx: (Math.random() - 0.5) * 0.34,
      vy: (Math.random() - 0.5) * 0.34,
      r: Math.random() * 1.7 + 0.8,
      alpha: Math.random() * 0.45 + 0.25,
      phase: Math.random() * Math.PI * 2
    };
  }

  function resize() {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.max(1, Math.floor(width * dpr));
    canvas.height = Math.max(1, Math.floor(height * dpr));
    canvas.style.width = width + 'px';
    canvas.style.height = height + 'px';
    if (typeof ctx.setTransform === 'function') ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const count = Math.max(26, Math.min(84, Math.floor((width * height) / 19000)));
    particles = [];
    for (let i = 0; i < count; i++) particles.push(spawnParticle());
  }

  function drawFrame() {
    ctx.clearRect(0, 0, width, height);

    const linkDistance = 132;
    const linkDistanceSq = linkDistance * linkDistance;
    const pointerDistance = 180;

    for (let i = 0; i < particles.length; i++) {
      const p = particles[i];

      if (!prefersReduced) {
        p.x += p.vx;
        p.y += p.vy;
        p.phase += 0.014;
      }

      if (p.x < -24) p.x = width + 24;
      else if (p.x > width + 24) p.x = -24;
      if (p.y < -24) p.y = height + 24;
      else if (p.y > height + 24) p.y = -24;

      for (let j = i + 1; j < particles.length; j++) {
        const q = particles[j];
        const dx = p.x - q.x;
        const dy = p.y - q.y;
        const distSq = dx * dx + dy * dy;
        if (distSq < linkDistanceSq) {
          const alpha = (1 - Math.sqrt(distSq) / linkDistance) * 0.16;
          ctx.strokeStyle = 'rgba(0, 255, 136, ' + alpha.toFixed(3) + ')';
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.moveTo(p.x, p.y);
          ctx.lineTo(q.x, q.y);
          ctx.stroke();
        }
      }

      const pdx = p.x - pointer.x;
      const pdy = p.y - pointer.y;
      const pdistSq = pdx * pdx + pdy * pdy;
      if (pdistSq < pointerDistance * pointerDistance) {
        const alpha = (1 - Math.sqrt(pdistSq) / pointerDistance) * 0.3;
        ctx.strokeStyle = 'rgba(34, 211, 238, ' + alpha.toFixed(3) + ')';
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(p.x, p.y);
        ctx.lineTo(pointer.x, pointer.y);
        ctx.stroke();
      }

      const twinkle = 0.36 + Math.sin(p.phase) * 0.16;
      const dotAlpha = Math.max(0.12, p.alpha * twinkle);
      ctx.beginPath();
      ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
      ctx.fillStyle = 'rgba(0, 255, 136, ' + dotAlpha.toFixed(3) + ')';
      ctx.fill();
    }
  }

  function loop() {
    drawFrame();
    window.requestAnimationFrame(loop);
  }

  resize();
  drawFrame();

  window.addEventListener('resize', () => {
    resize();
    drawFrame();
  });

  window.addEventListener('pointermove', (event) => {
    pointer.x = event.clientX;
    pointer.y = event.clientY;
  }, { passive: true });

  window.addEventListener('pointerleave', () => {
    pointer.x = -9999;
    pointer.y = -9999;
  });

  if (!prefersReduced) window.requestAnimationFrame(loop);
}

/* ============================== BOOT ============================== */

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', init);
} else {
  init();
}

// Small public surface (handy for debugging and automated tests)
window.StegaCrypt = {
  init: init,
  switchMode: switchMode,
  loadImage: loadImage,
  encode: encodeMessage,
  decode: decodeMessage,
  resetMode: resetMode,
  sha256: sha256Hex,
  sha256Fallback: sha256Fallback,
  state: state
};
