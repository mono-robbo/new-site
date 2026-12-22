// Opens the locked preview: every file here is encrypted, and this unlocks each one as the page asks for it, films in pieces so they stream and seek.
const BASE = '/new-site/', OPEN = /^(sw\.js|lock\.json|index\.bin|f\/[0-9a-f]{32}\.bin)$/; let state = null;
self.addEventListener('install', () => self.skipWaiting()); self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
const store = (mode, run) => new Promise((ok, no) => { const q = indexedDB.open('mono-preview', 1); q.onupgradeneeded = () => q.result.createObjectStore('keys'); q.onerror = () => no(q.error); q.onsuccess = () => { const t = q.result.transaction('keys', mode), r = run(t.objectStore('keys')); t.oncomplete = () => { q.result.close(); ok(r.result) }; t.onerror = t.onabort = () => no(t.error) } });
const forget = async () => { state = null; await store('readwrite', s => s.delete('lock')).catch(() => {}) };
// the host now and then answers 503 for a moment: try again before giving up
const pull = async (u, o) => { for (let i = 0; ; i++) { try { const r = await fetch(u, o); if (i > 2 || r.status < 500 && r.status !== 429) return r } catch (err) { if (i > 2) throw err } await new Promise(k => setTimeout(k, 250 * 2 ** i)) } };
const use = (raw, name) => crypto.subtle.importKey('raw', raw, name, false, ['decrypt']);
const load = async fresh => {
  if (state && !fresh) return state; const k = await store('readonly', s => s.get('lock')).catch(() => null); if (!k) return state = null; if (k.until < Date.now()) { await forget(); return null }
  let b; try { const r = await pull(BASE + 'index.bin', {cache: 'no-cache'}); if (!r.ok) throw 0; b = await r.arrayBuffer() } catch { return state }
  try { const t = await crypto.subtle.decrypt({name: 'AES-GCM', iv: b.slice(0, 12)}, await use(k.index, 'AES-GCM'), b.slice(12)); return state = {files: JSON.parse(new TextDecoder().decode(t)).files, key: await use(k.files, 'AES-CTR')} } catch { await forget(); return null }   // locked again with a new key
};
const plain = (key, nonce, at, data) => { const c = new Uint8Array(16); c.set(nonce); new DataView(c.buffer).setBigUint64(8, BigInt(at / 16)); return crypto.subtle.decrypt({name: 'AES-CTR', counter: c, length: 64}, key, data) };
const answer = async e => {
  const u = new URL(e.request.url), go = e.request.mode === 'navigate'; if (go && u.search === '?lock') { await forget(); return Response.redirect(BASE, 302) }
  const s = await load(go); if (!s) return fetch(e.request);
  let p = decodeURIComponent(u.pathname.slice(BASE.length)) || 'index.html', status = 200, f = s.files[p] || s.files[p + '.html'] || s.files[p.replace(/\/?$/, '/index.html')]; if (!f) { if (!go) return new Response('', {status: 404}); f = s.files['404.html']; status = 404 }
  const [name, size, type, n64] = f, nonce = Uint8Array.from(atob(n64), c => c.charCodeAt(0)), m = /^bytes=(\d*)-(\d*)$/.exec(e.request.headers.get('range') || ''); let a = 0, b = size - 1;
  if (m && (m[1] || m[2])) { if (!m[1]) a = Math.max(0, size - +m[2]); else { a = +m[1]; if (m[2]) b = Math.min(b, +m[2]) } if (a > b) return new Response(null, {status: 416, headers: {'Content-Range': 'bytes */' + size}}); status = 206 }
  const head = {'Content-Type': type, 'Content-Length': b - a + 1, 'Accept-Ranges': 'bytes', ...(status === 206 ? {'Content-Range': `bytes ${a}-${b}/${size}`} : {})}; if (e.request.method === 'HEAD') return new Response(null, {status, headers: head});
  const from = a - a % 16, part = from > 0 || b < size - 1, r = await pull(BASE + 'f/' + name + '.bin', part ? {headers: {Range: `bytes=${from}-${b}`}} : {}); if (!r.ok) return new Response('', {status: 502}); const whole = part && r.status !== 206;
  if (whole || b - from < 1 << 20) { let d = await r.arrayBuffer(); if (whole) d = d.slice(from, b + 1); return new Response(new Uint8Array(await plain(s.key, nonce, from, d)).subarray(a - from), {status, headers: head}) }
  // a long piece: unlock it as it arrives, and keep this worker awake until the last byte
  const read = r.body.getReader(); let at = from, lead = a - from, keep = new Uint8Array(0), end; e.waitUntil(new Promise(ok => end = ok));
  return new Response(new ReadableStream({
    async pull(c) { try { for (;;) { const {done, value} = await read.read(); let d = keep; if (value) { d = new Uint8Array(keep.length + value.length); d.set(keep); d.set(value, keep.length) } const n = done ? d.length : d.length - d.length % 16; let out = null;
      if (n) { out = new Uint8Array(await plain(s.key, nonce, at, d.subarray(0, n))); at += n; if (lead) { out = out.subarray(lead); lead = 0 } } keep = d.slice(n); if (out && out.length) c.enqueue(out); if (done) { c.close(); end(); return } if (out) return } } catch (err) { end(); c.error(err) } },
    cancel() { end(); return read.cancel() }
  }), {status, headers: head});
};
self.addEventListener('fetch', e => { const u = new URL(e.request.url); if (u.origin !== self.location.origin || !u.pathname.startsWith(BASE) || !/^(GET|HEAD)$/.test(e.request.method) || OPEN.test(u.pathname.slice(BASE.length))) return; e.respondWith(answer(e)) });
