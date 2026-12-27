// Desen Studio preview — service worker.
// Every app file is published AES-256-GCM encrypted under a hashed name. This worker
// intercepts requests inside its scope, fetches the encrypted blob and decrypts it with
// the key the visitor unlocked on the login page (kept in IndexedDB as a non-extractable key).
const DB = 'desen-preview', STORE = 'k';
const TYPES = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8',
  json: 'application/json', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', svg: 'image/svg+xml', webp: 'image/webp', ttf: 'font/ttf' };
const PUBLIC = new Set(['', 'index.html', '404.html', 'sw.js', 'manifest.json', '.nojekyll']);

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

function idbGet(key) {
  return new Promise((res) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => {
      const q = r.result.transaction(STORE, 'readonly').objectStore(STORE).get(key);
      q.onsuccess = () => res(q.result || null); q.onerror = () => res(null);
    };
    r.onerror = () => res(null);
  });
}

// Re-read on every page load so a new deploy (new file names) is picked up at once.
let manifest = null;
async function getManifest(fresh) {
  if (!manifest || fresh) manifest = await (await fetch(new URL('manifest.json', self.registration.scope), { cache: 'no-store' })).json();
  return manifest;
}
async function hashName(salt, path) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(salt + ':' + path));
  return [...new Uint8Array(d)].slice(0, 16).map((b) => b.toString(16).padStart(2, '0')).join('');
}

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  const scope = new URL(self.registration.scope);
  if (url.origin !== scope.origin || !url.pathname.startsWith(scope.pathname) || event.request.method !== 'GET') return;
  let rel = decodeURIComponent(url.pathname.slice(scope.pathname.length));
  if (PUBLIC.has(rel) || rel.startsWith('enc/')) return;
  if (rel === '' || rel.endsWith('/')) rel += 'index.html';
  event.respondWith(serve(rel, url, event.request.mode === 'navigate'));
});

async function serve(rel, url, navigate) {
  const key = await idbGet('key');
  const m = await getManifest(navigate);
  const back = new URL(self.registration.scope); back.searchParams.set('next', url.pathname.slice(new URL(self.registration.scope).pathname.length) + url.search + url.hash);
  if (!key || key.keyId !== m.keyId) return Response.redirect(back.href, 302);
  const path = rel;
  const res = await fetch(new URL('enc/' + (await hashName(m.salt, path)), self.registration.scope));
  if (!res.ok) {
    // "admin" → "admin/" if that folder exists
    const dir = await fetch(new URL('enc/' + (await hashName(m.salt, path + '/index.html')), self.registration.scope), { method: 'HEAD' });
    if (dir.ok) return Response.redirect(url.href + '/', 302);
    return new Response('Not found', { status: 404 });
  }
  const buf = new Uint8Array(await res.arrayBuffer());
  try {
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, key.key, buf.slice(12));
    const ext = path.split('.').pop().toLowerCase();
    return new Response(plain, { headers: { 'Content-Type': TYPES[ext] || 'application/octet-stream', 'Cache-Control': 'no-store' } });
  } catch {
    return Response.redirect(back.href, 302); // wrong / stale key
  }
}
