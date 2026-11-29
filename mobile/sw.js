/* שומר את מעטפת האפליקציה כדי שתיפתח מיד גם ברשת חלשה. הנתונים תמיד נטענים טריים מהשרת. */
const CACHE = 'luach-app-v10';
const SHELL = ['/app/', '/app/jsqr.js', '/app/icon-192.png', '/app/icon-512.png', '/app/manifest.webmanifest'];
self.addEventListener('install', e => { e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting())); });
self.addEventListener('activate', e => { e.waitUntil(caches.keys().then(k => Promise.all(k.filter(x => x !== CACHE).map(x => caches.delete(x)))).then(() => self.clients.claim())); });
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin || !u.pathname.startsWith('/app')) return;
  e.respondWith(fetch(e.request).then(r => { const cp = r.clone(); caches.open(CACHE).then(c => c.put(u.pathname, cp)); return r; }).catch(() => caches.match(u.pathname).then(r => r || caches.match('/app/'))));
});
