const CACHE = 'postroom-ui-44';
const shell = ['/', '/desk/backup-ui.js', '/desk/rescue.js', '/desk/getting-started.js', '/desk/peer.js', '/desk/library.js', '/desk/continuity.js', '/desk/maintenance.js', '/desk/vault.js', '/desk/privacy.js', '/desk/filter.js', '/desk/attachments.js', '/desk/device.js', '/desk/style.css','/desk/workspace.css','/desk/workspace.js', '/desk/app.js', '/desk/ai-tools.js', '/desk/ai-panel.js', '/desk/ai-mail.js','/desk/mailbox.js','/desk/block.js', '/desk/direct.js', '/desk/lab.js','/desk/paths.js','/desk/native.js', '/desk/receipt.js', '/favicon.svg', '/desk/sky.jpg'];
self.addEventListener('install', event => {
 event.waitUntil(caches.open(CACHE).then(cache => cache.addAll(shell)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', event => {
 event.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k.startsWith('postroom-ui-') && k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', event => {
 const url = new URL(event.request.url);
 if (event.request.method !== 'GET' || url.origin !== self.location.origin || !shell.includes(url.pathname)) return;
 event.respondWith(fetch(event.request).catch(() => caches.match(url.pathname)));
});
