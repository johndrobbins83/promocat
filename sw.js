// PromoCat Service Worker — push notifications + no caching

self.addEventListener('install', e => {
  self.skipWaiting();
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys().then(keys => Promise.all(keys.map(k => caches.delete(k))))
    .then(() => self.clients.claim())
  );
});

// No fetch handler — let everything go to network directly

// ── Push notification handler ──
self.addEventListener('push', e => {
  if (!e.data) return;
  let data = {};
  try { data = e.data.json(); } catch(err) { data = { title: 'PromoCat', body: e.data.text() }; }

  const title   = data.title || 'PromoCat';
  const options = {
    body:    data.body    || '',
    icon:    data.icon    || '/icons/icon-192.png',
    badge:   data.badge   || '/icons/badge-96.png',
    tag:     data.tag     || 'promocat-notif',
    data:    data.url     ? { url: data.url } : {},
    vibrate: [100, 50, 100],
    renotify: !!data.renotify,
  };

  e.waitUntil(self.registration.showNotification(title, options));
});

// ── Click handler — open/focus the app ──
self.addEventListener('notificationclick', e => {
  e.notification.close();
  const url = e.notification.data?.url || '/';
  e.waitUntil(
    clients.matchAll({ type: 'window', includeUncontrolled: true }).then(clientList => {
      // If app is already open, focus it
      for (const client of clientList) {
        if (client.url.includes(self.location.origin) && 'focus' in client) {
          if (url !== '/') client.postMessage({ type: 'open', url });
          return client.focus();
        }
      }
      // Otherwise open a new window
      if (clients.openWindow) return clients.openWindow(url);
    })
  );
});
