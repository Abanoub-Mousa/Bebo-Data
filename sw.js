// Bebo Data service worker: receives Web Push notifications even when the app is closed.
const WORKER_URL = "https://bebo-data-notifications.tgptesla.workers.dev";
const VAPID_PUBLIC_KEY = "BBpc58tYJCDYQWbq8ULdZke1UDO4JkQVhzsRNGULxSZYQtK8SHp1ytsRTekSTNA701o-WOmCO2a05NH6WiTCdGc";

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("push", (event) => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch (e) { data = {}; }
  const title = data.title || "Bebo Data";
  const options = {
    body: data.body || "",
    tag: data.tag || "bebo-data",
    dir: "rtl",
    lang: "ar",
    icon: "icon.svg",
    badge: "icon.svg",
    data: { url: data.url || self.registration.scope },
  };
  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const target = (event.notification.data && event.notification.data.url) || self.registration.scope;
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        if (client.url.startsWith(self.registration.scope) && "focus" in client) {
          if ("navigate" in client) client.navigate(target);
          return client.focus();
        }
      }
      return self.clients.openWindow(target);
    })
  );
});

// If the browser rotates the subscription, re-subscribe and tell the Worker.
self.addEventListener("pushsubscriptionchange", (event) => {
  event.waitUntil((async () => {
    try {
      const key = Uint8Array.from(
        atob(VAPID_PUBLIC_KEY.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - VAPID_PUBLIC_KEY.length % 4) % 4)),
        (c) => c.charCodeAt(0));
      const sub = await self.registration.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: key,
      });
      await fetch(WORKER_URL + "/subscribe", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(sub),
      });
    } catch (e) { /* user can re-enable from the app button */ }
  })());
});
