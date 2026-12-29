// Bebo Data — push notification server (Cloudflare Worker)
// Paste this whole file into the Worker (Edit code -> select all -> paste -> Deploy).
//
// Required setup in Cloudflare dashboard:
// 1) KV namespace bound to this Worker with variable name: SUBS
// 2) Secrets (Settings -> Variables and Secrets -> Add -> Secret):
//      VAPID_PRIVATE_KEY   (private key value given to Bebo separately, never in repo)
//      ADMIN_SECRET        (secret value given to Bebo separately, never in repo)
// 3) Optional plain variable: VAPID_SUBJECT = mailto:you@example.com
// 4) Optional Cron Trigger (Settings -> Triggers -> Cron Triggers): */15 * * * *
//    so scheduled study reminders stored via POST /reminders are sent on time.

const VAPID_PUBLIC_KEY = "BBpc58tYJCDYQWbq8ULdZke1UDO4JkQVhzsRNGULxSZYQtK8SHp1ytsRTekSTNA701o-WOmCO2a05NH6WiTCdGc";
const ALLOWED_ORIGIN = "https://abanoub-mousa.github.io";
const APP_URL = "https://abanoub-mousa.github.io/Bebo-Data/";

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type,Authorization",
    "Access-Control-Max-Age": "86400",
  };
}
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...corsHeaders() },
  });
}
const enc = new TextEncoder();
function b64urlEncode(bytes) {
  let s = "";
  const b = new Uint8Array(bytes);
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(str) {
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4) str += "=";
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function concatBytes(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
function isAdmin(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  return !!env.ADMIN_SECRET && timingSafeEqual(token, env.ADMIN_SECRET);
}

// ---- VAPID JWT (ES256) ----
async function vapidJwt(endpoint, env) {
  const aud = new URL(endpoint).origin;
  const header = b64urlEncode(enc.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const payload = b64urlEncode(enc.encode(JSON.stringify({
    aud,
    exp: Math.floor(Date.now() / 1000) + 12 * 3600,
    sub: env.VAPID_SUBJECT || "mailto:bebo-data@example.com",
  })));
  const pub = b64urlDecode(VAPID_PUBLIC_KEY); // 0x04 || x(32) || y(32)
  const jwk = {
    kty: "EC", crv: "P-256",
    x: b64urlEncode(pub.slice(1, 33)),
    y: b64urlEncode(pub.slice(33, 65)),
    d: env.VAPID_PRIVATE_KEY,
  };
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, enc.encode(header + "." + payload));
  return header + "." + payload + "." + b64urlEncode(new Uint8Array(sig));
}

// ---- Payload encryption: aes128gcm (RFC 8291) ----
async function hkdf(ikm, salt, info, length) {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info }, key, length * 8);
  return new Uint8Array(bits);
}
async function encryptPayload(subscription, plaintext) {
  const clientPub = b64urlDecode(subscription.keys.p256dh);
  const authSecret = b64urlDecode(subscription.keys.auth);
  const serverKeys = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const serverPub = new Uint8Array(await crypto.subtle.exportKey("raw", serverKeys.publicKey));
  const clientKey = await crypto.subtle.importKey("raw", clientPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits(
    { name: "ECDH", public: clientKey }, serverKeys.privateKey, 256));
  const keyInfo = concatBytes(enc.encode("WebPush: info\0"), clientPub, serverPub);
  const ikm = await hkdf(shared, authSecret, keyInfo, 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(ikm, salt, enc.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(ikm, salt, enc.encode("Content-Encoding: nonce\0"), 12);
  const aesKey = await crypto.subtle.importKey("raw", cek, { name: "AES-GCM" }, false, ["encrypt"]);
  const padded = concatBytes(enc.encode(plaintext), new Uint8Array([2])); // final-record delimiter
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, tagLength: 128 }, aesKey, padded));
  const rs = new Uint8Array(4);
  new DataView(rs.buffer).setUint32(0, 4096);
  return concatBytes(salt, rs, new Uint8Array([serverPub.length]), serverPub, ciphertext);
}

async function sendPush(subscription, payloadObj, env) {
  const body = await encryptPayload(subscription, JSON.stringify(payloadObj));
  const jwt = await vapidJwt(subscription.endpoint, env);
  const res = await fetch(subscription.endpoint, {
    method: "POST",
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Encoding": "aes128gcm",
      "Content-Length": String(body.length),
      "TTL": "86400",
      "Urgency": "high",
      "Authorization": "vapid t=" + jwt + ", k=" + VAPID_PUBLIC_KEY,
    },
    body,
  });
  return res.status;
}

async function sendToAll(env, payloadObj) {
  const list = await env.SUBS.list({ prefix: "sub:" });
  let sent = 0, removed = 0;
  const failures = [];
  for (const item of list.keys) {
    const raw = await env.SUBS.get(item.name);
    if (!raw) continue;
    let subscription;
    try { subscription = JSON.parse(raw); } catch { continue; }
    try {
      const status = await sendPush(subscription, payloadObj, env);
      if (status >= 200 && status < 300) sent++;
      else if (status === 404 || status === 410) { await env.SUBS.delete(item.name); removed++; }
      else failures.push(status);
    } catch (e) {
      failures.push(String(e && e.message || e));
    }
  }
  return { subscribers: list.keys.length, sent, removed, failures };
}

function cleanPayload(body) {
  return {
    title: String(body.title || "Bebo Data").slice(0, 120),
    body: String(body.body || "").slice(0, 500),
    url: typeof body.url === "string" && body.url.startsWith(APP_URL) ? body.url : APP_URL,
    tag: String(body.tag || "bebo-data").slice(0, 60),
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders() });

    if (url.pathname === "/" && request.method === "GET") {
      return json({ ok: true, service: "bebo-data-notifications" });
    }
    if (url.pathname === "/vapid-public-key" && request.method === "GET") {
      return json({ publicKey: VAPID_PUBLIC_KEY });
    }

    if (!env.SUBS) return json({ ok: false, error: "KV binding SUBS is not configured" }, 500);

    if (url.pathname === "/subscribe" && request.method === "POST") {
      let sub;
      try { sub = await request.json(); } catch { return json({ ok: false, error: "invalid json" }, 400); }
      if (!sub || typeof sub.endpoint !== "string" || !sub.keys || !sub.keys.p256dh || !sub.keys.auth) {
        return json({ ok: false, error: "invalid subscription" }, 400);
      }
      const id = await sha256Hex(sub.endpoint);
      await env.SUBS.put("sub:" + id, JSON.stringify(sub));
      return json({ ok: true });
    }

    if (url.pathname === "/unsubscribe" && request.method === "POST") {
      let body;
      try { body = await request.json(); } catch { return json({ ok: false, error: "invalid json" }, 400); }
      if (!body || typeof body.endpoint !== "string") return json({ ok: false, error: "endpoint required" }, 400);
      await env.SUBS.delete("sub:" + await sha256Hex(body.endpoint));
      return json({ ok: true });
    }

    // Admin endpoints below require: Authorization: Bearer <ADMIN_SECRET>
    if (url.pathname === "/send" && request.method === "POST") {
      if (!isAdmin(request, env)) return json({ ok: false, error: "unauthorized" }, 401);
      let body;
      try { body = await request.json(); } catch { return json({ ok: false, error: "invalid json" }, 400); }
      const result = await sendToAll(env, cleanPayload(body || {}));
      return json({ ok: true, ...result });
    }

    if (url.pathname === "/test" && request.method === "POST") {
      if (!isAdmin(request, env)) return json({ ok: false, error: "unauthorized" }, 401);
      const result = await sendToAll(env, {
        title: "Bebo Data 🔔",
        body: "إشعار تجريبي: الإشعارات شغالة يا بيبو ✅",
        url: APP_URL,
        tag: "bebo-data-test",
      });
      return json({ ok: true, ...result });
    }

    // Scheduled study reminders: POST {title, body, url, at} where at = ISO time.
    // Sent by the Cron Trigger handler below (add */15 * * * * in dashboard).
    if (url.pathname === "/reminders" && request.method === "POST") {
      if (!isAdmin(request, env)) return json({ ok: false, error: "unauthorized" }, 401);
      let body;
      try { body = await request.json(); } catch { return json({ ok: false, error: "invalid json" }, 400); }
      const at = Date.parse(body && body.at);
      if (!at) return json({ ok: false, error: "at (ISO time) required" }, 400);
      const reminders = JSON.parse(await env.SUBS.get("reminders") || "[]");
      reminders.push({ ...cleanPayload(body), at });
      await env.SUBS.put("reminders", JSON.stringify(reminders));
      return json({ ok: true, scheduled: reminders.length });
    }
    if (url.pathname === "/reminders" && request.method === "GET") {
      if (!isAdmin(request, env)) return json({ ok: false, error: "unauthorized" }, 401);
      return json({ ok: true, reminders: JSON.parse(await env.SUBS.get("reminders") || "[]") });
    }

    return json({ ok: false, error: "not found" }, 404);
  },

  async scheduled(event, env, ctx) {
    if (!env.SUBS) return;
    const reminders = JSON.parse(await env.SUBS.get("reminders") || "[]");
    const now = Date.now();
    const due = reminders.filter((r) => r.at <= now);
    if (!due.length) return;
    const remaining = reminders.filter((r) => r.at > now);
    await env.SUBS.put("reminders", JSON.stringify(remaining));
    for (const r of due) {
      ctx.waitUntil(sendToAll(env, { title: r.title, body: r.body, url: r.url, tag: r.tag || "bebo-data-reminder" }));
    }
  },
};
