// LokasiBareng — Cloudflare Worker + D1 (consent-based location check-in).
// Multi-user: siapa pun bisa masuk lewat Google, tiap user punya link sendiri,
// satu/lebih email admin bisa melihat semua, mencatat aktivitas, memblokir user,
// dan membuka/menutup pendaftaran. Sesi = cookie stateless bertanda-tangan (HMAC)
// yang kini juga membawa identitas (email) pemiliknya.

import dashboardHtml from "../public/dashboard.html";
import loginHtml from "../public/login.html";
import trackHtml from "../public/track.html";
import adminHtml from "../public/admin.html";
import ogImage from "../public/og.png";

const enc = new TextEncoder();
const dec = new TextDecoder();

function json(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...extraHeaders },
  });
}
function page(body) {
  return new Response(body, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache" } });
}
function getCookie(req, name) {
  const h = req.headers.get("cookie") || "";
  for (const part of h.split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return "";
}
function safeEq(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
async function hmacHex(secret, msg) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(msg));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ---- base64url untuk payload sesi (JSON identitas) ----
function b64urlEncode(str) {
  const bytes = enc.encode(str);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(b64) {
  b64 = b64.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return dec.decode(bytes);
}

// Sesi: "<payloadB64>.<hmac(payloadB64)>" dengan payload {email,name,exp}.
async function makeSession(secret, email, name) {
  const exp = Date.now() + 7 * 24 * 3600 * 1000;
  const p = b64urlEncode(JSON.stringify({ email, name: name || "", exp }));
  return `${p}.${await hmacHex(secret, p)}`;
}
async function readSession(secret, token) {
  if (!token) return null;
  const i = token.lastIndexOf(".");
  if (i < 0) return null;
  const p = token.slice(0, i), sig = token.slice(i + 1);
  if (!safeEq(sig, await hmacHex(secret, p))) return null;
  let payload;
  try { payload = JSON.parse(b64urlDecode(p)); } catch { return null; }
  if (!payload || !payload.email || !payload.exp || Number(payload.exp) < Date.now()) return null;
  return payload;
}
function sessionCookie(t) { return `lb_session=${t}; HttpOnly; Path=/; Secure; SameSite=Lax; Max-Age=604800`; }
const CLEAR_COOKIE = "lb_session=; HttpOnly; Path=/; Secure; Max-Age=0";

// Urutan penting: link yang dimatikan/kedaluwarsa/selesai tetap tertutup walau
// penerima pernah menarik izin. "revoked" sendiri BUKAN penutup permanen.
function statusOf(r, now) {
  if (!r.active) return "inactive";
  if (r.expires_at && now > r.expires_at) return "expired";
  if (r.mode === "once" && r.completed) return "done";
  if (r.revoked) return "revoked";
  if (r.sharing) return "live";
  if (r.points) return "shared";
  return "waiting";
}
function canReceive(r, now) {
  const s = statusOf(r, now);
  return s === "waiting" || s === "live" || s === "shared" || s === "revoked";
}

const MAX_POINTS = 1000;
const MIN_POINT_GAP_MS = 3000;

// Rate limit login: maks LOGIN_MAX_FAILS gagal per IP dalam LOGIN_WINDOW_MS.
const LOGIN_MAX_FAILS = 8;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
async function loginBlocked(DB, ip, now) {
  const row = await DB.prepare("SELECT count, first_at FROM login_fails WHERE ip=?").bind(ip).first();
  if (!row || now - row.first_at > LOGIN_WINDOW_MS) return 0;
  return row.count >= LOGIN_MAX_FAILS ? Math.ceil((row.first_at + LOGIN_WINDOW_MS - now) / 1000) : 0;
}
async function loginFailed(DB, ip, now) {
  await DB.prepare(
    `INSERT INTO login_fails(ip,count,first_at) VALUES(?,1,?)
     ON CONFLICT(ip) DO UPDATE SET
       count = CASE WHEN ?-first_at > ? THEN 1 ELSE count+1 END,
       first_at = CASE WHEN ?-first_at > ? THEN ? ELSE first_at END`
  ).bind(ip, now, now, LOGIN_WINDOW_MS, now, LOGIN_WINDOW_MS, now).run();
}

async function logEvent(DB, e) {
  try {
    await DB.prepare("INSERT INTO events(at,type,email,req_id,ip,ua,detail) VALUES(?,?,?,?,?,?,?)")
      .bind(Date.now(), e.type, e.email || null, e.req_id || null, e.ip || null,
        (e.ua || "").slice(0, 300) || null, e.detail || null).run();
  } catch (_) {}
}
async function getSetting(DB, k, def) {
  const row = await DB.prepare("SELECT v FROM settings WHERE k=?").bind(k).first();
  return row ? row.v : def;
}
async function setSetting(DB, k, v) {
  await DB.prepare("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=?")
    .bind(k, String(v), String(v)).run();
}

function summaryRow(r, now) {
  const last = r.last_at != null ? { lat: r.last_lat, lng: r.last_lng, accuracy: r.last_acc, at: r.last_at } : null;
  return {
    id: r.id, label: r.label, reason: r.reason, note: r.note, color: r.color, mode: r.mode,
    createdAt: r.created_at, expiresAt: r.expires_at, active: !!r.active, status: statusOf(r, now),
    lastLocation: last, points: r.points || 0, ownerEmail: r.owner_email || null,
  };
}
const ROW_WITH_LAST = (where) => `
  SELECT r.*,
    (SELECT COUNT(*) FROM locations l WHERE l.req_id=r.id) AS points,
    (SELECT lat FROM locations l WHERE l.req_id=r.id ORDER BY at DESC LIMIT 1) AS last_lat,
    (SELECT lng FROM locations l WHERE l.req_id=r.id ORDER BY at DESC LIMIT 1) AS last_lng,
    (SELECT accuracy FROM locations l WHERE l.req_id=r.id ORDER BY at DESC LIMIT 1) AS last_acc,
    (SELECT at FROM locations l WHERE l.req_id=r.id ORDER BY at DESC LIMIT 1) AS last_at
  FROM requests r ${where}`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const p = url.pathname;
    const method = request.method;
    const now = Date.now();
    const DB = env.DB;
    const SECRET = (env.SESSION_SECRET || "").length >= 16 ? env.SESSION_SECRET : "";
    const IP = request.headers.get("cf-connecting-ip") || "unknown";
    const UA = request.headers.get("user-agent") || "";
    const GOOGLE_CLIENT_ID = (env.GOOGLE_CLIENT_ID || "").trim();
    // Admin diambil dari env (rahasia Cloudflare), bukan ditanam di kode.
    // Pakai LB_ADMIN_EMAILS; jika kosong, pakai LB_ALLOWED_EMAILS lama (daftar
    // email yang dulu diizinkan) sebagai admin. Dipisah koma.
    const ADMIN = new Set(
      (env.LB_ADMIN_EMAILS || env.LB_ALLOWED_EMAILS || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean)
    );
    const body = async () => { try { return await request.json(); } catch { return {}; } };

    try {
      // ---- gambar preview (Open Graph) — terbuka, tanpa login ----
      if (method === "GET" && p === "/og.png")
        return new Response(ogImage, { headers: { "content-type": "image/png", "cache-control": "public, max-age=86400" } });

      // ---- config publik (untuk halaman login) ----
      if (method === "GET" && p === "/api/config") {
        const signupsOpen = (await getSetting(DB, "signups_open", "1")) !== "0";
        return json({ google: GOOGLE_CLIENT_ID, googleReady: !!GOOGLE_CLIENT_ID, signupsOpen });
      }
      if (method === "POST" && p === "/api/logout") return json({ ok: true }, 200, { "set-cookie": CLEAR_COOKIE });

      // ---- login Google (terbuka untuk semua; pendaftaran bisa ditutup admin) ----
      if (method === "POST" && p === "/auth/google") {
        if (!SECRET) return json({ error: "server belum dikonfigurasi (SESSION_SECRET)" }, 503);
        if (!GOOGLE_CLIENT_ID) return json({ error: "Google login belum dikonfigurasi" }, 400);
        const wait = await loginBlocked(DB, IP, now);
        if (wait) return json({ error: `terlalu banyak percobaan, coba lagi ${Math.ceil(wait / 60)} menit lagi` }, 429, { "retry-after": String(wait) });
        const b = await body();
        if (!b.credential) return json({ error: "token kosong" }, 400);
        let st, c;
        try {
          const r = await fetch("https://oauth2.googleapis.com/tokeninfo?id_token=" + encodeURIComponent(b.credential));
          st = r.status; c = await r.json();
        } catch { return json({ error: "gagal menghubungi Google" }, 502); }
        if (st !== 200 || c.aud !== GOOGLE_CLIENT_ID) { await loginFailed(DB, IP, now); return json({ error: "token Google tidak valid" }, 401); }
        if (String(c.email_verified) !== "true") return json({ error: "email Google belum terverifikasi" }, 403);
        const email = String(c.email || "").toLowerCase();
        if (!email) return json({ error: "email tidak ditemukan" }, 400);
        const name = String(c.name || c.given_name || "").slice(0, 120);
        const picture = String(c.picture || "").slice(0, 400);
        const isAdmin = ADMIN.has(email);

        const existing = await DB.prepare("SELECT email, blocked FROM users WHERE email=?").bind(email).first();
        if (existing && existing.blocked && !isAdmin)
          return json({ error: "Akun ini diblokir oleh admin." }, 403);
        if (!existing) {
          const signupsOpen = (await getSetting(DB, "signups_open", "1")) !== "0";
          if (!signupsOpen && !isAdmin)
            return json({ error: "Pendaftaran sedang ditutup. Hubungi admin untuk dibukakan akses." }, 403);
          await DB.prepare(
            "INSERT INTO users(id,email,name,picture,created_at,last_login_at,login_count,blocked) VALUES(?,?,?,?,?,?,1,0)"
          ).bind(crypto.randomUUID().replace(/-/g, ""), email, name, picture, now, now).run();
          await logEvent(DB, { type: "signup", email, ip: IP, ua: UA });
        } else {
          await DB.prepare("UPDATE users SET name=?, picture=?, last_login_at=?, login_count=login_count+1 WHERE email=?")
            .bind(name, picture, now, email).run();
        }
        await DB.prepare("DELETE FROM login_fails WHERE ip=?").bind(IP).run();
        await logEvent(DB, { type: "login", email, ip: IP, ua: UA });
        return json({ ok: true, email, admin: isAdmin }, 200, { "set-cookie": sessionCookie(await makeSession(SECRET, email, name)) });
      }

      // ---- rute penerima (tanpa login) ----
      if (method === "GET" && p.startsWith("/t/")) return page(trackHtml);
      const mInfo = p.match(/^\/api\/requests\/([a-zA-Z0-9_-]+)\/info$/);
      if (method === "GET" && mInfo) {
        const r = await DB.prepare(ROW_WITH_LAST("WHERE r.id=?")).bind(mInfo[1]).first();
        if (!r) return json({ error: "not_found", status: "not_found" }, 404);
        await logEvent(DB, { type: "open_link", email: r.owner_email, req_id: r.id, ip: IP, ua: UA });
        return json({ id: r.id, label: r.label, reason: r.reason, mode: r.mode, status: statusOf(r, now), expiresAt: r.expires_at });
      }
      const mLoc = p.match(/^\/api\/requests\/([a-zA-Z0-9_-]+)\/location$/);
      if (method === "POST" && mLoc) {
        const r = await DB.prepare(ROW_WITH_LAST("WHERE r.id=?")).bind(mLoc[1]).first();
        if (!r) return json({ error: "not_found" }, 404);
        if (!canReceive(r, now)) return json({ error: "closed", status: statusOf(r, now) }, 410);
        const b = await body();
        const lat = Number(b.lat), lng = Number(b.lng);
        if (!isFinite(lat) || !isFinite(lng) || Math.abs(lat) > 90 || Math.abs(lng) > 180)
          return json({ error: "koordinat tidak valid" }, 400);
        const acc = isFinite(Number(b.accuracy)) ? Number(b.accuracy) : null;
        const tooSoon = r.last_at != null && now - r.last_at < MIN_POINT_GAP_MS && r.mode !== "once";
        if (!tooSoon) {
          await DB.prepare("INSERT INTO locations(req_id,lat,lng,accuracy,at) VALUES(?,?,?,?,?)").bind(r.id, lat, lng, acc, now).run();
          if ((r.points || 0) + 1 > MAX_POINTS)
            await DB.prepare(
              "DELETE FROM locations WHERE req_id=? AND id NOT IN (SELECT id FROM locations WHERE req_id=? ORDER BY at DESC LIMIT ?)"
            ).bind(r.id, r.id, MAX_POINTS).run();
          // Catat awal sesi berbagi (hindari membanjiri log tiap titik).
          if (r.last_at == null || now - r.last_at > 60000)
            await logEvent(DB, { type: "share_location", email: r.owner_email, req_id: r.id, ip: IP, ua: UA });
        }
        if (r.mode === "once") await DB.prepare("UPDATE requests SET completed=1, sharing=0, revoked=0 WHERE id=?").bind(r.id).run();
        else await DB.prepare("UPDATE requests SET sharing=?, revoked=0 WHERE id=?").bind(b.live === true ? 1 : 0, r.id).run();
        return json({ ok: true, skipped: tooSoon });
      }
      const mStop = p.match(/^\/api\/requests\/([a-zA-Z0-9_-]+)\/stop$/);
      if (method === "POST" && mStop) {
        const r = await DB.prepare("SELECT owner_email FROM requests WHERE id=?").bind(mStop[1]).first();
        await DB.prepare("UPDATE requests SET sharing=0, revoked=1 WHERE id=?").bind(mStop[1]).run();
        await logEvent(DB, { type: "stop_share", email: r ? r.owner_email : null, req_id: mStop[1], ip: IP, ua: UA });
        return json({ ok: true });
      }
      const mPause = p.match(/^\/api\/requests\/([a-zA-Z0-9_-]+)\/pause$/);
      if (method === "POST" && mPause) {
        await DB.prepare("UPDATE requests SET sharing=0 WHERE id=?").bind(mPause[1]).run();
        return json({ ok: true });
      }

      // ---- gerbang login ----
      const sess = SECRET ? await readSession(SECRET, getCookie(request, "lb_session")) : null;
      let me = null;
      if (sess) {
        const u = await DB.prepare("SELECT email, name, picture, blocked FROM users WHERE email=?").bind(sess.email).first();
        if (u && (!u.blocked || ADMIN.has(u.email)))
          me = { email: u.email, name: u.name, picture: u.picture, admin: ADMIN.has(u.email) };
      }
      const authed = !!me;
      if (!authed) {
        if (p === "/admin" || p === "/admin.html" || p === "/" || p === "/index.html") return page(loginHtml);
        if (p.startsWith("/api/") || p.startsWith("/auth/")) return json({ error: "unauthorized" }, 401);
        return page(loginHtml);
      }

      // ---- identitas user saat ini ----
      if (method === "GET" && p === "/api/me") return json(me);

      // ===================== AREA ADMIN =====================
      if (p === "/admin" || p === "/admin.html") {
        if (method === "GET") return me.admin ? page(adminHtml) : page(dashboardHtml);
      }
      if (p.startsWith("/api/admin/")) {
        if (!me.admin) return json({ error: "forbidden" }, 403);

        if (method === "GET" && p === "/api/admin/summary") {
          const u = await DB.prepare("SELECT COUNT(*) n, SUM(CASE WHEN blocked=1 THEN 1 ELSE 0 END) b FROM users").first();
          const rq = await DB.prepare("SELECT COUNT(*) n FROM requests").first();
          const lc = await DB.prepare("SELECT COUNT(*) n FROM locations").first();
          const ev = await DB.prepare("SELECT COUNT(*) n FROM events").first();
          const dayAgo = now - 86400000;
          const act = await DB.prepare("SELECT COUNT(DISTINCT email) n FROM events WHERE type='login' AND at>?").bind(dayAgo).first();
          const orph = await DB.prepare("SELECT COUNT(*) n FROM requests WHERE owner_email IS NULL OR owner_email=''").first();
          return json({
            users: u?.n || 0, blocked: u?.b || 0, links: rq?.n || 0,
            points: lc?.n || 0, events: ev?.n || 0, activeToday: act?.n || 0,
            orphans: orph?.n || 0, serverTime: now,
          });
        }
        if (method === "POST" && p === "/api/admin/claim-orphans") {
          const res = await DB.prepare("UPDATE requests SET owner_email=? WHERE owner_email IS NULL OR owner_email=''").bind(me.email).run();
          const claimed = (res && res.meta && res.meta.changes) || 0;
          await logEvent(DB, { type: "admin_action", email: me.email, detail: "claim " + claimed + " link tanpa pemilik", ip: IP, ua: UA });
          return json({ ok: true, claimed });
        }
        if (method === "GET" && p === "/api/admin/users") {
          const { results } = await DB.prepare(`
            SELECT u.*,
              (SELECT COUNT(*) FROM requests r WHERE r.owner_email=u.email) AS links
            FROM users u ORDER BY (u.last_login_at IS NULL), u.last_login_at DESC`).all();
          return json({
            users: (results || []).map((u) => ({
              email: u.email, name: u.name, picture: u.picture, createdAt: u.created_at,
              lastLoginAt: u.last_login_at, loginCount: u.login_count || 0,
              blocked: !!u.blocked, links: u.links || 0, admin: ADMIN.has(u.email),
            })),
          });
        }
        if (method === "POST" && p === "/api/admin/users/block") {
          const b = await body();
          const email = String(b.email || "").toLowerCase();
          if (!email) return json({ error: "email kosong" }, 400);
          if (ADMIN.has(email)) return json({ error: "akun admin tidak bisa diblokir" }, 400);
          const blocked = b.blocked ? 1 : 0;
          await DB.prepare("UPDATE users SET blocked=? WHERE email=?").bind(blocked, email).run();
          await logEvent(DB, { type: "admin_action", email: me.email, detail: (blocked ? "block " : "unblock ") + email, ip: IP, ua: UA });
          return json({ ok: true });
        }
        if (method === "GET" && p === "/api/admin/links") {
          const { results } = await DB.prepare(ROW_WITH_LAST("ORDER BY r.created_at DESC")).all();
          return json({ links: (results || []).map((r) => summaryRow(r, now)), serverTime: now });
        }
        const mAdminOne = p.match(/^\/api\/admin\/links\/([a-zA-Z0-9_-]+)$/);
        if (method === "GET" && mAdminOne) {
          const r = await DB.prepare(ROW_WITH_LAST("WHERE r.id=?")).bind(mAdminOne[1]).first();
          if (!r) return json({ error: "not_found" }, 404);
          const { results } = await DB.prepare("SELECT lat,lng,accuracy,at FROM locations WHERE req_id=? ORDER BY at ASC").bind(r.id).all();
          return json({ ...summaryRow(r, now), trail: results || [], serverTime: now });
        }
        const mAdminDel = p.match(/^\/api\/admin\/links\/([a-zA-Z0-9_-]+)$/);
        if (method === "DELETE" && mAdminDel) {
          await DB.prepare("DELETE FROM locations WHERE req_id=?").bind(mAdminDel[1]).run();
          const r = await DB.prepare("SELECT owner_email FROM requests WHERE id=?").bind(mAdminDel[1]).first();
          await DB.prepare("DELETE FROM requests WHERE id=?").bind(mAdminDel[1]).run();
          await logEvent(DB, { type: "admin_action", email: me.email, req_id: mAdminDel[1], detail: "delete link (owner " + (r?.owner_email || "?") + ")", ip: IP, ua: UA });
          return json({ ok: true });
        }
        if (method === "GET" && p === "/api/admin/events") {
          const limit = Math.min(500, Math.max(1, Number(url.searchParams.get("limit")) || 200));
          const type = url.searchParams.get("type") || "";
          const where = type ? "WHERE type=?" : "";
          const stmt = DB.prepare(`SELECT at,type,email,req_id,ip,ua,detail FROM events ${where} ORDER BY at DESC LIMIT ?`);
          const { results } = await (type ? stmt.bind(type, limit) : stmt.bind(limit)).all();
          return json({ events: results || [], serverTime: now });
        }
        if (p === "/api/admin/settings") {
          if (method === "GET") {
            const signupsOpen = (await getSetting(DB, "signups_open", "1")) !== "0";
            return json({ signupsOpen });
          }
          if (method === "POST") {
            const b = await body();
            if (typeof b.signupsOpen === "boolean") {
              await setSetting(DB, "signups_open", b.signupsOpen ? "1" : "0");
              await logEvent(DB, { type: "admin_action", email: me.email, detail: "signups_open=" + (b.signupsOpen ? "1" : "0"), ip: IP, ua: UA });
            }
            const signupsOpen = (await getSetting(DB, "signups_open", "1")) !== "0";
            return json({ ok: true, signupsOpen });
          }
        }
        return json({ error: "not_found" }, 404);
      }

      // ===================== DASHBOARD USER (link milik sendiri) =====================
      if (method === "GET" && (p === "/" || p === "/index.html")) return page(dashboardHtml);
      if (method === "GET" && p === "/api/requests") {
        const { results } = await DB.prepare(ROW_WITH_LAST("WHERE r.owner_email=? ORDER BY r.created_at DESC")).bind(me.email).all();
        return json({ requests: (results || []).map((r) => summaryRow(r, now)), serverTime: now });
      }
      const mId = p.match(/^\/api\/requests\/([a-zA-Z0-9_-]+)(\/trail)?$/);
      if (method === "GET" && mId) {
        const r = await DB.prepare(ROW_WITH_LAST("WHERE r.id=? AND r.owner_email=?")).bind(mId[1], me.email).first();
        if (!r) return json({ error: "not_found" }, 404);
        const { results } = await DB.prepare("SELECT lat,lng,accuracy,at FROM locations WHERE req_id=? ORDER BY at ASC").bind(r.id).all();
        return json({ ...summaryRow(r, now), trail: results || [], serverTime: now });
      }
      if (method === "POST" && p === "/api/requests") {
        const b = await body();
        // Slug custom (opsional): huruf kecil/angka/strip, 3–32, tak diawali/diakhiri strip.
        const RESERVED = new Set(["api", "admin", "auth", "t", "og", "index", "music", "assets", "static", "login", "logout", "me", "config", "favicon"]);
        let id;
        const rawSlug = String(b.slug || "").trim().toLowerCase();
        if (rawSlug) {
          if (!/^[a-z0-9](?:[a-z0-9-]{1,30}[a-z0-9])$/.test(rawSlug))
            return json({ error: "Link custom harus 3–32 karakter: huruf kecil, angka, atau strip (-), tidak diawali/diakhiri strip." }, 400);
          if (RESERVED.has(rawSlug)) return json({ error: "Kata itu dipakai sistem, pilih yang lain." }, 400);
          const taken = await DB.prepare("SELECT id FROM requests WHERE id=?").bind(rawSlug).first();
          if (taken) return json({ error: "Link custom itu sudah dipakai. Coba kata lain." }, 409);
          id = rawSlug;
        } else {
          id = crypto.randomUUID().replace(/-/g, "").slice(0, 10);
        }
        const ttl = Math.max(0, Number(b.ttlMinutes) || 0);
        const expires = ttl ? now + ttl * 60000 : null;
        const color = /^#[0-9a-fA-F]{6}$/.test(b.color || "") ? b.color : "#4f8cff";
        const mode = b.mode === "once" ? "once" : "live";
        await DB.prepare(
          "INSERT INTO requests(id,owner_email,label,reason,note,color,mode,created_at,expires_at,active,revoked,completed,sharing) VALUES(?,?,?,?,?,?,?,?,?,1,0,0,0)"
        ).bind(id, me.email, String(b.label || "Tanpa nama").slice(0, 120), String(b.reason || "Berbagi lokasi").slice(0, 200),
          String(b.note || "").slice(0, 300), color, mode, now, expires).run();
        await logEvent(DB, { type: "create_link", email: me.email, req_id: id, ip: IP, ua: UA, detail: String(b.label || "").slice(0, 120) });
        return json({ id, expiresAt: expires }, 201);
      }
      const mOne = p.match(/^\/api\/requests\/([a-zA-Z0-9_-]+)$/);
      if (method === "PATCH" && mOne) {
        const owned = await DB.prepare("SELECT id FROM requests WHERE id=? AND owner_email=?").bind(mOne[1], me.email).first();
        if (!owned) return json({ error: "not_found" }, 404);
        const b = await body();
        const sets = [], vals = [];
        if (typeof b.note === "string") { sets.push("note=?"); vals.push(b.note.slice(0, 300)); }
        if (/^#[0-9a-fA-F]{6}$/.test(b.color || "")) { sets.push("color=?"); vals.push(b.color); }
        if (typeof b.active === "boolean") { sets.push("active=?"); vals.push(b.active ? 1 : 0); }
        if (typeof b.label === "string") { sets.push("label=?"); vals.push(b.label.slice(0, 120)); }
        if ("ttlMinutes" in b) { const ttl = Math.max(0, Number(b.ttlMinutes) || 0); sets.push("expires_at=?"); vals.push(ttl ? now + ttl * 60000 : null); }
        if (sets.length) { vals.push(mOne[1]); await DB.prepare(`UPDATE requests SET ${sets.join(", ")} WHERE id=?`).bind(...vals).run(); }
        const r = await DB.prepare(ROW_WITH_LAST("WHERE r.id=?")).bind(mOne[1]).first();
        return r ? json(summaryRow(r, now)) : json({ error: "not_found" }, 404);
      }
      if (method === "DELETE" && mOne) {
        const owned = await DB.prepare("SELECT id FROM requests WHERE id=? AND owner_email=?").bind(mOne[1], me.email).first();
        if (!owned) return json({ error: "not_found" }, 404);
        await DB.prepare("DELETE FROM locations WHERE req_id=?").bind(mOne[1]).run();
        await DB.prepare("DELETE FROM requests WHERE id=?").bind(mOne[1]).run();
        await logEvent(DB, { type: "delete_link", email: me.email, req_id: mOne[1], ip: IP, ua: UA });
        return json({ ok: true });
      }

      return new Response("Not found", { status: 404 });
    } catch (e) {
      return json({ error: "server error", detail: String(e && e.message || e) }, 500);
    }
  },
};
