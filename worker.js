/**
 * PromoCat API — Cloudflare Worker
 * Phase 1: R2 audio upload support added
 *
 * SETUP INSTRUCTIONS:
 * 1. Go to workers.cloudflare.com → Create Worker → paste this file
 * 2. Name it "promocat-api"
 * 3. Settings → Variables → KV Namespace Bindings → Add:
 *      Variable name: PROMOCAT_KV
 *      KV Namespace: (create one called "promocat")
 * 4. Settings → Variables → R2 Bucket Bindings → Add:
 *      Variable name: PROMOCAT_R2
 *      R2 Bucket: (create one called "promocat-audio")
 * 5. Settings → Variables → Environment Variables → Add:
 *      INVITE_CODE  = (your secret invite code, e.g. "meowmeow2024")
 *      JWT_SECRET   = (random string, e.g. "xk9zQp2rW8mT5vYn")
 * 6. Deploy → Settings → Triggers → Add custom domain:
 *      promocat-api.johnthepm.com
 *
 * STORAGE LIMITS (configurable below):
 *   MAX_FILE_BYTES      — max size per upload  (default 500 MB)
 *   MAX_USER_BYTES      — max total per user    (default 2 GB)
 *   ALLOWED_MIME_TYPES  — accepted audio types
 *
 * ADMIN ENDPOINTS:
 *   GET  /admin/users          — list all users
 *   GET  /admin/storage        — storage usage per user
 *   DELETE /admin/user/:username — remove a user + their files
 */

import COMMON_PASSWORDS from './common-passwords.js';

// ── Config ──────────────────────────────────────────────────────────────────
const MAX_FILE_BYTES = 150 * 1024 * 1024; // 150MB absolute ceiling (Pro)

// Per-role file size limits
function getMaxFileBytes(role, username) {
  if (username && username.toLowerCase() === 'johnadmin') return Infinity;
  if (role === 'admin') return Infinity;
  if (role === 'pro' || role === 'label') return 150 * 1024 * 1024; // 150 MB (pro / legacy label)
  if (role === 'plus')  return  80 * 1024 * 1024; //  80 MB
  return 50 * 1024 * 1024;                         //  50 MB (basic)
}
const MAX_USER_BYTES = 2  * 1024 * 1024 * 1024; // 2 GB — default (used as fallback)

// Role-based storage limits
function getStorageLimit(role, username) {
  if (username && username.toLowerCase() === 'johnadmin') return Infinity;
  if (role === 'admin') return Infinity;
  if (role === 'pro' || role === 'label') return 1 * 1024 * 1024 * 1024; // 1 GB (pro / legacy label)
  if (role === 'plus')  return 500 * 1024 * 1024;  // 500 MB
  return 200 * 1024 * 1024;                         // 200 MB (basic)
}

function formatStorageLimit(role, username) {
  const limit = getStorageLimit(role, username);
  return limit === Infinity ? 'Unlimited' : formatBytes(limit);
}

const ALLOWED_MIME_TYPES = new Set([
  'audio/mpeg',       // .mp3
  'audio/mp3',
  'audio/wav',        // .wav
  'audio/x-wav',
  'audio/wave',
  'audio/flac',       // .flac
  'audio/x-flac',
  'audio/aiff',       // .aiff
  'audio/x-aiff',
  'audio/ogg',        // .ogg
  'audio/mp4',        // .m4a / .mp4 audio
  'audio/x-m4a',
  'audio/vnd.wave',
  'audio/aac',
]);

// ── CORS ─────────────────────────────────────────────────────────────────────
function getCorsHeaders(request) {
  const origin  = request.headers.get('Origin') || '';
  const allowed = [
    'https://thepromocat.com',
    'https://www.thepromocat.com',
  ];
  // Allow any thepromocat.pages.dev preview URL
  const allowedOrigin = allowed.includes(origin) || origin.endsWith('.thepromocat.pages.dev')
    ? origin
    : allowed[0];
  return {
    'Access-Control-Allow-Origin':  allowedOrigin,
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-File-Name, X-File-Size, X-File-Type, X-Track-Key, X-Clip-Start, X-Clip-Len, X-Clip-Dur, X-Page-Id, X-Pin-Id, X-Replaces',
    'Vary': 'Origin',
  };
}

const CORS_HEADERS = {
  'Access-Control-Allow-Origin':  'https://thepromocat.com',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-File-Name, X-File-Size, X-File-Type, X-Track-Key, X-Clip-Start, X-Clip-Len, X-Clip-Dur, X-Page-Id, X-Pin-Id, X-Replaces',
};

// A normal website name, not a bare IP address or something on a private network
function isPublicHost(u) {
  try { const h = new URL(u).hostname; return h.includes('.') && !/^[\d.]+$|:|\.(local|internal|localhost)$/i.test(h); } catch { return false; }
}

// ── Helpers ──────────────────────────────────────────────────────────────────

function escHtml(s) {
  return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function json(data, status = 200, cors = CORS_HEADERS) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...cors },
  });
}

function formatBytes(bytes) {
  if (bytes < 1024)             return bytes + ' B';
  if (bytes < 1024 * 1024)      return (bytes / 1024).toFixed(1) + ' KB';
  if (bytes < 1024 ** 3)        return (bytes / 1024 / 1024).toFixed(1) + ' MB';
  return (bytes / 1024 / 1024 / 1024).toFixed(2) + ' GB';
}

// ── JWT (HMAC-SHA256) ────────────────────────────────────────────────────────

async function signToken(payload, secret) {
  const header = btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body   = btoa(JSON.stringify(payload));
  const data   = header + '.' + body;
  const key    = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const sig    = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
  const sigB64 = btoa(String.fromCharCode(...new Uint8Array(sig)));
  return data + '.' + sigB64;
}

async function verifyToken(token, secret) {
  try {
    const [header, body, sig] = token.split('.');
    const data   = header + '.' + body;
    const key    = await crypto.subtle.importKey(
      'raw', new TextEncoder().encode(secret),
      { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']
    );
    const sigBuf = Uint8Array.from(atob(sig), c => c.charCodeAt(0));
    const valid  = await crypto.subtle.verify('HMAC', key, sigBuf, new TextEncoder().encode(data));
    if (!valid) return null;
    const payload = JSON.parse(atob(body));
    if (payload.exp && Date.now() > payload.exp) return null;
    return payload;
  } catch { return null; }
}

// ── Password hashing ─────────────────────────────────────────────────────────
// PBKDF2 over the salted SHA-256 that was stored before. Keeping that inner step means an old
// entry can be strengthened without knowing the password. Don't change either step: everyone
// would be locked out. 100,000 rounds is the most Cloudflare allows.
const STRONG = 'pbkdf2-100k:';
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const weakHash = async (password, salt) => b64(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(salt + password)));
async function strengthen(weak, salt) {
  const enc = t => new TextEncoder().encode(t);
  const key = await crypto.subtle.importKey('raw', enc(weak), 'PBKDF2', false, ['deriveBits']);
  return STRONG + b64(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc(salt), iterations: 100000 }, key, 256));
}
// Checked whenever a password is set, never at login, so nobody with an older password is locked out.
const EASY_PASSWORD = 'That password is too easy to guess. Try a few random words together, and leave out your name and email.';
const KEY_RUNS = ['01234567890123456789', 'abcdefghijklmnopqrstuvwxyz', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm'];
function easyPassword(password, ...names) {
  const p = String(password).toLowerCase();
  if (p.length > 100) return false;
  const bare = x => x.replace(/[^a-z]{1,4}$/, ''); // "dragon2024!" is still "dragon"
  const unswap = x => x.replace(/[@4013$57]/g, c => ({ '@': 'a', 4: 'a', 0: 'o', 1: 'i', 3: 'e', $: 's', 5: 's', 7: 't' })[c]); // "p@ssw0rd"
  const forms = [p, bare(p), unswap(p), unswap(bare(p))];
  if (forms.some(f => COMMON_PASSWORDS.has(f)) || /^(.{1,3})\1+$/.test(p)) return true;
  if (KEY_RUNS.some(k => k.includes(p) || k.includes([...p].reverse().join('')))) return true;
  const mine = names.filter(n => typeof n === 'string').flatMap(n => [n, n.split('@')[0]]).concat('promocat')
    .map(n => n.toLowerCase().replace(/\s+/g, '')).filter(n => n.length >= 3);
  return mine.some(n => forms.includes(n) || (bare(n).length >= 3 && forms.includes(bare(n))));
}
const hashPassword = async (password, salt) => strengthen(await weakHash(password, salt), salt);
async function passwordMatches(password, salt, stored) {
  if (!stored) return false;
  return (stored.startsWith(STRONG) ? await hashPassword(password, salt) : await weakHash(password, salt)) === stored;
}

function randomSalt() {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))));
}

function randomId() {
  return crypto.randomUUID().replace(/-/g, '');
}

async function isAdminUser(user, env) {
  if (!user) return false;
  if (user.username.toLowerCase() === 'johnadmin') return true;
  if (user.role === 'admin') return true;
  // Fallback: check KV in case JWT role is stale
  const userData = await loadUser(env, user.username);
  return userData?.role === 'admin';
}

// ── Auth middleware ───────────────────────────────────────────────────────────

const SESSION_MS = 30 * 24 * 60 * 60 * 1000;
const newSession = (env, userData) => signToken({ username: userData.username, role: roleOf(userData), exp: Math.max(Date.now(), userData.sessionsFrom || 0) + SESSION_MS }, env.JWT_SECRET);
const roleOf = u => u.username.toLowerCase() === 'johnadmin' ? 'admin' : (u.role || 'user');

// Who is asking. The account is checked every time, so a session ends when the password changes or
// the account is deleted, and a role change counts straight away.
async function getUser(request, env) {
  const auth = request.headers.get('Authorization') || '';
  if (!auth.startsWith('Bearer ')) return null;
  const t = await verifyToken(auth.slice(7), env.JWT_SECRET);
  if (!t || typeof t.username !== 'string') return null;
  const u = await loadUser(env, t.username);
  if (!u) return null;
  const signedIn = (t.exp || 0) - SESSION_MS;
  if (signedIn < Math.max(u.sessionsFrom || 0, u.createdAt || 0)) return null;
  return { username: u.username, role: roleOf(u), exp: t.exp };
}

// The server's own key as a way in for maintenance. Header only: web addresses end up in logs.
const hasAdminSecret = (request, env) => !!env.JWT_SECRET && request.headers.get('X-Admin-Secret') === env.JWT_SECRET;

// ── User KV helpers ───────────────────────────────────────────────────────────

async function loadUser(env, username) {
  const raw = await env.PROMOCAT_KV.get('user:' + username.toLowerCase());
  return raw ? JSON.parse(raw) : null;
}

async function saveUser(env, userData) {
  if (userData.pwHash && !userData.pwHash.startsWith(STRONG)) userData.pwHash = await strengthen(userData.pwHash, userData.salt); // stored before the stronger hashing
  await dirPut(env, 'u', userData.username.toLowerCase(), userDirMeta(userData), userData);
  await env.PROMOCAT_KV.put('user:' + userData.username.toLowerCase(), JSON.stringify(userData));
}

// ── Delete a user account and ALL their R2 files ──────────────────────────────
async function deleteUserAndFiles(env, username) {
  const u = username.toLowerCase();

  // 0. Hand over or remove their artist/label pages (needs the user record)
  await releaseUserPages(env, u);

  // 1. Delete all R2 files — KV records are stored as "file:<username>/..."
  const filePrefix = 'file:' + u + '/';
  let cursor;
  do {
    const listed = await env.PROMOCAT_KV.list({ prefix: filePrefix, cursor });
    for (const k of listed.keys) {
      try {
        const raw = await env.PROMOCAT_KV.get(k.name);
        if (raw) {
          const rec = JSON.parse(raw);
          if (rec.key) { await env.PROMOCAT_R2.delete(rec.key); await env.PROMOCAT_R2.delete(clipKey(rec.key)).catch(() => {}); }
        }
        await env.PROMOCAT_KV.delete(k.name);
      } catch(e) { /* keep going even if one fails */ }
    }
    cursor = listed.list_complete ? undefined : listed.cursor;
  } while (cursor);

  // 2. Delete storage counter, user record, notifications, pro code, scheduled deletes
  await env.PROMOCAT_KV.delete('storage:' + u);
  await env.PROMOCAT_KV.delete('user:'    + u);
  await dirDel(env, 'u', u);
  if (env.NAMES) { const key = 'h~' + handleKey(u), had = (await names(env, { op: 'holder', key })).id || '';
    if (had === 'u:' + u) await names(env, { op: 'swap', key, from: had, to: null });
    else if (had.startsWith('u:' + u + '|')) await names(env, { op: 'swap', key, from: had, to: had.slice(u.length + 3) }); }
  await env.PROMOCAT_KV.delete('notif:'   + u);
  await env.PROMOCAT_KV.delete('procode:' + u);

  for (const k of ['push:', 'stats:', 'backup:', 'prefs:']) await env.PROMOCAT_KV.delete(k + u);
  // Pages this account followed
  for (const id of await kvJson(env, 'follows:' + u, [])) await setFollow(env, u, id, false);
  await env.PROMOCAT_KV.delete('follows:' + u);
  // Connections and chats, or whoever takes this name next would inherit them
  for (const p of ['conn:', 'chat:']) for (const k of await listReviews(env, p)) if (k.name.split(':').slice(1).includes(u)) await env.PROMOCAT_KV.delete(k.name);
  for (const k of await listReviews(env, 'procode:')) if (k.name.slice(8).toLowerCase() === u) await env.PROMOCAT_KV.delete(k.name);
  // Profile, gallery and cover pictures
  for (const prefix of ['avatars/' + u + '/', 'track-art/' + u + '/']) {
    try {
      let cur;
      do {
        const l = await env.PROMOCAT_R2.list({ prefix, cursor: cur });
        if (l.objects.length) await env.PROMOCAT_R2.delete(l.objects.map(o => o.key));
        cur = l.truncated ? l.cursor : undefined;
      } while (cur);
    } catch(e) { /* keep going even if one fails */ }
  }

  // Shared links, their listeners and feedback
  for (const k of await listReviews(env, 'sharelink:' + u + ':')) {
    const slug = k.name.split(':')[2], s = await kvJson(env, 'share:' + slug, null);
    for (const x of [slug, ...(s?.links || [])]) await env.PROMOCAT_KV.delete('share:' + x);
    await env.PROMOCAT_KV.delete(k.name);
  }
  await dropShareKeys(env, ['shareplay:' + u + ':', 'sharefb:' + u + ':']);

  // 3. Remove this user from everyone else's following/contacts lists
  const allUsers = { keys: await listReviews(env, 'user:') };
  for (const k of allUsers.keys) {
    try {
      const raw = await env.PROMOCAT_KV.get(k.name);
      if (!raw) continue;
      const userData = JSON.parse(raw);
      let changed = false;
      if (Array.isArray(userData.following)) {
        const before = userData.following.length;
        userData.following = userData.following.filter(f => f.username?.toLowerCase() !== u);
        if (userData.following.length !== before) changed = true;
      }
      if (Array.isArray(userData.contacts)) {
        const before = userData.contacts.length;
        userData.contacts = userData.contacts.filter(c => c.username?.toLowerCase() !== u);
        if (userData.contacts.length !== before) changed = true;
      }
      if (changed) await env.PROMOCAT_KV.put(k.name, JSON.stringify(userData));
    } catch(e) { /* skip */ }
  }
}

// Store a picture, up to 10 MB. Returns false if it's too big.
const MAX_IMAGE_BYTES = 10 * 1024 * 1024;
async function putImage(env, key, request, contentType) {
  if (Number(request.headers.get('Content-Length')) > MAX_IMAGE_BYTES) return false;
  const stored = await env.PROMOCAT_R2.put(key, request.body, { httpMetadata: { contentType } });
  if (stored.size <= MAX_IMAGE_BYTES) return true;
  await env.PROMOCAT_R2.delete(key);
  return false;
}

// ── Storage quota helpers ─────────────────────────────────────────────────────

async function getUserStorageBytes(env, username) {
  const raw = await env.PROMOCAT_KV.get('storage:' + username.toLowerCase());
  return raw ? parseInt(raw, 10) : 0;
}

async function adjustUserStorage(env, username, delta) {
  const current = await getUserStorageBytes(env, username);
  const next    = Math.max(0, current + delta);
  await env.PROMOCAT_KV.put('storage:' + username.toLowerCase(), String(next));
  return next;
}

const RESERVED_NAMES = new Set(['johnadmin', 'admin', 'administrator', 'promocat', 'thepromocat', 'support', 'help', 'system', '__proto__', 'constructor', 'prototype', 'tostring', 'valueof', 'hasownproperty']);

// ── Main handler ──────────────────────────────────────────────────────────────

export default {
  // Safety net: a bad request or a bug answers with a readable error instead of a dead connection
  async fetch(request, env) {
    let res;
    try { res = await handleRequest(request, env); }
    catch (e) {
      const bad = e instanceof SyntaxError || e instanceof URIError;
      if (!bad) console.error(request.method, new URL(request.url).pathname, e.stack || e.message);
      res = json({ error: bad ? 'That request could not be read' : 'Something went wrong on our side. Please try again.' }, bad ? 400 : 500, getCorsHeaders(request));
    }
    const out = new Response(res.body, res);
    out.headers.set('X-Content-Type-Options', 'nosniff'); // files are only ever what they were uploaded as
    out.headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
    return out;
  },
};

async function handleRequest(request, env) {
    const CORS = getCorsHeaders(request);

    // CORS preflight
    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: CORS });
    }

    const url  = new URL(request.url);
    const path = url.pathname.replace(/\/$/, '');
    // Username at the end of a path. Many are email addresses, which browsers may send encoded.
    const nameIn = prefix => decodeURIComponent(path.slice(prefix.length)).toLowerCase();

    // ════════════════════════════════════════════════════════════════════════
    // POST /register
    // Body: { username, password, inviteCode }
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/register' && request.method === 'POST') {
      const body = await request.json();
      const { username, password } = body;
      // Accept either field name; code is optional
      const submittedCode = String(body.promoCode || body.inviteCode || '').trim();

      if (typeof username !== 'string' || typeof password !== 'string' || !username || !password)
        return json({ error: 'Missing fields' }, 400, CORS);
      if (easyPassword(password, username, body.displayName)) return json({ error: EASY_PASSWORD }, 400, CORS);
      if (await guessing(request, env, 'register')) return json({ error: 'Too many sign-ups from here. Try again in a few minutes.' }, 429, CORS);
      if (RESERVED_NAMES.has(username.toLowerCase())) return json({ error: 'Username already taken' }, 409, CORS);
      if (!await passedTurnstile(request, env, body.turnstileToken))
        return json({ error: 'The security check didn\'t go through. Please try it again.' }, 403, CORS);

      // ── Promo code system (optional) ──
      // If a code is provided, validate it and track usage.
      // If no code is provided, registration proceeds normally.
      let _inviteCreatedBy = null;

      if (submittedCode) {
        const codeLower = submittedCode.toLowerCase();
        let codeValid = false;

        if (codeLower === 'meowmeow') {
          // Master admin code — always valid, no tracking needed
          codeValid = true;
          _inviteCreatedBy = 'admin';
        } else {
          // Check pro user codes: stored as procode:<username> = { code, owner, active }
          const procodeList = { keys: await listReviews(env, 'procode:') };
          for (const k of procodeList.keys) {
            const raw = await env.PROMOCAT_KV.get(k.name);
            if (!raw) continue;
            const pc = JSON.parse(raw);
            if ((pc.code || '').toLowerCase() === codeLower && pc.active !== false) {
              codeValid = true;
              _inviteCreatedBy = pc.owner;
              // Track usage count
              pc.useCount = (pc.useCount || 0) + 1;
              pc.lastUsed = Date.now();
              await env.PROMOCAT_KV.put(k.name, JSON.stringify(pc));
              break;
            }
          }
        }

        // Only reject if a code was entered but it's wrong
        if (!codeValid)
          return json({ error: 'Invalid promo code' }, 403, CORS);
      }

      if (username.length < 3 || username.length > 60 || !/^[a-zA-Z0-9_\-\.@+]+$/.test(username))
        return json({ error: 'Username must be 3–60 chars (letters, numbers, @, ., _, -)' }, 400, CORS);

      if (password.length < 6)
        return json({ error: 'Password must be at least 6 characters' }, 400, CORS);

      const userKey  = 'user:' + username.toLowerCase();
      const existing = await env.PROMOCAT_KV.get(userKey);
      if (existing) return json({ error: 'Username already taken' }, 409, CORS);

      const hk = handleKey(username);
      if (!hk) return json({ error: 'A username needs at least one letter or number' }, 400, CORS);
      if (env.NAMES && !(await names(env, { op: 'claim', key: 'h~' + hk, id: 'u:' + username.toLowerCase() })).ok)
        return json({ error: 'That name is taken on PromoCat' }, 409, CORS);   // by a person, an artist or a label

      const salt     = randomSalt();
      const pwHash   = await hashPassword(password, salt);
      const userData = { username, salt, pwHash, createdAt: Date.now(), profiles: [],
        invitedBy: _inviteCreatedBy || null };
      await env.PROMOCAT_KV.put(userKey, JSON.stringify(userData));
      await dirPut(env, 'u', username.toLowerCase(), userDirMeta(userData));

      // Notify johnadmin of new signup — write directly to KV (no helper dependency)
      try {
        const _adminNotifKey = 'notif:johnadmin';
        const _existingRaw   = await env.PROMOCAT_KV.get(_adminNotifKey);
        const _existing      = _existingRaw ? JSON.parse(_existingRaw) : [];
        _existing.unshift({
          id:        Math.random().toString(36).slice(2),
          type:      'new_user',
          from:      username,
          title:     'New User Joined',
          message:   '@' + username + ' just signed up' + (_inviteCreatedBy ? ' via @' + _inviteCreatedBy : ''),
          newUser:   username,
          usedCode:  submittedCode || null,
          at:        Date.now(),
          createdAt: Date.now(),
          read:      false,
        });
        await env.PROMOCAT_KV.put(_adminNotifKey, JSON.stringify(_existing.slice(0, 100)));
      } catch(e) {}

      return json({ ok: true, message: 'Account created' }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // POST /login
    // Body: { username, password }
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/login' && request.method === 'POST') {
      const { username, password } = await request.json();
      if (typeof username !== 'string' || typeof password !== 'string' || !username || !password) return json({ error: 'Missing credentials' }, 400, CORS);
      if (await guessing(request, env, 'login:' + username.toLowerCase()))
        return json({ error: 'Too many tries. Wait a few minutes and try again.' }, 429, CORS);

      const userData = await loadUser(env, username);
      if (!userData) {
        await hashPassword(password, 'nobody'); // take as long as a real check, so timing doesn't reveal which names exist
        return json({ error: 'Invalid username or password' }, 401, CORS);
      }

      if (!await passwordMatches(password, userData.salt, userData.pwHash)) return json({ error: 'Invalid username or password' }, 401, CORS);
      if (!userData.pwHash.startsWith(STRONG)) {
        const now = await loadUser(env, username);
        if (now) await saveUser(env, now); // saving strengthens it
      }

      const role  = roleOf(userData);
      const token = await newSession(env, userData);

      return json({ ok: true, token, username: userData.username, role }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // GET /verify
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/verify' && request.method === 'GET') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Invalid or expired token' }, 401, CORS);
      // Always return admin for johnadmin
      const role = user.username.toLowerCase() === 'johnadmin' ? 'admin' : (user.role || 'user');
      return json({ ok: true, username: user.username, role }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // /pages — artist & label pages (see handlePages)
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/pages' || path.startsWith('/pages/')) return handlePages(path, request, env, url, CORS);
    if (path === '/forum' || path.startsWith('/forum/')) return handleForum(path, request, env, url, CORS);

    // ════════════════════════════════════════════════════════════════════════
    // GET /vapid-public-key — return public VAPID key for client subscription
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/vapid-public-key' && request.method === 'GET') {
      const key = env.VAPID_PUBLIC_KEY || '';
      return json({ ok: true, key }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // POST /push-subscribe — save a push subscription for this user
    // Body: { subscription }  (PushSubscription JSON)
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/push-subscribe' && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const { subscription } = await request.json();
      if (typeof subscription?.endpoint !== 'string' || !subscription.endpoint.startsWith('https://') || !isPublicHost(subscription.endpoint) || JSON.stringify(subscription).length > 4000) return json({ error: 'Invalid subscription' }, 400, CORS);
      // Store subscription — one per user (latest device wins; could extend to array)
      await env.PROMOCAT_KV.put('push:' + user.username.toLowerCase(), JSON.stringify(subscription));
      return json({ ok: true }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // DELETE /push-subscribe — remove push subscription (user unsubscribed)
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/push-subscribe' && request.method === 'DELETE') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      await env.PROMOCAT_KV.delete('push:' + user.username.toLowerCase());
      return json({ ok: true }, 200, CORS);
    }


    // ════════════════════════════════════════════════════════════════════════
    if (path === '/preferences') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const userData = await loadUser(env, user.username);
      if (!userData) return json({ error: 'User not found' }, 404, CORS);

      if (request.method === 'GET') {
        return json({ ok: true, preferences: userData.preferences || {} }, 200, CORS);
      }
      if (request.method === 'PUT') {
        const body = await request.json();
        if ('displayName' in body) body.displayName = cleanText(body.displayName, 80).trim();
        userData.preferences = { ...(userData.preferences || {}), ...body };
        await saveUser(env, userData);
        return json({ ok: true, preferences: userData.preferences }, 200, CORS);
      }
    }

    // ════════════════════════════════════════════════════════════════════════
    // GET /user-profile/:username  — fetch a user's public profile (auth required)
    // ════════════════════════════════════════════════════════════════════════
    if (path.startsWith('/user-profile/') && request.method === 'GET') {
      const viewer = await getUser(request, env);
      if (!viewer) return json({ error: 'Unauthorised' }, 401, CORS);
      const targetUsername = nameIn('/user-profile/');
      const userData = await loadUser(env, targetUsername);
      if (!userData) return json({ error: 'User not found' }, 404, CORS);
      const pages = [];
      for (const id of await ensureUserPages(env, targetUsername)) {
        const p = await loadPage(env, id);
        if (!p || pageRank(p, targetUsername) < PAGE_RANK.admin) continue;
        const { team, roster, labels, senders, autoSend, ...kit } = p;
        pages.push(kit);
      }
      // Return safe public fields only
      return json({
        ok:         true,
        username:   userData.username,
        profiles:   pages.filter(p => p.type === 'artist'),
        labels:     pages.filter(p => p.type === 'label'),
        role:       userData.role || 'user',
        joinedAt:   userData.createdAt || null,
        trackCount: Array.isArray(userData.playlist) ? userData.playlist.length : 0,
      }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // POST /upload
    // Headers: Authorization: Bearer <token>
    //          X-File-Name: filename.mp3
    //          X-File-Size: 12345678   (bytes, for pre-flight quota check)
    //          X-File-Type: audio/mpeg
    //          Content-Type: application/octet-stream (raw body = file bytes)
    //
    // Returns: { ok, key, url, filename, mimeType, size, uploadedAt }
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/upload' && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);

      // ── Validate headers ──
      const fileName = request.headers.get('X-File-Name') || 'audio';
      let fileSize = Math.max(parseInt(request.headers.get('X-File-Size') || '0', 10) || 0, parseInt(request.headers.get('Content-Length') || '0', 10) || 0);
      const fileType = (request.headers.get('X-File-Type') || '').toLowerCase();

      if (!ALLOWED_MIME_TYPES.has(fileType))
        return json({ error: `File type not allowed: ${fileType}. Accepted: MP3, WAV, FLAC, AIFF, OGG, M4A` }, 415, CORS);

      // ── Check user quota (role-based) ──
      const userData2 = await loadUser(env, user.username);
      const userRole2 = userData2?.role || user.role || 'user';
      const maxFileBytes = getMaxFileBytes(userRole2, user.username);

      if (!(fileSize > 0)) return json({ error: 'That file is empty' }, 400, CORS);
      if (fileSize > maxFileBytes)
        return json({ error: `File too large: ${formatBytes(fileSize)}. Your ${userRole2} plan allows up to ${formatBytes(maxFileBytes)} per file.` }, 413, CORS);

      const storageLimit = getStorageLimit(userRole2, user.username);
      let currentUsage = await getUserStorageBytes(env, user.username);
      const replaces = String(request.headers.get('X-Replaces') || '');
      if (replaces && replaces.split('/')[0] === user.username.toLowerCase()) {   // swapping a track's file: the old one is about to go
        const old = await kvJson(env, 'file:' + replaces, null);
        if (old && old.owner.toLowerCase() === user.username.toLowerCase()) currentUsage = Math.max(0, currentUsage - (old.size || 0));
      }
      if (storageLimit !== Infinity && currentUsage + fileSize > storageLimit)
        return json({
          error: `Storage quota exceeded. Used: ${formatBytes(currentUsage)}, Limit: ${formatStorageLimit(userRole2, user.username)}`,
          used: currentUsage,
          limit: storageLimit,
        }, 413, CORS);

      // ── Stream body to R2 ──
      // Key format: <username>/<uuid>/<sanitised-filename>
      const safeFileName = fileName.replace(/[^a-zA-Z0-9._-]/g, '_');
      const key = `${user.username.toLowerCase()}/${randomId()}/${safeFileName}`;

      try {
        const stored = await env.PROMOCAT_R2.put(key, request.body, {
          httpMetadata: {
            contentType: fileType,
            contentDisposition: `inline; filename="${safeFileName}"`,
          },
          customMetadata: {
            owner:      user.username,
            uploadedAt: String(Date.now()),
            originalName: fileName.slice(0, 300),
          },
        });
        fileSize = stored.size; // the real size counts, whatever the headers said
        if (fileSize > maxFileBytes || currentUsage + fileSize > storageLimit) {
          await env.PROMOCAT_R2.delete(key);
          return json({ error: 'That file is too big for your plan' }, 413, CORS);
        }
      } catch (err) {
        return json({ error: 'Upload to storage failed: ' + err.message }, 500, CORS);
      }

      // ── Update quota ──
      const newUsage = await adjustUserStorage(env, user.username, fileSize);

      // ── Store file record in KV so we can list/delete later ──
      const fileRecord = {
        key,
        filename:   fileName,
        mimeType:   fileType,
        size:       fileSize,
        owner:      user.username,
        uploadedAt: Date.now(),
      };
      await env.PROMOCAT_KV.put('file:' + key, JSON.stringify(fileRecord));

      // ── Build the audio URL (served via GET /audio/:key) ──
      const audioUrl = url.origin + '/audio/' + key;

      return json({
        ok:         true,
        key,
        url:        audioUrl,
        filename:   fileName,
        mimeType:   fileType,
        size:       fileSize,
        used:       newUsage,
        limit:      storageLimit === Infinity ? -1 : storageLimit,
        usedFormatted:  formatBytes(newUsage),
        limitFormatted: formatStorageLimit(userRole2, user.username),
        pct:        storageLimit === Infinity ? 0 : Math.round(newUsage / storageLimit * 100),
        uploadedAt: fileRecord.uploadedAt,
      }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // ════════════════════════════════════════════════════════════════════════
    // POST /upload-avatar — store profile photo in R2, return public URL
    // GET  /avatar/:username — serve avatar from R2 (public)
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/upload-avatar' && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const fileType = (request.headers.get('X-File-Type') || 'image/jpeg').toLowerCase();
      const allowed  = new Set(['image/jpeg','image/jpg','image/png','image/webp','image/gif']);
      if (!allowed.has(fileType)) return json({ error: 'Only JPEG, PNG, WebP or GIF allowed' }, 415, CORS);
      const key = 'avatars/' + user.username.toLowerCase() + '/avatar';
      try {
        if (!await putImage(env, key, request, fileType)) return json({ error: 'That picture is too big. The limit is 10 MB.' }, 413, CORS);
      } catch(err) {
        return json({ error: 'Upload failed: ' + err.message }, 500, CORS);
      }
      const avatarUrl = url.origin + '/avatar/' + user.username.toLowerCase();
      // Save into preferences so it syncs to all devices
      const userData = await loadUser(env, user.username);
      if (userData) {
        userData.preferences = { ...(userData.preferences || {}),
          userProfile: { ...(userData.preferences?.userProfile || {}), photo: avatarUrl }
        };
        await saveUser(env, userData);
      }
      return json({ ok: true, url: avatarUrl }, 200, CORS);
    }

    // POST /upload-track-art — store track artwork in R2, return public URL
    if (path === '/upload-track-art' && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const fileType = (request.headers.get('X-File-Type') || 'image/jpeg').toLowerCase();
      const allowed  = new Set(['image/jpeg','image/jpg','image/png','image/webp','image/gif']);
      if (!allowed.has(fileType)) return json({ error: 'Only JPEG, PNG, WebP or GIF allowed' }, 415, CORS);
      const ext = fileType === 'image/png' ? 'png' : fileType === 'image/webp' ? 'webp' : 'jpg';
      const key = 'track-art/' + user.username.toLowerCase() + '/' + randomId() + '.' + ext;
      try {
        if (!await putImage(env, key, request, fileType)) return json({ error: 'That picture is too big. The limit is 10 MB.' }, 413, CORS);
      } catch(err) {
        return json({ error: 'Upload failed: ' + err.message }, 500, CORS);
      }
      const artUrl = url.origin + '/track-art/' + key;
      return json({ ok: true, url: artUrl }, 200, CORS);
    }

    // GET /track-art/track-art/:username/:filename — serve track artwork from R2
    if (path.startsWith('/track-art/') && request.method === 'GET') {
      const key = path.replace('/track-art/', '');
      const obj = await env.PROMOCAT_R2.get(key);
      if (!obj) return json({ error: 'Not found' }, 404, CORS);
      return new Response(obj.body, {
        headers: { 'Content-Type': obj.httpMetadata?.contentType || 'image/jpeg', 'Cache-Control': 'public, max-age=31536000', ...CORS }
      });
    }

    // POST /upload-gallery-photo — upload a gallery photo with a unique key
    if (path === '/upload-gallery-photo' && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const fileType = (request.headers.get('X-File-Type') || 'image/jpeg').toLowerCase();
      const allowed  = new Set(['image/jpeg','image/jpg','image/png','image/webp','image/gif']);
      if (!allowed.has(fileType)) return json({ error: 'Only JPEG, PNG, WebP or GIF allowed' }, 415, CORS);
      if (fileType.startsWith('image/') && false) {} // type check done above
      // Unique key per photo — timestamp + random
      const ext = fileType === 'image/png' ? 'png' : fileType === 'image/webp' ? 'webp' : 'jpg';
      const key = 'avatars/' + user.username.toLowerCase() + '/gallery/' + Date.now() + '_' + randomId() + '.' + ext;
      try {
        if (!await putImage(env, key, request, fileType)) return json({ error: 'That picture is too big. The limit is 10 MB.' }, 413, CORS);
      } catch(err) {
        return json({ error: 'Upload failed: ' + err.message }, 500, CORS);
      }
      const photoUrl = url.origin + '/gallery-photo/' + key;
      return json({ ok: true, url: photoUrl }, 200, CORS);
    }

    // GET /gallery-photo/avatars/:username/gallery/:filename — serve gallery photo
    if (path.startsWith('/gallery-photo/') && request.method === 'GET') {
      const key = path.replace('/gallery-photo/', '');
      const obj = await env.PROMOCAT_R2.get(key);
      if (!obj) return json({ error: 'Not found' }, 404, CORS);
      return new Response(obj.body, {
        headers: { 'Content-Type': obj.httpMetadata?.contentType || 'image/jpeg', 'Cache-Control': 'public, max-age=31536000', ...CORS }
      });
    }

    if (path.startsWith('/avatar/') && request.method === 'GET') {
      const username = nameIn('/avatar/');
      const obj = await env.PROMOCAT_R2.get('avatars/' + username + '/avatar');
      if (!obj) return new Response('Not found', { status: 404, headers: CORS });
      const headers = new Headers(CORS);
      headers.set('Content-Type', obj.httpMetadata?.contentType || 'image/jpeg');
      headers.set('Cache-Control', 'public, max-age=3600');
      return new Response(obj.body, { headers });
    }

    // ════════════════════════════════════════════════════════════════════════
    // GET /audio/*  — serve audio from R2 with range request support
    //
    // Locked: the address must carry a signature from POST /audio-pass, which only someone
    // allowed to hear the file can get, and it stops working after a day. A copied address
    // dies on its own; a shared link plays through its own route (/share/:slug/a/:i).
    // ════════════════════════════════════════════════════════════════════════
    if (path.startsWith('/audio/') && request.method === 'GET') {
      const key      = path.slice('/audio/'.length);
      if (!key) return json({ error: 'Missing key' }, 400, CORS);
      const e = Number(url.searchParams.get('e'));
      if (!(e > Date.now()) || !sameText(url.searchParams.get('t') || '', await audioHmac(env, 'a|' + key + '|' + e)))
        return json({ error: 'This audio address has expired. Reload to get a new one.' }, 403, CORS);
      // Extract filename from key (e.g. john/abc123/mysong.mp3 → mysong.mp3)
      const review = !!url.searchParams.get('r') && sameText(url.searchParams.get('r'), await audioHmac(env, 'r|' + key + '|' + e));   // PromoCat listening to a report
      return serveR2(env, key, request, CORS, url.searchParams.get('download') === '1' ? key.split('/').pop() || 'track' : '', review);
    }

    // ════════════════════════════════════════════════════════════════════════
    // POST /audio-pass  — signed addresses for the files this account may hear
    // Body: { items: [{ u: url, p?: pageId }] }  →  { passes: { url: signedUrl } }
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/audio-pass' && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const body = await request.json().catch(() => ({}));
      const items = Array.isArray(body.items) ? body.items.slice(0, 300) : [];
      const memo = { page: {} }, exp = passExp(), passes = {}, down = [], bl = (await blockedSet(env)).k;
      const movedOf = {};   // per owner: files their tracks were moved off (POST /replace-audio)
      for (const it of items) {
        const u = String(it?.u || '');
        let key = audioKeyOf(u);
        if (!key || passes[u]) continue;
        const owner = key.split('/')[0];
        if (owner && owner !== 'clips') {
          movedOf[owner] ||= await kvJson(env, 'moved:' + owner, {});
          if (typeof movedOf[owner][key] === 'string') key = movedOf[owner][key];
        }
        if (bl[key]) { down.push(u); continue; }   // taken down after a report
        if (await canHear(env, user, key, it.p, memo)) passes[u] = await audioUrl(env, key, exp);
      }
      return json({ ok: true, passes, exp, down }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // 30-second previews. The owner's app cuts them (it has the decoded audio) and sends a WAV;
    // they are what a shared link plays to anyone the link wasn't made for.
    // PUT /clip  headers: X-Track-Key, X-Clip-Start, X-Clip-Len, X-Clip-Dur (the whole track)   body: audio/wav
    // POST /clips-missing { keys } → { missing: [keys of yours with no preview yet] }
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/clip' && request.method === 'PUT') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const key = String(request.headers.get('X-Track-Key') || '');
      if (!key || key.split('/')[0] !== user.username.toLowerCase() || !await env.PROMOCAT_KV.get('file:' + key))
        return json({ error: 'Not your track' }, 403, CORS);
      if (Number(request.headers.get('Content-Length') || 0) > 8e6) return json({ error: 'Preview too large' }, 413, CORS);
      const buf = await request.arrayBuffer();
      const head = new TextDecoder().decode(new Uint8Array(buf, 0, Math.min(12, buf.byteLength)));
      if (buf.byteLength > 8e6 || buf.byteLength < 1000 || !head.startsWith('RIFF') || head.slice(8) !== 'WAVE') return json({ error: 'Not a WAV preview' }, 400, CORS);
      const num = (h, max) => String(Math.max(0, Math.min(max, Number(request.headers.get(h)) || 0)).toFixed(2));
      await env.PROMOCAT_R2.put(clipKey(key), buf, { httpMetadata: { contentType: 'audio/wav' }, customMetadata: { start: num('X-Clip-Start', 36000), len: num('X-Clip-Len', 40), dur: num('X-Clip-Dur', 36000) } });
      return json({ ok: true }, 200, CORS);
    }
    // PUT /pin-clip  headers: X-Page-Id, X-Pin-Id   body: audio/wav — the 30 seconds an artist pinned
    if (path === '/pin-clip' && request.method === 'PUT') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const page = await loadPage(env, String(request.headers.get('X-Page-Id') || ''));
      if (!page || pageRank(page, user.username.toLowerCase()) < PAGE_RANK.manager) return json({ error: 'Not your page' }, 403, CORS);
      const pin = (page.pins || []).find(p => p.id === String(request.headers.get('X-Pin-Id') || ''));
      if (!pin) return json({ error: 'No such snippet' }, 404, CORS);
      if (Number(request.headers.get('Content-Length') || 0) > 8e6) return json({ error: 'Snippet too large' }, 413, CORS);
      const buf = await request.arrayBuffer();
      const head = new TextDecoder().decode(new Uint8Array(buf, 0, Math.min(12, buf.byteLength)));
      if (buf.byteLength > 8e6 || buf.byteLength < 1000 || !head.startsWith('RIFF') || head.slice(8) !== 'WAVE') return json({ error: 'Not a WAV snippet' }, 400, CORS);
      await env.PROMOCAT_R2.put(pinKey(page.id, pin.id), buf, { httpMetadata: { contentType: 'audio/wav' } });
      _snipCache.delete(page.id);
      return json({ ok: true }, 200, CORS);
    }
    if (path === '/clips-missing' && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const body = await request.json().catch(() => ({})), me = user.username.toLowerCase();
      const keys = (Array.isArray(body.keys) ? body.keys : []).map(String).filter(k => k.split('/')[0] === me).slice(0, 100);
      const have = await Promise.all(keys.map(k => env.PROMOCAT_R2.head(clipKey(k)).catch(() => null)));
      return json({ ok: true, missing: keys.filter((k, i) => !have[i]) }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // DELETE /audio/*  — delete a file from R2 (owner only)
    // Header: Authorization: Bearer <token>
    // ════════════════════════════════════════════════════════════════════════
    if (path.startsWith('/audio/') && request.method === 'DELETE') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);

      const key    = path.slice('/audio/'.length);
      const recRaw = await env.PROMOCAT_KV.get('file:' + key);
      if (!recRaw) return json({ error: 'File not found' }, 404, CORS);

      const record = JSON.parse(recRaw);
      if (record.owner.toLowerCase() !== user.username.toLowerCase())
        return json({ error: 'Forbidden — you do not own this file' }, 403, CORS);

      await env.PROMOCAT_R2.delete(key);
      await env.PROMOCAT_R2.delete(clipKey(key)).catch(() => {});
      await env.PROMOCAT_KV.delete('file:' + key);
      await adjustUserStorage(env, user.username, -record.size);

      return json({ ok: true, freed: record.size }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════
    // POST /replace-audio { from, to } — a track got a new file: every copy of it points at the
    // new one (inboxes, saved tracks, page inboxes, sent history, share links), and the old file goes.
    // ════════════════════════════════════════════════════════════════
    if (path === '/replace-audio' && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const body = await request.json().catch(() => ({}));
      const me = user.username.toLowerCase(), from = audioKeyOf(body.from) || String(body.from || ''), to = audioKeyOf(body.to) || String(body.to || '');
      const mineKey = k => /^[^/]+\/[\w-]{1,80}\/[\w.-]{1,300}$/.test(k) && k.split('/')[0] === me;
      if (!mineKey(from) || !mineKey(to) || from === to) return json({ error: 'Both files must be your own uploads' }, 400, CORS);
      const oldRec = await kvJson(env, 'file:' + from, null), newRec = await kvJson(env, 'file:' + to, null);
      if (!newRec || newRec.owner.toLowerCase() !== me) return json({ error: 'The new file was not found' }, 404, CORS);
      if (oldRec && oldRec.owner.toLowerCase() !== me) return json({ error: 'Forbidden — you do not own this file' }, 403, CORS);
      if ((await blockedSet(env)).k[from]) return json({ error: 'This track was taken down after a report, so its file can’t be swapped.', takenDown: true }, 451, CORS);

      const swap = u => typeof u !== 'string' || audioKeyOf(u) !== from ? null : u.startsWith('r2://') ? 'r2://' + to : u.slice(0, u.indexOf('/audio/') + 7) + to;
      const STALE = ['waveform', 'mixReport', 'lufs', 'lra', 'shortTermMax', 'truePeak', 'samplePeak', 'beatOffset', 'downbeatOffset', 'bpmConfidence', 'variableTempo', 'keyConfidence', 'duration', 'beatBpm', 'analysisVersion'];
      const fix = t => { const n = t && swap(t.url); if (!n) return false; t.url = n; for (const f of STALE) delete t[f]; return true; };
      let copies = 0;

      // Everyone it could have reached: who it was sent to, and who they're connected with
      const sender = await loadUser(env, me);
      const sent = Array.isArray(sender?.sentTracks) ? sender.sentTracks : [];
      const people = new Set(sent.map(s => String(s.to || '').toLowerCase()).filter(Boolean));
      for (const k of await listReviews(env, 'conn:')) {
        const p = k.name.split(':');
        if (p.length !== 3 || !p.includes(me)) continue;
        const c = await kvJson(env, k.name, null);
        if (c?.status === 'accepted') people.add((c.from?.toLowerCase() === me ? c.to : c.from)?.toLowerCase());
      }
      const pages = new Set(sent.map(s => s.pageId).filter(Boolean));
      for (const id of pages) {
        const page = await loadPage(env, id).catch(() => null);
        if (!page) continue;
        const box = await kvJson(env, 'pageinbox:' + id, []);
        let n = 0;
        for (const s of box) if (String(s.from || '').toLowerCase() === me && fix(s.track)) n++;
        if (n) { await env.PROMOCAT_KV.put('pageinbox:' + id, JSON.stringify(box)); copies += n; }
        for (const name of Object.keys(page.team || {})) people.add(name.toLowerCase());
      }
      people.delete(me); people.delete(undefined);
      for (const name of people) {
        try {
          const u = await loadUser(env, name);
          if (!u) continue;
          let n = 0;
          for (const t of [...(u.inbox || []), ...(u.playlist || [])]) if (fix(t)) n++;
          if (n) { await saveUser(env, u); copies += n; }
          const g = await kvJson(env, 'got:' + name, null);   // they could hear the old file, so they can hear the new one
          if (Array.isArray(g) && g.includes(from) && !g.includes(to)) await env.PROMOCAT_KV.put('got:' + name, JSON.stringify([...g.filter(k => k !== from), to]));
        } catch (e) {}
      }

      // The sender's share links (their own library is saved by their app)
      for (const k of await listReviews(env, 'sharelink:' + me + ':')) {
        const s = await kvJson(env, 'share:' + k.name.split(':')[2], null);
        if (!s || !Array.isArray(s.tracks)) continue;
        let n = 0;
        for (const t of s.tracks) if (fix(t)) n++;
        if (n) { await putShare(env, s); copies += n; }
      }

      // A copy this missed, on someone's device or in a backup, still plays: /audio-pass follows this
      const moved = await kvJson(env, 'moved:' + me, {});
      for (const k of Object.keys(moved)) if (moved[k] === from) moved[k] = to;
      moved[from] = to;
      const keep = Object.keys(moved).slice(-2000);
      await env.PROMOCAT_KV.put('moved:' + me, JSON.stringify(Object.fromEntries(keep.map(k => [k, moved[k]]))));

      // Last, the old file itself
      let freed = 0;
      if (oldRec) {
        await env.PROMOCAT_R2.delete(from);
        await env.PROMOCAT_R2.delete(clipKey(from)).catch(() => {});
        await env.PROMOCAT_KV.delete('file:' + from);
        freed = oldRec.size || 0;
        await adjustUserStorage(env, me, -freed);
      }
      return json({ ok: true, copies, freed }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // POST /admin-remove-track — remove a track URL from ALL users' promo playlists
    // Called when owner permanently deletes a track
    // Body: { url, title }
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/admin-remove-track' && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const { url: trackUrl, title } = await request.json();
      if (typeof trackUrl !== 'string' || !trackUrl) return json({ error: 'url required' }, 400, CORS);
      const mine = user.username.toLowerCase() + '/';
      if (!trackUrl.startsWith('r2://' + mine) && !trackUrl.startsWith(url.origin + '/audio/' + mine))
        return json({ ok: true, purged: 0 }, 200, CORS); // only the uploader can pull a track from other people's playlists

      // Scan all users and remove this track from their promoPlaylists
      const allUsers = { keys: await listReviews(env, 'user:') };
      let purged = 0;
      for (const k of allUsers.keys) {
        try {
          const raw = await env.PROMOCAT_KV.get(k.name);
          if (!raw) continue;
          const userData = JSON.parse(raw);
          if (!Array.isArray(userData.promoPlaylists)) continue;
          if (!userData.promoPlaylists.some(pl => pl.tracks?.some(t => t.url === trackUrl))) continue;
          for (const pl of userData.promoPlaylists) if (pl.tracks) pl.tracks = pl.tracks.filter(t => t.url !== trackUrl);
          await env.PROMOCAT_KV.put(k.name, JSON.stringify(userData));
          purged++;
        } catch(e) { /* skip bad records */ }
      }
      return json({ ok: true, purged }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // POST /schedule-delete — schedule a file for deletion after N days
    // Body: { url, title, deleteAt (timestamp ms) }
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/schedule-delete' && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const { url: trackUrl, title, deleteAt } = await request.json();
      if (typeof trackUrl !== 'string' || !(deleteAt > Date.now()) || deleteAt > Date.now() + 366 * 864e5) return json({ error: 'url and deleteAt required' }, 400, CORS);

      // Store scheduled deletion record
      const record = {
        url: trackUrl,
        title,
        owner: user.username,
        scheduledAt: Date.now(),
        deleteAt,
      };
      // Key by owner+url hash for easy lookup
      const key = 'scheduled-delete:' + user.username + ':' + btoa(encodeURIComponent(trackUrl)).replace(/[^a-zA-Z0-9]/g, '').slice(0, 32);
      await env.PROMOCAT_KV.put(key, JSON.stringify(record), {
        expiration: Math.floor(deleteAt / 1000) + 86400 // expire KV record 1 day after scheduled delete
      });
      return json({ ok: true, deleteAt }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // ════════════════════════════════════════════════════════════════════════
    // POST /recalc-storage  — recalculate storage from actual file: KV records
    // Fixes inflated counts from orphaned/undeleted file records
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/recalc-storage' && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const uname = user.username.toLowerCase();
      // Sum all file: records for this user
      const prefix = 'file:' + uname + '/';
      let cursor2, total = 0, count = 0;
      do {
        const listed = await env.PROMOCAT_KV.list({ prefix, cursor: cursor2 });
        for (const k of listed.keys) {
          try {
            const raw = await env.PROMOCAT_KV.get(k.name);
            if (raw) { const rec = JSON.parse(raw); total += rec.size || 0; count++; }
          } catch(e) {}
        }
        cursor2 = listed.list_complete ? undefined : listed.cursor;
      } while (cursor2);
      // Write corrected value
      await env.PROMOCAT_KV.put('storage:' + uname, String(total));
      return json({ ok: true, recalculated: total, files: count, formatted: formatBytes(total) }, 200, CORS);
    }

    // GET /storage  — current user's storage usage
    // Header: Authorization: Bearer <token>
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/storage' && request.method === 'GET') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);

      const used  = await getUserStorageBytes(env, user.username);
      const uData = await loadUser(env, user.username);
      const uRole = uData?.role || user.role || 'user';
      const lim   = getStorageLimit(uRole, user.username);
      return json({
        ok:    true,
        used,
        limit: lim === Infinity ? -1 : lim,
        usedFormatted:  formatBytes(used),
        limitFormatted: formatStorageLimit(uRole, user.username),
        pct: lim === Infinity ? 0 : Math.round((used / lim) * 100),
      }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // GET /search-users?q= — search users by username (for entity member search)
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/search-users' && request.method === 'GET') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      // One handler for every search box. Some UIs read `users`, others `results`
      // (a second, unreachable handler used to return `results`, so those UIs
      // always showed nothing) — return both.
      const q = (url.searchParams.get('q') || '').toLowerCase().trim().replace(/^@/, '');
      if (!q || q.length < 2) return json({ ok: true, users: [], results: [] }, 200, CORS);
      if (url.searchParams.get('all') === '1') {   // the one search box: artists, labels and people
        const found = dirSearch(await dirLive(env), q, ['a', 'l', 'u'], user.username.toLowerCase());
        const card = e => e.kind === 'u' ? { username: e.id, name: e.n || e.id, displayName: e.n, tagline: e.t, photo: e.p }
          : { id: e.id, type: e.kind === 'l' ? 'label' : 'artist', name: e.n, tagline: e.t, photo: e.p, verified: !!e.v, owner: e.o, handle: e.h || '' };
        const of = k => found.filter(e => e.kind === k).slice(0, 8).map(card);
        return json({ ok: true, artists: of('a'), labels: of('l'), people: of('u') }, 200, CORS);
      }
      const dir = dirSearch(await dirLive(env), q, ['u'], user.username.toLowerCase()).slice(0, 20);
      if (dir.length || await env.PROMOCAT_KV.get('dir:built')) {
        const users = dir.map(e => ({ username: e.id, displayName: e.n, name: e.n || e.id, tagline: e.t, photo: e.p, profilePhoto: e.p }));
        return json({ ok: true, users, results: users }, 200, CORS);
      }
      const list = { keys: await listReviews(env, 'user:') };
      const results = [];
      for (const k of list.keys) {
        const uname = k.name.replace('user:', '');
        if (uname === user.username.toLowerCase()) continue; // exclude self
        try {
          const raw = await env.PROMOCAT_KV.get(k.name);
          if (!raw) continue;
          const u = JSON.parse(raw);
          const profile     = (u.profiles || [])[0] || {};
          const displayName = u.preferences?.displayName || u.displayName || profile.name || '';
          // An email address is only found by someone who already knows all of it
          if (!(uname.includes('@') ? uname === q : uname.includes(q)) && !String(displayName).toLowerCase().includes(q)) continue;
          const photo = u.preferences?.userProfile?.photo || profile.photo || '';
          results.push({
            username:     u.username || uname,
            displayName,
            name:         displayName || u.username || uname,
            tagline:      profile.tagline || '',
            photo,
            profilePhoto: photo,
          });
          if (results.length >= 20) break;
        } catch(e) {}
      }
      return json({ ok: true, users: results, results }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // GET  /admin/claims — requests to verify or claim pages, waiting for a decision
    // POST /admin/claims { pageId, user, action: 'verify'|'transfer'|'deny'|'unverify', removeOld }
    //   verify: the page is official as it is. transfer: it's theirs now (and official); the old
    //   owner stays as an admin unless removeOld (a hacked or squatted page). unverify: no longer official.
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/admin/claims') {
      const admin = await getUser(request, env);
      if (!await isAdminUser(admin, env)) return json({ error: 'Forbidden' }, 403, CORS);
      if (request.method === 'GET') {
        const claims = [];
        for (const k of await listReviews(env, 'claim:')) { const c = await kvJson(env, k.name, null); if (c?.status === 'pending') claims.push(c); }
        return json({ ok: true, claims: claims.sort((a, b) => a.at - b.at) }, 200, CORS);
      }
      if (request.method === 'POST') {
        const b = await request.json().catch(() => ({})), page = await loadPage(env, String(b.pageId || ''));
        if (!page) return json({ error: 'Page not found' }, 404, CORS);
        if (b.action === 'unverify') { delete page.verified; await putPage(env, page); return json({ ok: true }, 200, CORS); }
        // verify: PromoCat already knows it's the real artist or label, so no request is needed
        if (b.action === 'verify' && b.direct) {
          const owner = String(page.createdBy || '').toLowerCase();
          page.verified = { at: Date.now(), by: admin.username, direct: true };
          await putPage(env, page);
          if (page.type === 'artist' && owner && await loadUser(env, owner)) await syncProfileSummary(env, owner);
          if (owner) await env.PROMOCAT_KV.delete('claim:' + page.id + ':' + owner);   // the owner's own request is answered
          if (owner && owner !== admin.username.toLowerCase())
            await addNotification(env, owner, { type: 'page_team', pageId: page.id, from: admin.username, title: page.name, message: page.name + ' is verified' });
          return json({ ok: true, page: { id: page.id, verified: true, owner } }, 200, CORS);
        }
        const who = String(b.user || '').toLowerCase(), key = 'claim:' + page.id + ':' + who, claim = await kvJson(env, key, null);
        if (!claim) return json({ error: 'No such request' }, 404, CORS);
        if (!['verify', 'transfer', 'deny'].includes(b.action)) return json({ error: 'action must be verify, transfer, deny or unverify' }, 400, CORS);
        if (b.action !== 'deny') {
          if (b.action === 'transfer' && page.team[who] !== 'owner') {
            if (!await loadUser(env, who)) return json({ error: 'That account no longer exists' }, 404, CORS);
            const was = page.createdBy;
            if (b.removeOld) { delete page.team[was]; await setUserPage(env, was, page.id, false); } else page.team[was] = 'admin';
            page.team[who] = 'owner'; page.createdBy = who;
            await setUserPage(env, who, page.id, true);
          }
          page.verified = { at: Date.now(), by: admin.username, code: claim.code, proof: claim.proof };
          await putPage(env, page);
          if (page.type === 'artist') for (const n of new Set([claim.owner, page.createdBy])) if (await loadUser(env, n)) await syncProfileSummary(env, n);
        }
        await env.PROMOCAT_KV.delete(key);
        await addNotification(env, who, { type: 'page_team', pageId: page.id, from: admin.username, title: page.name,
          message: b.action === 'deny' ? `Your request for ${page.name} wasn't approved. ${String(b.reason || '').slice(0, 300)}`.trim()
            : b.action === 'transfer' ? `${page.name} is yours now, and verified` : `${page.name} is verified` });
        return json({ ok: true, page: { id: page.id, verified: !!page.verified, owner: page.createdBy } }, 200, CORS);
      }
    }

    // ════════════════════════════════════════════════════════════════════════
    // PUT /admin/user-skin — push a custom skin to a specific user's preferences
    // Body: { username, skin }
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/admin/user-skin' && request.method === 'PUT') {
      const admin = await getUser(request, env);
      if (!await isAdminUser(admin, env)) return json({ error: 'Forbidden' }, 403, CORS);
      const { username, skin } = await request.json();
      if (!username || !skin) return json({ error: 'username and skin required' }, 400, CORS);
      const userData = await loadUser(env, username.toLowerCase());
      if (!userData) return json({ error: 'User not found' }, 404, CORS);
      // Merge into user's preferences
      const prefsKey = 'prefs:' + username.toLowerCase();
      let prefs = {};
      try { prefs = JSON.parse(await env.PROMOCAT_KV.get(prefsKey) || '{}'); } catch(e) {}
      prefs.theme = skin.name;
      prefs.adminSkin = { ...skin, adminSkin: true };
      await env.PROMOCAT_KV.put(prefsKey, JSON.stringify(prefs));
      // Notify the user
      await addNotification(env, username.toLowerCase(), {
        type: 'skin_assigned',
        message: 'Admin applied a custom skin "' + skin.name + '" to your app.',
        from: admin.username,
      });
      return json({ ok: true }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // PUT /admin/global-skin — push a skin to ALL users' preferences
    // Body: { skin }
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/admin/global-skin' && request.method === 'PUT') {
      const admin = await getUser(request, env);
      if (!await isAdminUser(admin, env)) return json({ error: 'Forbidden' }, 403, CORS);
      const { skin } = await request.json();
      if (!skin) return json({ error: 'skin required' }, 400, CORS);
      // Store as global skin in a special KV key — clients pick it up on next sync
      await env.PROMOCAT_KV.put('global:skin', JSON.stringify({ ...skin, adminSkin: true, updatedAt: Date.now() }));
      return json({ ok: true }, 200, CORS);
    }

    // POST /remove-from-inboxes — when a track is deleted, remove from all connected users' inboxes
    if (path === '/remove-from-inboxes' && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const { url, trackId } = await request.json();
      if (!url && !trackId) return json({ error: 'url or trackId required' }, 400, CORS);
      // Get all connections for this user
      const uname = user.username.toLowerCase();
      const connList = { keys: await listReviews(env, 'conn:') };
      let removed = 0;
      for (const k of connList.keys) {
        if (!k.name.split(':').includes(uname)) continue;
        try {
          const connRaw = await env.PROMOCAT_KV.get(k.name);
          if (!connRaw) continue;
          const conn = JSON.parse(connRaw);
          if (conn.status !== 'accepted') continue;
          // Find the other user in the connection
          const other = conn.from?.toLowerCase() === uname ? conn.to?.toLowerCase() : conn.from?.toLowerCase();
          if (!other) continue;
          const otherData = await loadUser(env, other);
          if (!otherData || !Array.isArray(otherData.inbox)) continue;
          const before = otherData.inbox.length;
          otherData.inbox = otherData.inbox.filter(t => {
            if (t.senderUsername?.toLowerCase() !== uname) return true; // only what you sent them yourself
            if (url && t.url === url) return false;
            if (trackId && t.id === trackId) return false;
            return true;
          });
          if (otherData.inbox.length < before) {
            await saveUser(env, otherData);
            removed += before - otherData.inbox.length;
          }
        } catch(e) {}
      }
      // ...and from labels/artist pages it was sent to, plus their teams' inboxes
      const mySent = (await loadUser(env, uname))?.sentTracks || [];
      for (const id of new Set(mySent.map(t => t.pageId).filter(Boolean))) {
        try {
          const page = await loadPage(env, id);
          const box  = page ? await kvJson(env, 'pageinbox:' + id, []) : [];
          const gone = new Set(box.filter(s => s.from.toLowerCase() === uname && ((url && s.track.url === url) || (trackId && s.id === trackId))).map(s => s.id));
          if (!gone.size) continue;
          await env.PROMOCAT_KV.put('pageinbox:' + id, JSON.stringify(box.filter(s => !gone.has(s.id))));
          for (const sid of gone) await dropReviews(env, id, sid);
          for (const name of Object.keys(page.team)) {
            const member = await loadUser(env, name);
            const kept = member?.inbox?.filter(t => !gone.has(t.id));
            if (!kept || kept.length === member.inbox.length) continue;
            removed += member.inbox.length - kept.length;
            member.inbox = kept;
            await saveUser(env, member);
          }
        } catch(e) {}
      }
      return json({ ok: true, removed }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // GET /backup — get the last saved backup of the user's playlist
    // POST /restore — restore playlist from backup
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/backup' && request.method === 'GET') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const raw = await env.PROMOCAT_KV.get('backup:' + user.username.toLowerCase());
      if (!raw) return json({ ok: false, error: 'No backup found' }, 404, CORS);
      const backup = JSON.parse(raw);
      return json({ ok: true, backup }, 200, CORS);
    }

    if (path === '/restore' && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const raw = await env.PROMOCAT_KV.get('backup:' + user.username.toLowerCase());
      if (!raw) return json({ ok: false, error: 'No backup found' }, 404, CORS);
      const backup = JSON.parse(raw);
      const userData = await loadUser(env, user.username);
      if (!userData) return json({ error: 'User not found' }, 404, CORS);
      userData.playlist       = backup.playlist       || [];
      userData.promoPlaylists = backup.promoPlaylists || [];
      await saveUser(env, userData);
      return json({ ok: true, restored: backup.trackCount, savedAt: backup.savedAt }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // GET /my-files  — list all files the current user has uploaded
    // Header: Authorization: Bearer <token>
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/my-files' && request.method === 'GET') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);

      const prefix = `file:${user.username.toLowerCase()}/`;
      const list   = { keys: await listReviews(env, prefix) };
      const files  = [];
      for (const k of list.keys) {
        const raw = await env.PROMOCAT_KV.get(k.name);
        if (raw) {
          const rec = JSON.parse(raw);
          files.push({ ...rec, url: url.origin + '/audio/' + rec.key });
        }
      }
      files.sort((a, b) => b.uploadedAt - a.uploadedAt);
      return json({ ok: true, files }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // ════════════════════════════════════════════════════════════════════════
    // POST /purge-orphan-files  — delete R2 files not referenced in user's playlist
    // Scans file: KV records, compares against playlist URLs, deletes orphans
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/purge-orphan-files' && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const uname = user.username.toLowerCase();

      // Load user's full playlist + inbox to build set of referenced URLs
      const userData = await loadUser(env, uname);
      if (!userData) return json({ error: 'User not found' }, 404, CORS);

      const referencedUrls = new Set();
      const referencedKeys = new Set();

      // Collect all URLs from playlist
      for (const t of (userData.playlist || [])) {
        if (t.url) {
          referencedUrls.add(t.url);
          // Extract R2 key from URL formats
          if (t.url.includes('/audio/')) {
            referencedKeys.add(decodeURIComponent(t.url.split('/audio/')[1]?.split('?')[0] || ''));
          }
          if (t.url.startsWith('r2://')) {
            referencedKeys.add(t.url.replace('r2://', ''));
          }
        }
      }
      // Also protect files referenced in inbox (sent/received tracks)
      for (const t of (userData.inbox || [])) {
        if (t.url) {
          if (t.url.includes('/audio/')) referencedKeys.add(decodeURIComponent(t.url.split('/audio/')[1]?.split('?')[0] || ''));
          if (t.url.startsWith('r2://')) referencedKeys.add(t.url.replace('r2://', ''));
        }
      }

      // Scan all file: KV records for this user
      const prefix = 'file:' + uname + '/';
      let cursor2, deleted = 0, freedBytes = 0, skipped = 0;
      const deletedFiles = [];

      do {
        const listed = await env.PROMOCAT_KV.list({ prefix, cursor: cursor2 });
        for (const k of listed.keys) {
          try {
            const raw = await env.PROMOCAT_KV.get(k.name);
            if (!raw) continue;
            const rec = JSON.parse(raw);
            const fileKey = rec.key || '';
            // Check if this file is referenced in the playlist
            const isReferenced = referencedKeys.has(fileKey)
              || referencedUrls.has(rec.url || '')
              || [...referencedUrls].some(u => u.includes(encodeURIComponent(fileKey)) || u.includes(fileKey));

            if (!isReferenced) {
              // Delete from R2
              try { await env.PROMOCAT_R2.delete(fileKey); } catch(e) { /* best effort */ }
              // Delete KV record
              await env.PROMOCAT_KV.delete(k.name);
              freedBytes += rec.size || 0;
              deleted++;
              deletedFiles.push(rec.filename || fileKey);
            } else {
              skipped++;
            }
          } catch(e) { /* skip bad records */ }
        }
        cursor2 = listed.list_complete ? undefined : listed.cursor;
      } while (cursor2);

      // Update storage counter
      if (freedBytes > 0) {
        const usedRaw = await env.PROMOCAT_KV.get('storage:' + uname);
        const used = usedRaw ? parseInt(usedRaw) : 0;
        await env.PROMOCAT_KV.put('storage:' + uname, String(Math.max(0, used - freedBytes)));
      }

      return json({ ok: true, deleted, skipped, freedBytes, freed: formatBytes(freedBytes), deletedFiles }, 200, CORS);
    }

    // ADMIN: GET /admin/users  — list all users
    // Accepts: Bearer token (admin role) OR header X-Admin-Secret
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/admin/users' && request.method === 'GET') {
      const secretOk = hasAdminSecret(request, env);
      const tokenUser = await getUser(request, env);
      const tokenOk   = tokenUser && (tokenUser.username.toLowerCase() === 'johnadmin' || tokenUser.role === 'admin');
      if (!secretOk && !tokenOk) return json({ error: 'Forbidden' }, 403, CORS);

      // Count connections per user (conn: keys are alphabetically sorted pairs)
      const connKeys = { keys: await listReviews(env, 'conn:') };
      const connCounts = {};
      for (const k of connKeys.keys) {
        try {
          const raw = await env.PROMOCAT_KV.get(k.name);
          if (!raw) continue;
          const conn = JSON.parse(raw);
          if (conn.status !== 'accepted') continue;
          const parts = k.name.split(':'); // conn:alpha:beta
          if (parts[1]) connCounts[parts[1]] = (connCounts[parts[1]] || 0) + 1;
          if (parts[2]) connCounts[parts[2]] = (connCounts[parts[2]] || 0) + 1;
        } catch(e) {}
      }

      const list  = { keys: await listReviews(env, 'user:') };
      const users = [];
      for (const k of list.keys) {
        try {
          const raw = await env.PROMOCAT_KV.get(k.name);
          if (!raw) continue;
          const u = JSON.parse(raw);
          const { username, createdAt, profiles, role, invitedBy, playlist } = u;
          if (!username) continue;
          let used = 0;
          try { used = await getUserStorageBytes(env, username); } catch(e) {}
          let stats = {};
          try {
            const statsRaw = await env.PROMOCAT_KV.get('stats:' + username.toLowerCase());
            if (statsRaw) stats = JSON.parse(statsRaw);
          } catch(e) {}
          users.push({
            username, createdAt,
            role: role || 'user',
            photo: u.preferences?.userProfile?.photo || ((profiles || [])[0] || {}).photo || '',
            name:  ((profiles || [])[0] || {}).name  || '',
            profileCount: (profiles || []).length,
            trackCount: (playlist || []).length,
            storageUsed: used,
            storageFormatted: formatBytes(used),
            invitedBy: invitedBy || null,
            connectionCount: connCounts[username.toLowerCase()] || 0,
            playsReceived: stats.playsReceived || 0,
            minutesPlayed: Math.round((stats.secondsPlayed || 0) / 60),
            downloads: stats.downloads || 0,
            lastActive: stats.lastActive || null,
          });
        } catch(e) { /* skip malformed user record */ }
      }
      return json({ ok: true, users }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // GET /admin/metrics — platform-wide stats (admin only)
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/admin/metrics' && request.method === 'GET') {
      const tokenUser = await getUser(request, env);
      const secretOk  = hasAdminSecret(request, env);
      const tokenOk   = tokenUser && (tokenUser.username.toLowerCase() === 'johnadmin' || tokenUser.role === 'admin');
      if (!secretOk && !tokenOk) return json({ error: 'Forbidden' }, 403, CORS);

      let totalUsers = 0, totalTracks = 0, totalStorageBytes = 0;
      let totalPlays = 0, totalMinutes = 0, totalDownloads = 0;
      let proUsers = 0, adminUsers = 0;
      const signupsLast7 = [], signupsLast30 = [];
      const now = Date.now();

      const userList = { keys: await listReviews(env, 'user:') };
      for (const k of userList.keys) {
        const raw = await env.PROMOCAT_KV.get(k.name);
        if (!raw) continue;
        const u = JSON.parse(raw);
        totalUsers++;
        totalTracks += (u.playlist || []).length;
        if (u.role === 'pro')   proUsers++;
        if (u.role === 'admin') adminUsers++;
        const used = await getUserStorageBytes(env, u.username);
        totalStorageBytes += used;
        if (u.createdAt && now - u.createdAt < 7  * 86400000) signupsLast7.push(u.username);
        if (u.createdAt && now - u.createdAt < 30 * 86400000) signupsLast30.push(u.username);
        const statsRaw = await env.PROMOCAT_KV.get('stats:' + (u.username||'').toLowerCase());
        if (statsRaw) {
          const s = JSON.parse(statsRaw);
          totalPlays     += s.playsReceived || 0;
          totalMinutes   += Math.round((s.secondsPlayed || 0) / 60);
          totalDownloads += s.downloads || 0;
        }
      }

      const connKeys = { keys: await listReviews(env, 'conn:') };
      let totalConnections = 0;
      for (const k of connKeys.keys) {
        const raw = await env.PROMOCAT_KV.get(k.name);
        if (raw && JSON.parse(raw).status === 'accepted') totalConnections++;
      }

      return json({ ok: true, metrics: {
        totalUsers, proUsers, adminUsers,
        totalTracks, totalStorageBytes, totalStorageFormatted: formatBytes(totalStorageBytes),
        totalConnections,
        totalPlays, totalMinutes, totalDownloads,
        signupsLast7: signupsLast7.length,
        signupsLast30: signupsLast30.length,
        generatedAt: now,
      }}, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // GET /my-stats — return current user's stats including per-track plays
    if (path === '/my-stats' && request.method === 'GET') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const raw = await env.PROMOCAT_KV.get('stats:' + user.username.toLowerCase());
      const stats = raw ? JSON.parse(raw) : { playsReceived: 0, topTracks: {} };
      return json({ ok: true, stats }, 200, CORS);
    }

    // POST /track-event — record a play, download, or rating event
    // Body: { type, ownerUsername, trackTitle, durationSeconds }
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/track-event' && request.method === 'POST') {
      try {
        const body = await request.json();
        const type = body.type, trackTitle = cleanText(body.trackTitle, 200), ownerUsername = cleanText(body.ownerUsername, 60);
        const durationSeconds = Math.min(600, Number(body.durationSeconds) || 0);
        if (!ownerUsername || tooMany(request, 'event', 120) || !await loadUser(env, ownerUsername)) return json({ ok: false }, 200, CORS);
        const listenerUsername = (await getUser(request, env))?.username; // from the login, never from the message

        // Don't count owner playing their own tracks
        const isOwner = listenerUsername?.toLowerCase() === ownerUsername.toLowerCase();
        if (isOwner || !['play', 'progress', 'download'].includes(type)) return json({ ok: true }, 200, CORS);

        const statsKey = 'stats:' + ownerUsername.toLowerCase();
        const raw  = await env.PROMOCAT_KV.get(statsKey);
        const stats = raw ? JSON.parse(raw) : {
          playsReceived: 0, secondsPlayed: 0, downloads: 0, lastActive: null, topTracks: {}
        };

        if (type === 'play' && !isOwner) {
          stats.playsReceived = (stats.playsReceived || 0) + 1;
          stats.lastActive    = Date.now();
          if (trackTitle && (stats.topTracks?.[trackTitle] || Object.keys(stats.topTracks || {}).length < 1000)) {
            if (!stats.topTracks) stats.topTracks = {};
            // Support both legacy (number) and new (object) format
            const cur = stats.topTracks[trackTitle];
            const trackStat = (cur && typeof cur === 'object') ? cur : { plays: (typeof cur === 'number' ? cur : 0), listeners: [] };
            trackStat.plays = (trackStat.plays || 0) + 1;
            // Log listener — avoid duplicates, cap at 100 per track
            if (listenerUsername && !trackStat.listeners.includes(listenerUsername)) {
              trackStat.listeners.unshift(listenerUsername);
              if (trackStat.listeners.length > 100) trackStat.listeners.pop();
            }
            stats.topTracks[trackTitle] = trackStat;
          }
        }
        if (type === 'progress' && durationSeconds > 0 && !isOwner) {
          stats.secondsPlayed = (Number(stats.secondsPlayed) || 0) + durationSeconds;
          stats.lastActive    = Date.now();
        }
        if (type === 'download') {
          stats.downloads  = (stats.downloads || 0) + 1;
          stats.lastActive = Date.now();
        }

        await env.PROMOCAT_KV.put(statsKey, JSON.stringify(stats));
        return json({ ok: true }, 200, CORS);
      } catch(e) {
        return json({ ok: false }, 200, CORS);
      }
    }

    // ════════════════════════════════════════════════════════════════════════
    // ADMIN: GET /admin/storage
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/admin/storage' && request.method === 'GET') {
      if (!hasAdminSecret(request, env))
        return json({ error: 'Forbidden' }, 403, CORS);

      const list  = { keys: await listReviews(env, 'storage:') };
      const rows  = [];
      let   total = 0;
      for (const k of list.keys) {
        const raw  = await env.PROMOCAT_KV.get(k.name);
        const used = raw ? parseInt(raw, 10) : 0;
        total += used;
        rows.push({ username: k.name.replace('storage:', ''), used, formatted: formatBytes(used) });
      }
      rows.sort((a, b) => b.used - a.used);
      return json({ ok: true, total, totalFormatted: formatBytes(total), users: rows }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // ADMIN: DELETE /admin/user/:username
    // Deletes user account + ALL their R2 files
    // ════════════════════════════════════════════════════════════════════════
    if (path.startsWith('/admin/user/') && request.method === 'DELETE') {
      const secretOk  = hasAdminSecret(request, env);
      const tokenUser = await getUser(request, env);
      const tokenOk   = tokenUser && (tokenUser.username.toLowerCase() === 'johnadmin' || tokenUser.role === 'admin');
      if (!secretOk && !tokenOk) return json({ error: 'Forbidden' }, 403, CORS);

      const targetUser = nameIn('/admin/user/');
      await deleteUserAndFiles(env, targetUser);
      return json({ ok: true, deleted: targetUser }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // DELETE /my-account — user deletes their own account + all files
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/my-account' && request.method === 'DELETE') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      await deleteUserAndFiles(env, user.username.toLowerCase());
      return json({ ok: true }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // POST /admin/reset-password — admin resets a user's password
    // Body: { username, newPassword }
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/admin/reset-password' && request.method === 'POST') {
      const admin = await getUser(request, env);
      if (!await isAdminUser(admin, env)) return json({ error: 'Forbidden' }, 403, CORS);
      const { username, newPassword } = await request.json();
      if (!username || !newPassword || newPassword.length < 6)
        return json({ error: 'username and newPassword (6+ chars) required' }, 400, CORS);
      if (easyPassword(newPassword, username)) return json({ error: EASY_PASSWORD }, 400, CORS);
      const userData = await loadUser(env, username.toLowerCase());
      if (!userData) return json({ error: 'User not found' }, 404, CORS);
      // Same scheme /login checks (salt + pwHash). This used to write an unused
      // `passwordHash` field, so resets silently never took effect.
      userData.salt   = randomSalt();
      userData.pwHash = await hashPassword(newPassword, userData.salt);
      delete userData.passwordHash;
      userData.sessionsFrom = Date.now() + 1;
      await saveUser(env, userData);
      return json({ ok: true }, 200, CORS);
    }

    // POST /change-password { currentPassword, newPassword } — user changes own password
    if (path === '/change-password' && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const { currentPassword, newPassword } = await request.json().catch(() => ({}));
      if (await guessing(request, env, 'changepw:' + user.username.toLowerCase())) return json({ error: 'Too many tries. Wait a few minutes and try again.' }, 429, CORS);
      if (!currentPassword || !newPassword) return json({ error: 'Current and new password required' }, 400, CORS);
      if (newPassword.length < 6) return json({ error: 'New password must be at least 6 characters' }, 400, CORS);
      const userData = await loadUser(env, user.username);
      if (!userData) return json({ error: 'User not found' }, 404, CORS);
      if (!await passwordMatches(currentPassword, userData.salt, userData.pwHash))
        return json({ error: 'Current password is incorrect' }, 403, CORS);
      if (easyPassword(newPassword, user.username, userData.preferences?.displayName)) return json({ error: EASY_PASSWORD }, 400, CORS);
      userData.salt   = randomSalt();
      userData.pwHash = await hashPassword(newPassword, userData.salt);
      userData.sessionsFrom = Date.now() + 1; // signs out every other device
      await saveUser(env, userData);
      return json({ ok: true, token: await newSession(env, userData) }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // POST /admin/set-role — admin grants/revokes pro or admin status
    // Body: { username, role: 'user'|'pro'|'admin' }
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/admin/set-role' && request.method === 'POST') {
      const admin = await getUser(request, env);
      if (!await isAdminUser(admin, env)) return json({ error: 'Forbidden' }, 403, CORS);
      const { username, role } = await request.json();
      if (!username || !['user','plus','pro','admin'].includes(role))
        return json({ error: 'username and role (user/plus/pro/admin) required' }, 400, CORS);
      const userData = await loadUser(env, username.toLowerCase());
      if (!userData) return json({ error: 'User not found' }, 404, CORS);
      userData.role = role;
      await saveUser(env, userData);
      // Notify user of role change
      await addNotification(env, username.toLowerCase(), {
        type: 'role_change',
        message: 'Your account has been upgraded to ' + role.toUpperCase() + ' by an admin.',
        from: admin.username,
      });
      return json({ ok: true }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // POST /admin/mass-message — send a notification to all users
    // Body: { message }
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/admin/mass-message' && request.method === 'POST') {
      const admin = await getUser(request, env);
      if (!admin) return json({ error: 'Unauthorised' }, 401, CORS);
      // Check role from KV (authoritative) — JWT role may be stale
      const adminData = await loadUser(env, admin.username);
      const isAdmin = admin.username.toLowerCase() === 'johnadmin'
        || admin.role === 'admin'
        || adminData?.role === 'admin';
      if (!isAdmin) return json({ error: 'Forbidden' }, 403, CORS);
      const b = await request.json().catch(() => ({}));
      const message = clipText(b.message, 600), title = clipText(b.title, 80);
      const audience = ['all', 'teams', 'unverified'].includes(b.audience) ? b.audience : 'all';
      const go = ['', 'inbox', 'artist', 'connections', 'verify'].includes(b.go) ? b.go : '';
      if (!message && !b.dryRun) return json({ error: 'message required' }, 400, CORS);
      const me = admin.username.toLowerCase(), who = await massAudience(env, audience, me);
      const pushed = new Set((await listReviews(env, 'push:')).map(k => k.name.slice(5)));
      const reach = { people: who.size, push: [...who.keys()].filter(u => pushed.has(u)).length };
      if (b.dryRun) return json({ ok: true, ...reach }, 200, CORS);
      const at = randomId();
      for (const [username, pageId] of who) {
        // A reminder to claim goes to each person's own page, open on "Get verified"
        const toPage = pageId && (go === 'verify' || (audience === 'unverified' && !go));
        await addNotification(env, username, {
          type: 'announcement', title: title || 'PromoCat', message, from: admin.username, batch: at,
          ...(toPage ? { pageId, pageTab: 'verify', url: '/#page=' + encodeURIComponent(pageId) + '&tab=verify' }
            : go && go !== 'verify' ? { go, url: '/#go=' + go } : {}),
        });
      }
      return json({ ok: true, sent: reach.people, push: reach.push }, 200, CORS);
    }


    // POST /report — anyone, signed in or not: { kind: track|link|page, target, track?, reason, details?, email?, holder? }
    if (path === '/report' && request.method === 'POST') {
      if (tooMany(request, 'report', 10, 3600000)) return json({ error: 'You’ve sent a lot of reports. Try again later.' }, 429, CORS);
      const user = await getUser(request, env).catch(() => null);
      const b = await request.json().catch(() => ({}));
      const reason = FLAG_REASONS[b.reason] ? b.reason : '';
      if (!reason) return json({ error: 'Pick a reason' }, 400, CORS);
      const email = clipText(b.email, 120);
      if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return json({ error: 'That email doesn’t look right' }, 400, CORS);
      const f = await flagTarget(env, user, b);
      if (f.error) return json({ error: f.error }, f.status || 400, CORS);
      const at = Date.now(), id = randomId();
      const flag = { id, at, ...f, reason, details: clipText(b.details, 1500), email, holder: !!b.holder, by: user?.username || null, status: 'open' };
      await env.PROMOCAT_KV.put('flag:' + (9e15 - at).toString(36).padStart(11, '0') + ':' + id, JSON.stringify(flag));
      await addNotification(env, 'johnadmin', { type: 'flag', title: 'New report', message: `Report: ${flag.what} (${FLAG_REASONS[reason]})` });
      return json({ ok: true }, 200, CORS);
    }
    // GET /admin/flags — reports, open ones first;  POST { id, action: block|dismiss|restore, note? }
    // GET /admin/flags/<id>/listen — a short-lived address to hear a reported track, even once it's blocked
    if (path === '/admin/flags' || path.startsWith('/admin/flags/')) {
      const admin = await getUser(request, env);
      if (!await isAdminUser(admin, env)) return json({ error: 'Forbidden' }, 403, CORS);
      const all = [];
      for (const k of (await listReviews(env, 'flag:')).slice(0, 300)) { const f = await kvJson(env, k.name, null); if (f) all.push({ ...f, _k: k.name }); }
      if (request.method === 'GET' && path === '/admin/flags') {
        const out = all.map(({ _k, ...f }) => f);
        return json({ ok: true, flags: [...out.filter(f => f.status === 'open'), ...out.filter(f => f.status !== 'open').slice(0, 50)] }, 200, CORS);
      }
      const fid = path === '/admin/flags' ? '' : path.split('/')[3];
      if (request.method === 'GET' && path.endsWith('/listen')) {
        const f = all.find(x => x.id === fid);
        if (!f?.key) return json({ error: 'No track in this report' }, 404, CORS);
        const exp = Date.now() + 15 * 60000;
        return json({ ok: true, url: await audioUrl(env, f.key, exp) + '&r=' + await audioHmac(env, 'r|' + f.key + '|' + exp) }, 200, CORS);
      }
      if (request.method !== 'POST') return json({ error: 'Not found' }, 404, CORS);
      const b = await request.json().catch(() => ({})), f = all.find(x => x.id === String(b.id || ''));
      if (!f) return json({ error: 'Report not found' }, 404, CORS);
      const action = b.action, note = clipText(b.note, 400);
      const [kind, id] = f.kind === 'post' ? ['f', f.target] : f.key ? ['k', f.key] : f.kind === 'link' ? ['l', f.target] : ['p', f.target];
      const what = f.kind === 'post' ? 'Your forum post' : f.key ? `Your track “${f.title || 'Untitled'}”` : f.kind === 'link' ? `Your shared link “${f.what}”` : `Your page ${f.what}`;
      if (action === 'block') {
        if (kind === 'f') await forum(env, { op: 'flag-remove', post: id }); else await setBlocked(env, kind, id, f.id);
        if (f.owner) await addNotification(env, f.owner, { type: 'takedown', title: 'Taken down after a report',
          message: `${what} was taken down after a report that it’s ${FLAG_REASONS[f.reason]}.${note ? ' ' + note : ''} If this is a mistake, message PromoCat.` });
      } else if (action === 'restore') {
        if (kind === 'f') await forum(env, { op: 'flag-remove', post: id, restore: true });
        else if ((await blockedSet(env))[kind][id] === f.id) await setBlocked(env, kind, id, null);
        if (f.owner && f.status === 'blocked') await addNotification(env, f.owner, { type: 'takedown', title: 'Back up', message: `${what} is back up. We looked again and it’s fine.` });
      } else if (action !== 'dismiss') return json({ error: 'Unknown action' }, 400, CORS);
      const status = { block: 'blocked', restore: 'restored', dismiss: 'dismissed' }[action];
      const { _k, ...rec } = f;
      await env.PROMOCAT_KV.put(_k, JSON.stringify({ ...rec, status, decidedAt: Date.now(), decidedBy: admin.username, ...(note ? { note } : {}) }));
      if (f.by && action !== 'restore') await addNotification(env, f.by, { type: 'report_reply', title: 'Your report',
        message: action === 'block' ? `Thanks: we looked at your report about ${f.what} and took it down.` : `Thanks: we looked at your report about ${f.what} and left it up.${note ? ' ' + note : ''}` });
      return json({ ok: true, status }, 200, CORS);
    }

    // Shared playlist links (see handleShare)
    if (path === '/share' || path === '/my-shares' || path.startsWith('/share/')) return handleShare(path, request, env, url, CORS);
    if (path.startsWith('/p/')) return handlePublicPage(path, request, env, url, CORS);

    // ════════════════════════════════════════════════════════════════════════
    // GET /waveform-proxy?url=<encoded>  — proxy external audio for waveform analysis
    // Auth required. Bypasses CORS for cross-origin audio URLs.
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/waveform-proxy' && request.method === 'GET') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const targetUrl = url.searchParams.get('url');
      if (!targetUrl) return json({ error: 'Missing url param' }, 400, CORS);
      // Only proxy http/https URLs
      if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://'))
        return json({ error: 'Invalid URL' }, 400, CORS);
      if (!isPublicHost(targetUrl)) return json({ error: 'Invalid URL' }, 400, CORS);
      try {
        // Streamed straight through (not buffered), so large files don't hit the Worker memory limit.
        const MAX_BYTES = 80 * 1024 * 1024;
        const resp = await fetch(targetUrl, { headers: { 'Range': `bytes=0-${MAX_BYTES - 1}` } });
        if (!resp.ok) return json({ error: 'Remote fetch failed: ' + resp.status }, 502, CORS);
        const ct = (resp.headers.get('Content-Type') || '').toLowerCase();
        // Only relay audio — share pages / virus-scan interstitials come back as HTML
        if (ct && !ct.startsWith('audio/') && !ct.startsWith('video/') && !ct.includes('octet-stream') && !ct.includes('ogg'))
          return json({ error: 'Link does not point to an audio file' }, 415, CORS);
        // If the host ignored Range and the file is bigger than the cap, refuse rather than relay it all
        const len = parseInt(resp.headers.get('Content-Length') || '0', 10);
        if (resp.status === 200 && len > MAX_BYTES) return json({ error: 'File too large to preview' }, 413, CORS);
        const headers = { ...CORS, 'Content-Type': ct || 'audio/mpeg', 'Cache-Control': 'private, max-age=3600' };
        if (len) headers['Content-Length'] = String(len);
        return new Response(resp.body, { status: 200, headers });
      } catch(e) {
        return json({ error: 'Proxy error: ' + e.message }, 502, CORS);
      }
    }

    // ════════════════════════════════════════════════════════════════════════
    // GET /embed/:slug — standalone embeddable player HTML page
    // ════════════════════════════════════════════════════════════════════════
    if (path.startsWith('/embed/') && request.method === 'GET') {
      const slug = path.replace('/embed/', '');
      if (!slug) return new Response('Not found', { status: 404 });
      const visit = await visitShare(env, slug);
      if (visit.state !== 'ok') {
        const [status, text] = { off: [410, 'This playlist is no longer shared.'], expired: [410, 'This link has expired.'],
          password: [401, `This playlist needs a password. <a href="https://thepromocat.com/player#p=${escHtml(slug)}" target="_blank">Open it on PromoCat</a>`] }[visit.state] || [404, 'Playlist not found.'];
        return new Response('<!DOCTYPE html><meta charset="utf-8"><title>PromoCat</title><body style="margin:0;min-height:100vh;display:grid;place-items:center;background:#0a110d;color:#f1f4f2;font:16px/1.5 system-ui,sans-serif;text-align:center"><p style="padding:20px">' + text.replace('<a ', '<a style="color:#44dd88" ') + '</p>',
          { status, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
      }
      const data = visit.main;
      const tracks = (await shareTracks(env, slug, { ...data, tracks: (data.tracks || []).slice(0, 50) }, false)).filter(t => t.src);   // an embed is public: previews only
      const skin   = data.skin || {};
      const css    = (v, or) => typeof v === 'string' && v.length < 300 && /^[\w\s#%(),.'\-]+$/.test(v) && !/url\(/i.test(v) ? v : or; // colours and fonts only
      const bg     = css(skin.bodyBg,   '#0f0f11');   // Basic, unless the sender picked a look
      const winBg  = css(skin.winBg,    '#18181b');
      const accent = css(skin.orange,   '#f4f4f5');
      const green  = css(skin.lcdGreen, '#e4e4e7');
      const font   = css(skin.font,     'Inter,sans-serif');
      const logo   = skin.logo    || '';
      const title  = data.name    || 'PromoCat';

      const trackListHtml = tracks.map((t, i) => `
        <div class="track" data-idx="${i}" onclick="loadTrack(${i})" style="display:flex;align-items:center;gap:10px;padding:8px 12px;cursor:pointer;border-bottom:1px solid rgba(255,255,255,.06);transition:background .15s;">
          <div class="tnum" style="font-size:11px;color:${accent};width:18px;text-align:right;flex-shrink:0;">${i+1}</div>
          ${t.artUrl ? `<img src="${escHtml(t.artUrl)}" style="width:32px;height:32px;object-fit:cover;border-radius:3px;flex-shrink:0;">` : `<div style="width:32px;height:32px;background:rgba(255,255,255,.05);border-radius:3px;flex-shrink:0;display:flex;align-items:center;justify-content:center;color:${accent};font-size:14px;">♪</div>`}
          <div style="flex:1;min-width:0;">
            <div class="ttitle" style="font-size:13px;font-weight:600;color:${green};overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escHtml(t.title||'Untitled')}</div>
            <div style="font-size:11px;color:${accent};opacity:.8;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escHtml(t.artist||'')}${Number(t.bpm) ? ' · ' + Number(t.bpm) + ' BPM' : ''}</div>
          </div>
        </div>`).join('');

      const catSvg = `<svg viewBox="0 0 60 45" xmlns="http://www.w3.org/2000/svg" id="cat" style="width:58px;height:44px;filter:drop-shadow(0 0 7px rgba(255,140,66,.55));">
        <polygon points="6,18 1,2 18,12" fill="#3a3a3a" stroke="#555" stroke-width=".5"/>
        <polygon points="54,18 59,2 42,12" fill="#3a3a3a" stroke="#555" stroke-width=".5"/>
        <polygon points="8,17 4,6 16,13" fill="#cc7799"/>
        <polygon points="52,17 56,6 44,13" fill="#cc7799"/>
        <ellipse cx="30" cy="26" rx="22" ry="19" fill="#4a4a4a" stroke="#2e2e2e" stroke-width="1"/>
        <path d="M20,14 Q30,10 40,14" stroke="#2e2e2e" stroke-width="1.5" fill="none" opacity=".6"/>
        <ellipse cx="21" cy="22" rx="5" ry="6" fill="#1a1a1a"/>
        <ellipse cx="39" cy="22" rx="5" ry="6" fill="#1a1a1a"/>
        <ellipse cx="21" cy="22" rx="3" ry="5.5" fill="#111"/>
        <ellipse cx="39" cy="22" rx="3" ry="5.5" fill="#111"/>
        <circle cx="23" cy="20" r="1.5" fill="#ddd" opacity=".9"/>
        <circle cx="41" cy="20" r="1.5" fill="#ddd" opacity=".9"/>
        <polygon points="30,28 27.5,31 32.5,31" fill="#cc7799"/>
        <path id="mouth" d="M27.5,33.5 Q30,37 32.5,33.5" stroke="#aaa" stroke-width="1.4" fill="none" stroke-linecap="round"/>
        <line x1="10" y1="26" x2="2" y2="24" stroke="#888" stroke-width="1"/><line x1="10" y1="28" x2="2" y2="28" stroke="#888" stroke-width="1"/>
        <line x1="50" y1="26" x2="58" y2="24" stroke="#888" stroke-width="1"/><line x1="50" y1="28" x2="58" y2="28" stroke="#888" stroke-width="1"/>
      </svg>`;

      const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escHtml(title)} — PromoCat</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Righteous&display=swap" rel="stylesheet">
<style>
*{box-sizing:border-box;margin:0;padding:0;}
body{background:${bg};font-family:${font};color:${green};height:100vh;display:flex;flex-direction:column;overflow:hidden;}
#cat-deco{display:flex;justify-content:center;align-items:center;gap:10px;padding:8px 14px 6px;flex-shrink:0;background:${winBg};border-bottom:1px solid rgba(255,255,255,.06);}
#cat-title-wrap{display:flex;flex-direction:column;line-height:1.1;}
#cat-the{font-family:'Righteous',cursive;font-size:10px;color:${accent};opacity:.8;letter-spacing:1px;}
#cat-name{font-family:'Righteous',cursive;font-size:26px;color:${accent};letter-spacing:2px;text-shadow:0 0 8px rgba(255,140,66,.5);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:200px;}
#cat-sub{font-size:9px;color:rgba(255,255,255,.25);letter-spacing:.5px;margin-top:2px;}
#lcd{background:#020e08;border:1px solid rgba(68,221,136,.2);border-radius:3px;margin:0 10px;padding:6px 10px;flex-shrink:0;}
#lcd-title{font-size:12px;font-weight:700;color:${green};overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
#lcd-artist{font-size:10px;color:${accent};opacity:.7;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;margin-top:2px;}
#lcd-meta{font-size:10px;color:${green};opacity:.5;margin-top:2px;}
#controls-bar{background:${winBg};padding:8px 14px;border-bottom:1px solid rgba(255,255,255,.06);flex-shrink:0;}
#seek{height:4px;background:rgba(255,255,255,.1);border-radius:2px;cursor:pointer;margin-bottom:8px;position:relative;}
#seek-fill{height:100%;background:${accent};border-radius:2px;width:0;transition:width .1s;pointer-events:none;}
#btns{display:flex;align-items:center;justify-content:center;gap:12px;}
button{background:none;border:1px solid ${accent}44;color:${accent};border-radius:50%;width:30px;height:30px;cursor:pointer;font-size:13px;display:flex;align-items:center;justify-content:center;transition:all .15s;}
button:hover{background:${accent}22;}
#btn-play{width:40px;height:40px;font-size:18px;border-color:${accent};}
#time-row{display:flex;justify-content:space-between;font-size:10px;color:${accent};opacity:.5;margin-top:5px;}
#tracklist{flex:1;overflow-y:auto;min-height:0;}
#tracklist::-webkit-scrollbar{width:3px;}
#tracklist::-webkit-scrollbar-thumb{background:rgba(255,255,255,.1);border-radius:2px;}
.track{display:flex;align-items:center;gap:8px;padding:7px 12px;cursor:pointer;border-bottom:1px solid rgba(255,255,255,.05);transition:background .12s;}
.track:hover{background:rgba(255,255,255,.04);}
.track.active{background:rgba(68,221,136,.06);}
.track.active .ttitle{color:${accent};}
audio{display:none;}
@keyframes bob{0%,100%{transform:translateY(0) rotate(0deg)}25%{transform:translateY(-4px) rotate(-1.5deg)}75%{transform:translateY(-2px) rotate(1deg)}}
.bobbing{animation:bob var(--bob-dur,0.5s) ease-in-out infinite;}
</style>
</head>
<body>
<div id="cat-deco">
  ${logo ? `<img src="${escHtml(logo)}" style="max-height:44px;max-width:160px;object-fit:contain;">` : catSvg}
  <div id="cat-title-wrap">
    <span id="cat-the">THE</span>
    <span id="cat-name">${escHtml(title)}</span>
    <span id="cat-sub">PROMOCAT</span>
  </div>
</div>
<div id="lcd" style="margin:6px 10px;">
  <div id="lcd-title">Select a track to play</div>
  <div id="lcd-artist"></div>
  <div id="lcd-meta"></div>
</div>
<div id="controls-bar">
  <div id="seek" onclick="seekTo(event)"><div id="seek-fill"></div></div>
  <div id="time-row"><span id="t-cur">0:00</span><span id="t-dur">0:00</span></div>
  <div id="btns">
    <button onclick="prevTrack()">⏮</button>
    <button id="btn-play" onclick="togglePlay()">▶</button>
    <button onclick="nextTrack()">⏭</button>
  </div>
</div>
<div id="tracklist">${trackListHtml}</div>
<audio id="audio"></audio>
<script>
const tracks=${JSON.stringify(tracks.map(t=>({url:t.src,title:t.title||'Untitled',artist:t.artist||'',bpm:Number(t.bpm)||0,key:t.key||'',k:shareTrackKey(t)}))).replace(/</g, '\\u003c')};
const slug=${JSON.stringify(slug)};
const audio=document.getElementById('audio');
let cur=-1,playing=false,bobTimer=null;
function fmt(s){s=Math.floor(s||0);return Math.floor(s/60)+':'+(s%60<10?'0':'')+s%60;}
function loadTrack(i,autoplay){
  cur=i;const t=tracks[i];
  audio.src=t.url;
  document.getElementById('lcd-title').textContent=t.title;
  document.getElementById('lcd-artist').textContent=t.artist;
  document.getElementById('lcd-meta').textContent=[t.bpm?t.bpm+' BPM':'',t.key||''].filter(Boolean).join(' · ');
  document.querySelectorAll('.track').forEach((el,j)=>el.classList.toggle('active',j===i));
  if(autoplay){audio.play().catch(()=>{});playing=true;document.getElementById('btn-play').textContent='⏸';startBob(t.bpm);}
}
function startBob(bpm){
  const cat=document.querySelector('#cat-deco svg,#cat-deco img');
  if(!cat)return;
  if(bpm>0){const dur=(60/bpm).toFixed(3)+'s';cat.style.setProperty('--bob-dur',dur);cat.classList.add('bobbing');}
  else{cat.classList.add('bobbing');}
}
function stopBob(){const cat=document.querySelector('#cat-deco svg,#cat-deco img');if(cat)cat.classList.remove('bobbing');}
function togglePlay(){
  if(cur<0){loadTrack(0,true);return;}
  if(audio.paused){audio.play().catch(()=>{});playing=true;document.getElementById('btn-play').textContent='⏸';startBob(cur>=0?tracks[cur].bpm:0);}
  else{audio.pause();playing=false;document.getElementById('btn-play').textContent='▶';stopBob();}
}
function nextTrack(){loadTrack((cur+1)%tracks.length,playing);}
function prevTrack(){loadTrack((cur-1+tracks.length)%tracks.length,playing);}
function seekTo(e){if(!audio.duration)return;const r=e.currentTarget.getBoundingClientRect();audio.currentTime=((e.clientX-r.left)/r.width)*audio.duration;}
audio.addEventListener('timeupdate',()=>{
  const pct=audio.duration?(audio.currentTime/audio.duration*100):0;
  document.getElementById('seek-fill').style.width=pct+'%';
  document.getElementById('t-cur').textContent=fmt(audio.currentTime);
  document.getElementById('t-dur').textContent=fmt(audio.duration);
});
audio.addEventListener('ended',()=>nextTrack());
// Count a play once 5 seconds have been heard
let me={sid:'',plays:{}},heard=0,last=0,counted=-1;
try{me=JSON.parse(localStorage.getItem('pc_listen_'+slug))||me}catch(e){}
if(!me.sid)me.sid=Array.from(crypto.getRandomValues(new Uint8Array(12)),b=>b.toString(16).padStart(2,'0')).join('');
audio.addEventListener('loadstart',()=>{heard=0;last=0;counted=-1});
audio.addEventListener('timeupdate',()=>{
  const d=audio.currentTime-last;last=audio.currentTime;if(d>0&&d<2)heard+=d;
  if(heard<5||counted===cur||!tracks[cur])return;
  counted=cur;const k=tracks[cur].k;me.plays[k]=(me.plays[k]||0)+1;
  try{localStorage.setItem('pc_listen_'+slug,JSON.stringify(me))}catch(e){}
  fetch('/share/'+slug+'/play',{method:'POST',keepalive:true,body:JSON.stringify(me)}).catch(()=>{});
});
</script>
</body>
</html>`;
      return new Response(html, {
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'Access-Control-Allow-Origin': '*',
        }
      });
    }

    // ════════════════════════════════════════════════════════════════════════
    // POST /admin/force-connect/:username — instantly accept a mutual connection
    // Admin only. Creates an accepted connection between admin and target user.
    // ════════════════════════════════════════════════════════════════════════
    if (path.startsWith('/admin/force-connect/') && request.method === 'POST') {
      const admin = await getUser(request, env);
      if (!admin) return json({ error: 'Unauthorised' }, 401, CORS);
      const adminData = await loadUser(env, admin.username);
      const isAdmin = admin.username.toLowerCase() === 'johnadmin'
        || admin.role === 'admin'
        || adminData?.role === 'admin';
      if (!isAdmin) return json({ error: 'Forbidden' }, 403, CORS);

      const targetUsername = nameIn('/admin/force-connect/');
      if (targetUsername === admin.username.toLowerCase())
        return json({ error: 'Cannot connect to yourself' }, 400, CORS);

      const targetData = await loadUser(env, targetUsername);
      if (!targetData) return json({ error: 'User not found' }, 404, CORS);

      // Create or overwrite connection as accepted
      const connKey = connectionKey(admin.username.toLowerCase(), targetUsername);
      const existing = await env.PROMOCAT_KV.get(connKey);
      const conn = existing ? JSON.parse(existing) : {
        users:     [admin.username.toLowerCase(), targetUsername].sort(),
        from:      admin.username.toLowerCase(),
        to:        targetUsername,
        createdAt: Date.now(),
      };
      // Ensure from/to always set (fix existing records missing these fields)
      if (!conn.from) conn.from = admin.username.toLowerCase();
      if (!conn.to)   conn.to   = targetUsername;
      conn.status     = 'accepted';
      conn.acceptedAt = Date.now();
      conn.forcedBy   = admin.username;
      await env.PROMOCAT_KV.put(connKey, JSON.stringify(conn));

      // Add each other to contacts
      await addToContacts(env, admin.username, targetUsername);
      await addToContacts(env, targetUsername, admin.username);

      // Notify the target
      await addNotification(env, targetUsername, {
        type:    'connection_accepted',
        from:    admin.username,
        message: '🤝 You are now connected with @' + admin.username + '! You can drop tracks to each other.',
      });

      return json({ ok: true, message: 'Connected with @' + targetUsername }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // POST /request-access/:username  — send a connection request
    // Auth required
    // ════════════════════════════════════════════════════════════════════════
    if (path.startsWith('/request-access/') && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);

      const targetUsername = nameIn('/request-access/');
      if (targetUsername === user.username.toLowerCase())
        return json({ error: 'Cannot connect with yourself' }, 400, CORS);

      if (tooMany(request, 'connect', 30, 600000)) return json({ error: 'That\'s a lot of requests. Wait a few minutes.' }, 429, CORS);
      // Check target user exists
      const targetRaw = await env.PROMOCAT_KV.get('user:' + targetUsername);
      if (!targetRaw) return json({ error: 'User not found' }, 404, CORS);

      // Check for existing request/connection
      const connKey = connectionKey(user.username, targetUsername);
      const existing = await env.PROMOCAT_KV.get(connKey);
      if (existing) {
        const conn = JSON.parse(existing);
        if (conn.status === 'accepted')  return json({ error: 'Already connected' }, 409, CORS);
        if (conn.status === 'pending')   return json({ error: 'Request already sent' }, 409, CORS);
      }

      // Store the connection request
      const conn = {
        from:      user.username,
        to:        targetUsername,
        status:    'pending',
        createdAt: Date.now(),
      };
      await env.PROMOCAT_KV.put(connKey, JSON.stringify(conn));

      // Add notification for the target user
      await addNotification(env, targetUsername, {
        type:    'connection_request',
        from:    user.username,
        message: '@' + user.username + ' wants to connect with you',
      });

      return json({ ok: true, message: 'Connection request sent' }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // GET /follow-requests  — get incoming connection requests for current user
    // Returns: { ok, followers: [{ username, status, note, createdAt }] }
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/follow-requests' && request.method === 'GET') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);

      const followers = await getConnectionsForUser(env, user.username, 'incoming');
      return json({ ok: true, followers }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // PUT /follow-request/:username  — accept or decline a connection request
    // Body: { action: 'accept' | 'decline' }
    // ════════════════════════════════════════════════════════════════════════
    if (path.startsWith('/follow-request/') && request.method === 'PUT') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);

      const fromUsername = nameIn('/follow-request/');
      const { action }   = await request.json();

      if (!['accept', 'decline'].includes(action))
        return json({ error: 'action must be accept or decline' }, 400, CORS);

      const connKey = connectionKey(fromUsername, user.username);
      const raw     = await env.PROMOCAT_KV.get(connKey);
      if (!raw) return json({ error: 'Request not found' }, 404, CORS);

      const conn = JSON.parse(raw);
      if (conn.status !== 'pending') return json({ error: 'Request already handled' }, 409, CORS);

      if (action === 'accept' && conn.to?.toLowerCase() !== user.username.toLowerCase())
        return json({ error: 'Only @' + (conn.to || 'the other person') + ' can accept this request' }, 403, CORS);

      if (action === 'accept') {
        conn.status     = 'accepted';
        conn.acceptedAt = Date.now();
        await env.PROMOCAT_KV.put(connKey, JSON.stringify(conn));

        // Auto-add both users to each other's contacts
        await addToContacts(env, user.username, fromUsername);
        await addToContacts(env, fromUsername, user.username);

        // Notify the requester
        await addNotification(env, fromUsername, {
          type:    'connection_accepted',
          from:    user.username,
          message: '@' + user.username + ' accepted your connection request! You can now drop tracks to each other.',
        });
        return json({ ok: true, message: 'Connected with @' + fromUsername }, 200, CORS);
      } else {
        // Decline — delete the request
        await env.PROMOCAT_KV.delete(connKey);
        return json({ ok: true, message: 'Request declined' }, 200, CORS);
      }
    }

    // ════════════════════════════════════════════════════════════════════════
    // DELETE /follow-request/:username  — disconnect from a user
    // ════════════════════════════════════════════════════════════════════════
    if (path.startsWith('/follow-request/') && request.method === 'DELETE') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);

      const otherUsername = nameIn('/follow-request/');
      // Try both key directions
      const k1 = connectionKey(user.username, otherUsername);
      const k2 = connectionKey(otherUsername, user.username);
      await env.PROMOCAT_KV.delete(k1);
      await env.PROMOCAT_KV.delete(k2);
      return json({ ok: true }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // GET /following  — get outgoing connections (who current user has requested)
    // Returns: { ok, following: [{ username, name, status }] }
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/following' && request.method === 'GET') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);

      const following = await getConnectionsForUser(env, user.username, 'outgoing');
      return json({ ok: true, following }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // POST /submit-track/:username  — drop a track into someone's inbox
    // Auth required. Target must be connected.
    // Body: { url, title, artist, album, year, bpm, genre, note }
    // ════════════════════════════════════════════════════════════════════════
    if (path.startsWith('/submit-track/') && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);

      const targetUsername = nameIn('/submit-track/');

      // Verify connection — connectionKey sorts alphabetically so k1 === k2 always
      const connCheckKey = connectionKey(user.username, targetUsername);
      const connRaw      = await env.PROMOCAT_KV.get(connCheckKey);

      if (!connRaw) {
        // (Used to return every connection key in the database here — a privacy leak.)
        return json({ error: 'You are not connected with @' + targetUsername + ' yet' }, 403, CORS);
      }

      const conn = JSON.parse(connRaw);
      if (conn.status !== 'accepted')
        return json({ error: 'Connection request still pending — both users must accept first', debug: { status: conn.status } }, 403, CORS);

      const body = await request.json();
      const { permission, pageId } = body;
      const url = cleanUrl(body.url), title = cleanText(body.title, 300).trim(), artist = cleanText(body.artist, 300);
      if (!url || !title) return json({ error: 'url and title required' }, 400, CORS);
      const sentKey = audioKeyOf(url);
      if (sentKey && sentKey.split('/')[0] !== user.username.toLowerCase() && user.role !== 'admin')
        return json({ error: 'You can only send your own tracks. Ask whoever sent you this one to send it.' }, 403, CORS);

      // Sent to one of the target's pages: goes to that page's shared inbox for approval
      let page = null;
      if (pageId) {
        page = await loadPage(env, pageId);
        if (!page || pageRank(page, targetUsername) < PAGE_RANK.manager)
          return json({ error: '@' + targetUsername + ' no longer manages that page' }, 404, CORS);
      }

      const targetData = await loadUser(env, targetUsername);
      if (!targetData) return json({ error: 'User not found' }, 404, CORS);

      if (!Array.isArray(targetData.inbox)) targetData.inbox = [];
      const track = dropTrack(user, body);
      const tag = await artistPageFor(env, user.username, track.artist);
      if (tag) { track.artistPage = tag.id; track.artistPageName = tag.name; }
      // ── DUPLICATE CHECK ──
      // A drop is a duplicate if the same sender already has a track in the inbox
      // matching on: URL (exact) OR (title + artist normalized match)
      if (!Array.isArray(targetData.inbox)) targetData.inbox = [];
      const normalise = s => (s || '').toLowerCase().replace(/[^a-z0-9]/g, '');
      const normTitle  = normalise(title);
      const normArtist = normalise(artist || user.username);
      const duplicate = !page && targetData.inbox.find(t => {
        if (t.senderUsername?.toLowerCase() !== user.username.toLowerCase()) return false;
        // Exact URL match
        if (t.url && t.url === url) return true;
        // Title + artist match (catches re-uploads of same track)
        if (normTitle && normalise(t.title) === normTitle && normalise(t.artist) === normArtist) return true;
        return false;
      });
      if (duplicate) {
        return json({
          ok:        false,
          duplicate: true,
          error:     `You already dropped "${title}" to @${targetUsername}`,
          existingId: duplicate.id,
        }, 409, CORS);
      }

      let pageStatus = null;
      if (page) {
        pageStatus = await submitToPage(env, page, track);
        if (!pageStatus)
          return json({ ok: false, duplicate: true, error: `You already sent "${title}" to ${page.name}` }, 409, CORS);
      } else {
        targetData.inbox.push(track);
        await saveUser(env, targetData);
        await grantHear(env, targetUsername, track.url);
        await addNotification(env, targetUsername, {
          type:    'track_drop',
          from:    user.username,
          title:   'New Track in Inbox',
          message: '@' + user.username + ' dropped "' + title + '" into your inbox!',
          trackId: track.id,
        });
      }

      // Log to sender's sent history
      await logSent(env, user.username, {
        id:         track.id,
        to:         targetUsername,
        toDisplay:  page ? page.name : (targetData.profiles?.[0]?.name) || targetUsername,
        ...(page ? { pageId: page.id, status: pageStatus } : {}),
        title,
        artist:     artist || user.username,
        permission: permission || 'stream',
      });

      if (!page) for (let i = 0; i < 2; i++) {
        const now = await loadUser(env, targetUsername);
        if (!now || now.inbox?.some(t => t.id === track.id) || now.inboxGone?.includes(track.id)) break;
        now.inbox = [...(now.inbox || []), track];
        await saveUser(env, now);
      }

      return json({ ok: true, trackId: track.id, status: pageStatus }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // GET /sent-tracks  — list tracks the current user has sent
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/sent-tracks' && request.method === 'GET') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const userData = await loadUser(env, user.username);
      return json({ ok: true, sentTracks: userData?.sentTracks || [] }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // PUT /inbox-feedback/:trackId  — leave feedback on an inbox track
    // Auth required
    // Body: { rating: 1-5, feedback: string }
    // ════════════════════════════════════════════════════════════════════════
    if (path.startsWith('/inbox-feedback/') && request.method === 'PUT') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);

      const trackId  = path.replace('/inbox-feedback/', '');
      const fb = await request.json();
      const rating = Math.max(0, Math.min(5, Math.round(Number(fb.rating)) || 0)), feedback = cleanText(fb.feedback, 2000);

      const userData = await loadUser(env, user.username);
      if (!userData) return json({ error: 'User not found' }, 404, CORS);

      const inbox = userData.inbox || [];
      const track = inbox.find(t => t.id === trackId);
      if (!track) return json({ error: 'Track not found in inbox' }, 404, CORS);

      track.rating   = rating   || track.rating;
      track.feedback = feedback || track.feedback;
      userData.inbox = inbox;
      await saveUser(env, userData);

      // Came through a page: the team's comments are for its managers, not the sender
      if (track.viaPage) {
        const page = await loadPage(env, track.viaPage);
        if (page && pageRank(page, user.username))
          await putReview(env, page.id, trackId, user.username, { r: track.rating || 0, f: String(track.feedback || '').slice(0, 500), at: Date.now() });
        return json({ ok: true, team: true }, 200, CORS);
      }

      // Notify the sender with the feedback
      // The inbox comes from the rater's own device, so check the sender really did send them this track
      const sentBy = typeof track.senderUsername === 'string' ? await loadUser(env, track.senderUsername) : null;
      if (sentBy && (sentBy.sentTracks?.some(s => s.id === trackId && s.to?.toLowerCase() === user.username.toLowerCase()) || await areConnected(env, user.username, track.senderUsername))) {
        const stars = rating ? '★'.repeat(rating) + '☆'.repeat(5 - rating) : '';
        await addNotification(env, track.senderUsername, {
          type:    'feedback',
          from:    user.username,
          message: '@' + user.username + ' rated "' + track.title + '" ' + stars + (feedback ? ': ' + feedback : ''),
          trackId,
        });

        // Also store feedback in sender's playlist track so they can see aggregate
        const senderData = await loadUser(env, track.senderUsername);
        if (senderData && Array.isArray(senderData.playlist)) {
          // Find the track by URL+title match (trackId not stored in sender playlist)
          // Match by URL first (most reliable), then fall back to title-only
          const senderTrack = senderData.playlist.find(pt => pt.url === track.url)
                           || senderData.playlist.find(pt => pt.title === track.title && pt.artist === track.artist)
                           || senderData.playlist.find(pt => pt.title === track.title);
          if (senderTrack) {
            if (!Array.isArray(senderTrack.feedbacks)) senderTrack.feedbacks = [];
            // Avoid duplicate feedback from same user
            const existing = senderTrack.feedbacks.findIndex(fb => fb.from === user.username);
            const entry = { from: user.username, rating: rating || 0, feedback: feedback || '', at: Date.now() };
            if (existing >= 0) senderTrack.feedbacks[existing] = entry;
            else senderTrack.feedbacks.push(entry);
            // Update aggregate rating (average of all feedbacks with a rating)
            const rated = senderTrack.feedbacks.filter(fb => fb.rating > 0);
            if (rated.length) {
              senderTrack.avgRating = Math.round((rated.reduce((s,fb) => s + fb.rating, 0) / rated.length) * 10) / 10;
              senderTrack.ratingCount = rated.length;
            }
          }
          // Also mirror rating into sentTracks so the sent panel shows feedback
          if (Array.isArray(senderData.sentTracks)) {
            const sentEntry = senderData.sentTracks.find(s => s.id === trackId);
            if (sentEntry) {
              sentEntry.rating   = rating   || sentEntry.rating;
              sentEntry.feedback = feedback || sentEntry.feedback;
            }
          }
          await saveUser(env, senderData);
        }
      }

      return json({ ok: true }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // GET /playlist  — get current user's full playlist + inbox + contacts
    // PUT /playlist  — save current user's playlist + inbox + contacts
    // Auth required
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/playlist') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);

      // The upload can take seconds on a slow phone, so read it before the account. Otherwise
      // promos that arrive meanwhile would be overwritten.
      const body = request.method === 'PUT' ? await request.json() : null;
      const userData = await loadUser(env, user.username);
      if (!userData) return json({ error: 'User not found' }, 404, CORS);

      if (request.method === 'GET') {
        // Auto-repair: if user has accepted connections but empty contacts, rebuild
        if ((!userData.contacts || userData.contacts.length === 0)) {
          await rebuildContactsFromConnections(env, user.username);
          const refreshed = await loadUser(env, user.username);
          if (refreshed) userData.contacts = refreshed.contacts || [];
        }
        return json({
          ok:             true,
          playlist:       userData.playlist       || [],
          promoPlaylists: userData.promoPlaylists || [],
          contacts:       userData.contacts       || [],
          inbox:          userData.inbox          || [],
          serverTime:     Date.now(),
        }, 200, CORS);
      }

      if (request.method === 'PUT') {
        // ── SAFETY GUARD: never overwrite existing tracks with empty array ──
        const existingTracks = userData.playlist || [];
        const incomingTracks = body.playlist || [];
        for (const k of ['playlist', 'promoPlaylists', 'contacts', 'inbox']) if (body[k] !== undefined && !Array.isArray(body[k])) return json({ error: k + ' must be a list' }, 400, CORS);
        if (body.playlist !== undefined && existingTracks.length > 0 && incomingTracks.length === 0 && body.allowEmpty !== true) {
          // Client sent empty playlist but server has tracks — refuse the wipe
          console.error('BLOCKED empty playlist save for', user.username, '— server has', existingTracks.length, 'tracks');
          return json({ ok: true, blocked: true, reason: 'empty_playlist_guard' }, 200, CORS);
        }

        // ── AUTO-BACKUP: before overwriting, save last known good state ──
        let backup = null;
        if (existingTracks.length > 0) {
            backup = {
              playlist:       userData.playlist,
              promoPlaylists: userData.promoPlaylists || [],
              savedAt:        Date.now(),
              trackCount:     existingTracks.length,
            };
        }

        if (body.playlist       !== undefined) userData.playlist       = body.playlist;
        if (body.promoPlaylists !== undefined) userData.promoPlaylists = body.promoPlaylists;
        // Merge contacts: keep server-side user contacts (from accepted connections)
        // that may not be in the client's local copy yet, avoiding race-condition overwrites
        if (body.contacts !== undefined) {
          const serverContacts = userData.contacts || [];
          const incoming       = body.contacts     || [];
          // Start from incoming (client's version), then add any server-only user contacts
          const merged = [...incoming];
          for (const sc of serverContacts) {
            if (sc.username && !merged.some(c => c.username === sc.username)) {
              merged.push(sc); // preserve server-added connection contacts
            }
          }
          userData.contacts = merged;
        }
        if (Array.isArray(body.inbox)) {
          // The app sends its whole inbox plus the ids it removed. Anything else the server has
          // arrived in the meantime and stays. (Older open tabs don't send the ids: for those, go by time.)
          const incoming = body.inbox.filter(t => t && typeof t === 'object');
          const removed  = new Set(Array.isArray(body.inboxRemoved) ? body.inboxRemoved.slice(-500) : []);
          const gone     = new Set([...(userData.inboxGone || []), ...removed]);
          const seenIds  = new Set(incoming.map(t => t.id).filter(Boolean));
          const since    = Number(body.inboxSince) || 0;
          const arrived  = (userData.inbox || []).filter(t => t?.id && !seenIds.has(t.id) && !gone.has(t.id) &&
            (Array.isArray(body.inboxRemoved) || (since && (t.receivedAt || 0) > since - 60000)));
          userData.inbox = [...incoming.filter(t => !gone.has(t.id)), ...arrived]; // a second device can't bring a removed one back
          if (gone.size) userData.inboxGone = [...gone].slice(-500);
        }
        const rev = userData.libraryRev = Math.max(Date.now(), (userData.libraryRev || 0) + 1);
        await saveUser(env, userData);
        if (backup) try { await env.PROMOCAT_KV.put('backup:' + user.username.toLowerCase(), JSON.stringify(backup), { expirationTtl: 60 * 60 * 24 * 30 }); } catch(e) { /* non-fatal */ }
        // Someone dropping a promo at this very moment can put the old library back: look again
        const now = await loadUser(env, user.username);
        if (now && (now.libraryRev || 0) < rev) {
          Object.assign(now, { playlist: userData.playlist, promoPlaylists: userData.promoPlaylists, contacts: userData.contacts, inboxGone: userData.inboxGone, libraryRev: rev });
          const have = new Set((userData.inbox || []).map(t => t.id)), gone = new Set(userData.inboxGone || []);
          now.inbox = [...(userData.inbox || []), ...(now.inbox || []).filter(t => !have.has(t.id) && !gone.has(t.id))];
          userData.inbox = now.inbox;
          await saveUser(env, now);
        }
        return json({ ok: true, inbox: userData.inbox || [], serverTime: Date.now() }, 200, CORS);
      }
    }

    // ════════════════════════════════════════════════════════════════════════
    // GET /notifications   — get current user's notifications
    // PUT /notifications/read  — mark all as read
    // DELETE /notifications    — clear all notifications
    // Also supports /my-notifications (alias used by some frontend calls)
    // ════════════════════════════════════════════════════════════════════════
    if ((path === '/notifications' || path === '/my-notifications') && request.method === 'GET') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);

      const notifs = await getNotifications(env, user.username);
      const unread = notifs.filter(n => !n.read).length;
      return json({ ok: true, notifications: notifs, unread }, 200, CORS);
    }

    if (path === '/notifications/read' && request.method === 'PUT') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      await markNotificationsRead(env, user.username);
      return json({ ok: true }, 200, CORS);
    }

    // POST|PUT /mark-notification-read  { id } — mark ONE notification read.
    // The frontend has always called this; it was missing, so read
    // notifications kept coming back as unread on the next poll.
    if (path === '/mark-notification-read' && (request.method === 'POST' || request.method === 'PUT')) {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const { id } = await request.json().catch(() => ({}));
      if (!id) return json({ error: 'id required' }, 400, CORS);
      const notifs = await getNotifications(env, user.username);
      const n = notifs.find(x => x.id === id);
      if (n && !n.read) {
        n.read = true;
        await env.PROMOCAT_KV.put('notif:' + user.username.toLowerCase(), JSON.stringify(notifs));
      }
      return json({ ok: true, found: !!n }, 200, CORS);
    }

    if ((path === '/notifications' || path === '/my-notifications') &&
        (request.method === 'DELETE' || request.method === 'PUT')) {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      if (request.method === 'DELETE') {
        await env.PROMOCAT_KV.delete('notif:' + user.username.toLowerCase());
      } else {
        // PUT /my-notifications = mark as read (alias)
        await markNotificationsRead(env, user.username);
      }
      return json({ ok: true }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // ════════════════════════════════════════════════════════════════════════
    // GET  /invites  — list pro codes (admin sees all, pro sees own)
    // POST /invites  — set/update a pro user's invite code
    // DELETE /invites/:code — deactivate a pro code (admin only)
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/invites' && request.method === 'GET') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      // Use KV as authoritative role source — JWT role can be stale
      const inviteGetData = await loadUser(env, user.username);
      const inviteGetRole = inviteGetData?.role || user.role || 'user';
      const inviteGetIsAdmin = user.username.toLowerCase() === 'johnadmin' || inviteGetRole === 'admin';

      const codes = [];
      if (inviteGetIsAdmin) {
        // Admin sees master code + all pro codes
        codes.push({ code: 'meowmeow', owner: 'admin', type: 'master', useCount: '∞', active: true });
        const list = { keys: await listReviews(env, 'procode:') };
        for (const k of list.keys) {
          const raw = await env.PROMOCAT_KV.get(k.name);
          if (raw) codes.push({ ...JSON.parse(raw), type: 'pro' });
        }
      } else if (inviteGetRole === 'pro') {
        // Pro user sees their own code only
        const raw = await env.PROMOCAT_KV.get('procode:' + user.username);
        if (raw) codes.push({ ...JSON.parse(raw), type: 'pro' });
      }
      return json({ ok: true, codes }, 200, CORS);
    }

    if (path === '/invites' && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      // Always check KV for authoritative role — JWT role can be stale
      const inviteUserData = await loadUser(env, user.username);
      const inviteRole = inviteUserData?.role || user.role || 'user';
      const inviteIsAdmin = user.username.toLowerCase() === 'johnadmin' || inviteRole === 'admin';
      if (!inviteIsAdmin && inviteRole !== 'pro')
        return json({ error: 'Pro or Admin account required to create invite codes' }, 403, CORS);

      const { code } = await request.json();
      if (!code || code.length < 4 || code.length > 30)
        return json({ error: 'Code must be 4–30 characters' }, 400, CORS);
      if (code.toLowerCase() === 'meowmeow')
        return json({ error: 'Cannot use the master code' }, 400, CORS);
      // Check code isn't already taken by another user
      const allCodes = { keys: await listReviews(env, 'procode:') };
      for (const k of allCodes.keys) {
        const raw = await env.PROMOCAT_KV.get(k.name);
        if (!raw) continue;
        const pc = JSON.parse(raw);
        if ((pc.code||'').toLowerCase() === code.toLowerCase() && pc.owner !== user.username)
          return json({ error: 'Code already in use by another user' }, 409, CORS);
      }
      const procode = { code: code.toLowerCase(), owner: user.username, createdAt: Date.now(), active: true, useCount: 0 };
      await env.PROMOCAT_KV.put('procode:' + user.username, JSON.stringify(procode));
      return json({ ok: true, code: procode.code }, 200, CORS);
    }

    if (path.startsWith('/invites/') && request.method === 'DELETE') {
      const user = await getUser(request, env);
      if (!await isAdminUser(user, env)) return json({ error: 'Forbidden' }, 403, CORS);
      const owner = decodeURIComponent(path.replace('/invites/', ''));
      await env.PROMOCAT_KV.delete('procode:' + owner);
      return json({ ok: true }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // POST /add-follower-to-promo  — add a connected user to contacts list
    // Body: { followerUsername }
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/add-follower-to-promo' && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);

      const { followerUsername } = await request.json();
      if (!followerUsername) return json({ error: 'followerUsername required' }, 400, CORS);

      const userData = await loadUser(env, user.username);
      if (!userData) return json({ error: 'User not found' }, 404, CORS);

      // Get their display name from their profile
      const followerData = await loadUser(env, followerUsername);
      const profile      = followerData ? ((followerData.profiles || [])[0] || {}) : {};
      const name         = profile.name || followerUsername;

      if (!Array.isArray(userData.contacts)) userData.contacts = [];
      const alreadyAdded = userData.contacts.some(c => c.username === followerUsername);
      if (!alreadyAdded) {
        userData.contacts.push({
          username: followerUsername,
          name,
          email:    followerUsername,
          source:   'user',
          addedAt:  Date.now(),
        });
        await saveUser(env, userData);
      }

      return json({ ok: true, contacts: userData.contacts }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // POST /admin/grant-role
    // Body: { username, role }
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/admin/grant-role' && request.method === 'POST') {
      if (!hasAdminSecret(request, env))
        return json({ error: 'Forbidden' }, 403, CORS);
      const { username, role } = await request.json();
      const userData = await loadUser(env, username);
      if (!userData) return json({ error: 'User not found' }, 404, CORS);
      userData.role = role || 'admin';
      await saveUser(env, userData);
      return json({ ok: true, username, role: userData.role }, 200, CORS);
    }

    // ════════════════════════════════════════════════════════════════════════
    // GET /connections  — get ALL accepted connections for current user
    // Returns both directions — who you requested AND who requested you
    // ════════════════════════════════════════════════════════════════════════
    if (path === '/connections' && request.method === 'GET') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);
      const all      = await getConnectionsForUser(env, user.username, 'both');
      const accepted = all.filter(c => c.status === 'accepted');
      return json({ ok: true, connections: accepted }, 200, CORS);
    }


    // ════════════════════════════════════════════════════════════════════════
    // POST /chat/:username  — send a message to a connected user
    // GET  /chat/:username  — get conversation history with a user
    // GET  /chat-list       — get all conversations (for inbox list)
    // Auth required. Both users must be connected.
    // Messages stored as: chat:<userA>:<userB> (alphabetical) → { messages: [...] }
    // ════════════════════════════════════════════════════════════════════════

    if (path === '/chat-list' && request.method === 'GET') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);

      // Get all accepted connections
      const connections = await getConnectionsForUser(env, user.username, 'both');
      const accepted    = connections.filter(c => c.status === 'accepted');

      const convos = [];
      for (const conn of accepted) {
        const chatKey  = chatRoomKey(user.username, conn.username);
        const raw      = await env.PROMOCAT_KV.get(chatKey);
        const room     = raw ? JSON.parse(raw) : { messages: [] };
        const msgs     = room.messages || [];
        const lastMsg  = msgs.length ? msgs[msgs.length - 1] : null;
        const unread   = msgs.filter(m => m.to?.toLowerCase() === user.username.toLowerCase() && !m.read).length;
        // Use displayName from preferences if set, otherwise username
        const otherUserRaw = await env.PROMOCAT_KV.get('user:' + conn.username.toLowerCase());
        const otherUser    = otherUserRaw ? JSON.parse(otherUserRaw) : {};
        const chatDisplayName = otherUser.preferences?.displayName
          || otherUser.preferences?.userProfile?.displayName
          || conn.username;
        const chatPhoto = otherUser.preferences?.userProfile?.photo
          || ((otherUser.profiles || [])[0] || {}).photo || '';
        convos.push({
          username:    conn.username,
          displayName: chatDisplayName,
          photo:       chatPhoto,
          lastMessage: lastMsg,
          unread,
        });
      }
      // Sort by last message time, most recent first
      convos.sort((a, b) => {
        const ta = a.lastMessage?.at || 0;
        const tb = b.lastMessage?.at || 0;
        return tb - ta;
      });
      return json({ ok: true, convos }, 200, CORS);
    }

    if (path.startsWith('/chat/') && request.method === 'GET') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);

      const otherUsername = nameIn('/chat/');
      const chatKey = chatRoomKey(user.username, otherUsername);
      const raw     = await env.PROMOCAT_KV.get(chatKey);
      const room    = raw ? JSON.parse(raw) : { messages: [] };

      // Mark messages TO current user as read
      let changed = false;
      (room.messages || []).forEach(m => {
        if (m.to?.toLowerCase() === user.username.toLowerCase() && !m.read) { m.read = true; changed = true; }
      });
      if (changed) await env.PROMOCAT_KV.put(chatKey, JSON.stringify(room));

      return json({ ok: true, messages: room.messages || [] }, 200, CORS);
    }

    if (path.startsWith('/chat/') && request.method === 'POST') {
      const user = await getUser(request, env);
      if (!user) return json({ error: 'Unauthorised' }, 401, CORS);

      const otherUsername = nameIn('/chat/');

      // Verify connection
      const connKey = connectionKey(user.username, otherUsername);
      const connRaw = await env.PROMOCAT_KV.get(connKey);
      if (!connRaw) return json({ error: 'Not connected' }, 403, CORS);
      const conn = JSON.parse(connRaw);
      if (conn.status !== 'accepted') return json({ error: 'Connection not accepted' }, 403, CORS);

      const body = await request.json();
      const text  = cleanText(body.text, 4000).trim().slice(0, 2000);
      if (!text) return json({ error: 'Message cannot be empty' }, 400, CORS);

      const chatKey = chatRoomKey(user.username, otherUsername);
      const raw     = await env.PROMOCAT_KV.get(chatKey);
      const room    = raw ? JSON.parse(raw) : { messages: [] };
      if (!Array.isArray(room.messages)) room.messages = [];

      const msg = {
        id:   randomId(),
        from: user.username,
        to:   otherUsername,
        text,
        at:   Date.now(),
        read: false,
      };
      room.messages.push(msg);

      // Keep last 200 messages per conversation
      if (room.messages.length > 200) room.messages = room.messages.slice(-200);

      await env.PROMOCAT_KV.put(chatKey, JSON.stringify(room));

      // Notify recipient
      await addNotification(env, otherUsername, {
        type:    'chat',
        from:    user.username,
        message: '@' + user.username + ': ' + text.slice(0, 80) + (text.length > 80 ? '…' : ''),
      });

      return json({ ok: true, message: msg }, 200, CORS);
    }

    return json({ error: 'Not found' }, 404, CORS);
}

// ════════════════════════════════════════════════════════════════════════════
// HELPER FUNCTIONS — Social / Connections
// ════════════════════════════════════════════════════════════════════════════

// Canonical connection key — always alphabetically ordered so A→B and B→A map to same key
// Public fields of a track as stored in a share (no private metadata)
function toShareTrack(t) {
  t = t && typeof t === 'object' ? t : {};
  return {
    url:          cleanUrl(t.url),
    title:        cleanText(t.title, 300) || 'Unknown',
    artist:       cleanText(t.artist, 300),
    album:        cleanText(t.album, 300),
    year:         cleanText(t.year, 20),
    bpm:          Number(t.bpm) || 0,
    genre:        cleanText(t.genre, 100),
    beatBpm:        Number(t.beatBpm)        || 0,   // beat grid, so the player's cat lands on the kick
    beatOffset:     Number(t.beatOffset)     || 0,
    downbeatOffset: Number(t.downbeatOffset) || 0,
    artUrl:       cleanArt(t.artUrl),
    wavLink:      cleanUrl(t.wavLink),
    mp3Link:      cleanUrl(t.mp3Link),
    downloadable: !!t.downloadable,
    permission:   ['download', 'free'].includes(t.permission) ? t.permission : 'stream',
    buyLink:      cleanUrl(t.buyLink),
    waveform:     Array.isArray(t.waveform) ? t.waveform.slice(0, 2000).map(n => Number(n) || 0) : [],
  };
}

// Whatever another person's browser sends becomes plain text of a sane length, and links can only be web links
function cleanText(v, max) { return typeof v === 'string' || typeof v === 'number' ? String(v).slice(0, max) : ''; }
function cleanUrl(v) {
  v = cleanText(v, 4000).replace(/[\x00-\x1f\x7f]/g, '').trim(); // browsers ignore hidden characters, so drop them first
  return /^[a-z][a-z0-9+.\-]*:/i.test(v) && !/^(https?|r2):\/\//i.test(v) ? '' : v;
}
function cleanArt(v) {
  return typeof v === 'string' && /^data:image\/(jpeg|jpg|png|webp|gif);base64,[a-z0-9+\/=]+$/i.test(v) ? (v.length < 400000 ? v : '') : cleanUrl(v);
}

// ════════════════════════════════════════════════════════════════════════════
// SHARED LINKS
//   share:<slug>                     a link. The main one holds the tracks; extra links
//                                    (one per DJ) hold { parent } and play the main one's tracks.
//   sharelink:<owner>:<slug>         index of an owner's main links (details in metadata)
//   shareplay:<owner>:<main>:<link>:<sid>       one listener's plays (metadata)
//   sharefb:<owner>:<main>:<link>:<sid>:<track> one listener's feedback on one track (metadata)
// Listeners each get their own key, so people listening at once can't overwrite each other.
//
// Public:  GET  /share/:slug            { tracks… } or { state: off|expired|password }
//          POST /share/:slug/open       { password } → same as GET, plus an access token
//          POST /share/:slug/play       { sid, plays: { trackKey: count } }
//          POST /share/:slug/feedback   { sid, track, name, rating, support, comment }
// Owner:   POST /share · PUT /share/:slug · PUT /share/:slug/skin · GET /my-shares
//          GET /share/:slug/manage · POST /share/:slug/links { label }
//          PUT /share/:slug/settings { label, expiresAt, off, password, feedback }
//          DELETE /share/:slug (extra links) · DELETE /share/:slug/feedback { id }
// ════════════════════════════════════════════════════════════════════════════
const API_ORIGIN = 'https://api.thepromocat.com';
const SHARE_TTL = { expirationTtl: 60 * 60 * 24 * 365 }; // a year after the last change
const putShare = (env, s) => env.PROMOCAT_KV.put('share:' + s.slug, JSON.stringify(s), SHARE_TTL);
const indexShare = (env, s) => env.PROMOCAT_KV.put('sharelink:' + s.owner.toLowerCase() + ':' + s.slug, '1',
  { ...SHARE_TTL, metadata: { name: clipText(s.name, 120), at: s.createdAt || Date.now(), n: s.tracks.length } });

// Cut to a length that also fits KV metadata (1024 bytes) whatever the alphabet
function clipText(v, bytes) {
  let s = String(v ?? '').replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, bytes);
  while (new TextEncoder().encode(JSON.stringify(s)).length > bytes + 2) s = [...s].slice(0, -1).join('');
  return s;
}
// Stable short id for a track within a link (survives reordering)
function shareTrackKey(t) {
  const s = (t.title + '|' + t.artist).toLowerCase();
  let h = 5381;
  for (let i = 0; i < s.length; i++) h = (Math.imul(h, 33) ^ s.charCodeAt(i)) >>> 0;
  return h.toString(36);
}
// An IPv6 home or phone gets billions of addresses: count its whole /64 as one visitor
function visitorIp(request) {
  const ip = request.headers.get('CF-Connecting-IP') || '';
  if (!ip.includes(':')) return ip;
  const [head, tail = ''] = ip.split('::'), h = head ? head.split(':') : [], t = tail ? tail.split(':') : [];
  if (ip.includes('::')) h.push(...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t);
  return h.slice(0, 4).join(':');
}
// Password guessing. Per minute: 8 for one visitor on one account, 40 for one visitor on any account,
// 40 for one account from anywhere. The first two checks are loose but free, and keep floods away from the
// exact counter (Guesses), which has the final say.
async function guessing(request, env, what) {
  const ip = visitorIp(request), one = what + '|' + ip, any = 'ip|' + ip, wide = what === 'register' ? [any] : [any, what];
  const loose = async (limiter, key) => {
    try { return limiter ? !(await limiter.limit({ key })).success : false; }
    catch (e) { console.error('Rate limiter not working:', e.message); return false; }
  };
  const exact = async (key, max) => {
    try {
      if (!env.GUESSES) return false;
      const r = await env.GUESSES.get(env.GUESSES.idFromName(key)).fetch('https://guesses/?max=' + max, { signal: AbortSignal.timeout(3000) });
      return (await r.text()) === 'over';
    } catch (e) { console.error('Guess counter not working:', e.message); return false; } // the other checks still count
  };
  if (tooMany(request, what, 10, 300000) || tooMany(request, 'guess', 60, 300000) || await loose(env.TRIES, one)) return true;
  for (const key of wide) if (await loose(env.TRIES_WIDE, key)) return true;
  // One visitor's blocked tries stop here, so they can't use up the whole account's allowance and lock its owner out
  if (await exact(one, 8)) return true;
  return (await Promise.all(wide.map(key => exact(key, 40)))).includes(true);
}
// One exact counter per name, the same one wherever in the world the request arrives. Forgets itself after a minute.
export class Guesses {
  constructor(state) { this.storage = state.storage; }
  async fetch(request) {
    const max = +new URL(request.url).searchParams.get('max'), now = Date.now();
    let c = await this.storage.get('c');
    if (c && now < c.until && c.n >= max) return new Response('over');
    if (!c || now >= c.until) { c = { n: 0, until: now + 60000 }; await this.storage.setAlarm(c.until); }
    c.n++;
    await this.storage.put('c', c);
    return new Response('ok');
  }
  async alarm() {
    const c = await this.storage.get('c');
    if (c && Date.now() < c.until) await this.storage.setAlarm(c.until); // a new minute has already started
    else await this.storage.deleteAll();
  }
}
// Light brake on hammering (per server instance)
const _hits = new Map();
function tooMany(request, what, max, ms = 60000) {
  const k = what + ':' + visitorIp(request), now = Date.now();
  if (_hits.size > 5000) _hits.clear();
  const h = _hits.get(k);
  if (!h || now > h.until) { _hits.set(k, { n: 1, until: now + ms }); return false; }
  return ++h.n > max;
}
function shareState(link) {
  if (link.off) return 'off';
  if (link.expiresAt && Date.now() > link.expiresAt) return 'expired';
  return 'ok';
}
const sharePassKey = env => env.JWT_SECRET + ':share'; // never valid as a login token
async function shareUnlocked(env, link, token) {
  if (!link.pass) return true;
  const p = token ? await verifyToken(token, sharePassKey(env)) : null;
  return !!p && p.share === link.slug && p.v === link.pass.salt;
}
// Everything a visitor's request needs: the link, the tracks behind it, and whether they may hear it
async function visitShare(env, slug, token) {
  if (!/^[a-z0-9]{16,80}$/i.test(slug)) return { state: 'missing' };
  const link = await kvJson(env, 'share:' + slug, null);
  const main = link?.parent ? await kvJson(env, 'share:' + link.parent, null) : link;
  if (!main) return { state: 'missing' };
  const bl = await blockedSet(env);
  if (bl.l[slug] || bl.l[main.slug]) return { state: 'removed', link, main };
  for (const t of main.tracks) if (t.url?.startsWith('r2://')) t.url = API_ORIGIN + '/audio/' + t.url.slice(5); // browsers can't open r2://
  const state = shareState(link);
  if (state !== 'ok') return { state, link, main };
  return { state: await shareUnlocked(env, link, token) ? 'ok' : 'password', link, main };
}
// How a signed-in listener appears to the sender. Usernames are often email addresses, so those are never shown.
async function memberName(env, username) {
  const u = await loadUser(env, username);
  return clipText(u?.preferences?.displayName, 90) || (username.includes('@') ? 'PromoCat member' : username);
}
// The sender's cat from Settings, shown on their shared links: just its id, nothing else of theirs
async function ownerCat(env, owner) {
  const c = (await loadUser(env, owner).catch(() => null))?.preferences?.catLook;
  return typeof c === 'string' && /^[a-z]{1,20}$/.test(c) ? c : '';
}
// ── Locked audio ──
let _audioKey = null;
async function audioHmac(env, text) {
  _audioKey ||= await crypto.subtle.importKey('raw', new TextEncoder().encode(env.JWT_SECRET + ':audio'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const s = new Uint8Array(await crypto.subtle.sign('HMAC', _audioKey, new TextEncoder().encode(text)));
  return btoa(String.fromCharCode(...s)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function sameText(a, b) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; }
const passExp = () => (Math.floor(Date.now() / 3600e3) + 25) * 3600e3;   // a day ahead, the same for an hour so browsers can reuse what they fetched
const clipKey = key => 'clips/' + key + '.wav';
// The R2 key inside one of our audio addresses (r2://key or …/audio/key?…), or '' for anything else
function audioKeyOf(u) {
  u = String(u || '');
  if (u.startsWith('r2://')) return u.slice(5);
  const i = u.indexOf('/audio/');
  if (i < 0 || !(/^https:\/\/[\w.-]+\//.test(u) || u.startsWith(API_ORIGIN + '/audio/'))) return '';
  const k = u.slice(i + 7).split(/[?#]/)[0];
  return k && !k.includes('..') ? k : '';
}
async function audioUrl(env, key, exp = passExp()) { return API_ORIGIN + '/audio/' + key + '?e=' + exp + '&t=' + await audioHmac(env, 'a|' + key + '|' + exp); }
// Who may hear a file: whoever uploaded it, admins, the people they're connected with (only they
// can be sent it), and the team of a label page it was submitted to.
// The files someone was sent: written only here, by the server, when a track is delivered to them,
// so nothing an app sends can add to it. Being connected with someone isn't enough to hear their files.
async function gotKeys(env, me) {
  const had = await kvJson(env, 'got:' + me, null);
  if (Array.isArray(had)) return new Set(had);
  // The first time: what they've already been sent by people they're connected with (they could hear
  // all of that until now), from their inbox and from tracks they saved out of it
  const u = await loadUser(env, me), keys = new Set(), conn = {};
  for (const t of [...(u?.inbox || []), ...(u?.playlist || [])]) {
    const k = audioKeyOf(t?.url), o = k ? k.split('/')[0] : '';
    if (!o || o === me || o === 'clips') continue;
    if (!(o in conn)) conn[o] = (await kvJson(env, connectionKey(me, o), null))?.status === 'accepted';
    if (conn[o]) keys.add(k);
  }
  await env.PROMOCAT_KV.put('got:' + me, JSON.stringify([...keys]));
  return keys;
}
async function grantHear(env, username, url) {
  const me = String(username || '').toLowerCase(), key = audioKeyOf(url);
  if (!me || !key || key.split('/')[0] === me) return;
  for (let i = 0; i < 3; i++) {   // re-read after writing: two deliveries at once mustn't lose one
    const g = await gotKeys(env, me);
    if (g.has(key)) return;
    g.add(key);
    await env.PROMOCAT_KV.put('got:' + me, JSON.stringify([...g].slice(-20000)));
  }
}
async function canHear(env, user, key, pageId, memo) {
  const me = user.username.toLowerCase(), owner = key.split('/')[0];
  if (!owner || owner === 'clips') return false;
  if (owner === me || user.role === 'admin') return true;
  if (!memo.got) memo.got = await gotKeys(env, me);
  if (memo.got.has(key)) return true;
  if (typeof pageId === 'string' && /^[\w-]{1,80}$/.test(pageId)) {
    if (!(pageId in memo.page)) {
      const p = await loadPage(env, pageId);
      memo.page[pageId] = p && pageRank(p, me) >= PAGE_RANK.staff ? JSON.stringify(await kvJson(env, 'pageinbox:' + pageId, [])) : '';
    }
    if (memo.page[pageId].includes(key)) return true;
  }
  return false;
}
async function serveR2(env, key, request, CORS, download = '', review = false) {
  if (!review && (await blockedSet(env)).k[sourceKey(key)]) return json({ error: 'This track was taken down after a report.', takenDown: true }, 451, CORS);
  let object;
  try {
    object = await env.PROMOCAT_R2.get(key, { range: request.headers.get('Range') ? request.headers : undefined });
  } catch (e) {
    if (/range/i.test(e.message)) return json({ error: 'Range not available' }, 416, CORS);
    throw e;
  }
  if (!object) return json({ error: 'File not found' }, 404, CORS);
  const headers = new Headers({ 'Content-Type': object.httpMetadata?.contentType || 'audio/mpeg', 'Accept-Ranges': 'bytes', 'Cache-Control': 'private, max-age=3600', ...CORS });
  if (download) headers.set('Content-Disposition', `attachment; filename="${download.replace(/["\\]/g, '')}"`);
  if (object.range) {
    const total  = object.size, rg = object.range;
    const offset = rg.suffix ? Math.max(0, total - rg.suffix) : (rg.offset || 0);
    const length = rg.suffix ? total - offset : (rg.length ?? total - offset);
    headers.set('Content-Range',  `bytes ${offset}-${offset + length - 1}/${total}`);
    headers.set('Content-Length', String(length));
    return new Response(object.body, { status: 206, headers });
  }
  headers.set('Content-Length', String(object.size));
  return new Response(object.body, { status: 200, headers });
}
// A shared link's own address for track i: the full track, or its preview ('c')
async function shareSrc(env, slug, i, m, exp) { return API_ORIGIN + '/share/' + slug + '/a/' + i + '?m=' + m + '&e=' + exp + '&t=' + await audioHmac(env, 's|' + slug + '|' + i + '|' + m + '|' + exp); }
// What a visitor gets for each track: no file addresses, only the link's own, and only previews
// unless the link was made for them (or it's the sender's own)
async function shareTracks(env, slug, main, full) {
  const exp = passExp(), bl = await blockedSet(env);
  return Promise.all(main.tracks.map(async (t, i) => {
    const { url: u, ...rest } = t, out = { ...rest, k: shareTrackKey(t) };
    if (bl.k[audioKeyOf(u) || '']) { out.takenDown = true; return out; }
    if (full) { out.src = await shareSrc(env, slug, i, 'f', exp); return out; }
    const key = audioKeyOf(u), c = key ? await env.PROMOCAT_R2.head(clipKey(key)).catch(() => null) : null;
    out.preview = true;
    if (c) { out.src = await shareSrc(env, slug, i, 'c', exp); out.clipStart = Number(c.customMetadata?.start) || 0; out.clipLen = Number(c.customMetadata?.len) || 30; out.clipDur = Number(c.customMetadata?.dur) || 0; }
    return out;
  }));
}
const shareBase = (main, link) => main.owner.toLowerCase() + ':' + main.slug + ':' + link.slug + ':';
function shareSettings(s) {
  return { slug: s.slug, label: s.label || '', main: !s.parent, createdAt: s.createdAt, expiresAt: s.expiresAt || null,
    off: !!s.off, password: !!s.pass, member: s.member || '' };
}
async function dropShareKeys(env, prefixes) {
  for (const p of prefixes) for (const k of await listReviews(env, p)) await env.PROMOCAT_KV.delete(k.name);
}

async function handleShare(path, request, env, url, CORS) {
  const fail = (error, status = 400, more) => json({ error, ...more }, status, CORS);
  const done = data => json({ ok: true, ...data }, 200, CORS);
  const method = request.method;
  const body = method === 'GET' ? {} : await request.json().catch(() => null) || {};
  const user = await getUser(request, env).catch(() => null);
  const me = user?.username?.toLowerCase();

  // ── the owner's links ──
  if (path === '/my-shares' && method === 'GET') {
    if (!me) return fail('Unauthorised', 401);
    const out = {}, of = k => k.name.split(':');
    for (const k of await listReviews(env, 'sharelink:' + me + ':'))
      out[of(k)[2]] = { slug: of(k)[2], name: k.metadata?.name || 'Shared playlist', tracks: k.metadata?.n || 0, at: k.metadata?.at || 0, listeners: 0, plays: 0, feedback: 0 };
    for (const k of await listReviews(env, 'shareplay:' + me + ':')) {
      const s = out[of(k)[2]]; if (!s) continue;
      s.listeners++; s.plays += Object.values(k.metadata?.p || {}).reduce((a, b) => a + b, 0);
    }
    return done({ shares: Object.values(out).sort((a, b) => b.at - a.at) });
  }

  if (path === '/share') {
    if (method !== 'POST') return fail('Not found', 404);
    if (!me) return fail('Unauthorised', 401);
    if (!Array.isArray(body.tracks) || !body.tracks.length) return fail('tracks required');
    const s = { slug: randomId() + randomId(), name: cleanText(body.name, 200) || 'Shared Playlist', owner: user.username, createdAt: Date.now(), tracks: body.tracks.slice(0, 500).map(toShareTrack) };
    await putShare(env, s);
    await indexShare(env, s);
    return done({ slug: s.slug });
  }

  const [slug, act = '', arg = ''] = path.slice('/share/'.length).split('/');

  // ── a track playing from a link: checked again on every request, so turning the link off stops it ──
  if (act === 'a' && method === 'GET') {
    const m = url.searchParams.get('m') === 'f' ? 'f' : 'c', e = Number(url.searchParams.get('e'));
    if (!/^\d{1,3}$/.test(arg) || !(e > Date.now()) || !sameText(url.searchParams.get('t') || '', await audioHmac(env, 's|' + slug + '|' + arg + '|' + m + '|' + e)))
      return fail('This address has expired. Open the playlist again.', 403);
    const v = await visitShare(env, slug, null);
    if (['missing', 'off', 'expired', 'removed'].includes(v.state)) return fail('Link not available', 410);
    const t = v.main.tracks[Number(arg)];
    if (!t) return fail('Track not found', 404);
    const key = audioKeyOf(t.url);
    // a link plays only files its sender may hear: nobody can put someone else's file in a playlist to get it out
    if (key && !await canHear(env, { username: v.main.owner, role: roleOf({ username: v.main.owner }) }, key, undefined, { page: {} })) return fail('Track not found', 404);
    if (m === 'c') return key ? serveR2(env, clipKey(key), request, CORS) : fail('No preview', 404);
    if (key) return serveR2(env, key, request, CORS);
    // a track linked from elsewhere is relayed, so its address stays private too
    if (!/^https?:\/\//.test(t.url) || !isPublicHost(t.url)) return fail('Track not found', 404);
    const r = await fetch(t.url, { headers: request.headers.get('Range') ? { Range: request.headers.get('Range') } : {} });
    const h = new Headers({ ...CORS, 'Content-Type': r.headers.get('Content-Type') || 'audio/mpeg', 'Accept-Ranges': 'bytes', 'Cache-Control': 'private, max-age=3600' });
    for (const k of ['Content-Length', 'Content-Range']) if (r.headers.get(k)) h.set(k, r.headers.get(k));
    return new Response(r.body, { status: r.status, headers: h });
  }

  // ── visitors ──
  if ((act === '' && method === 'GET') || (act === 'open' && method === 'POST')) {
    const v = await visitShare(env, slug, url.searchParams.get('t'));
    let token;
    if (act === 'open' && v.state === 'password') {
      if (await guessing(request, env, 'open:' + slug)) return fail('Too many tries. Wait a minute and try again.', 429, { state: 'password' });
      if (!await passwordMatches(String(body.password || ''), v.link.pass.salt, v.link.pass.hash)) return fail('That password isn\'t right.', 403, { state: 'password' });
      token = await signToken({ share: slug, v: v.link.pass.salt, exp: Date.now() + 30 * 864e5 }, sharePassKey(env));
      v.state = 'ok';
    }
    if (v.state === 'missing') return fail('Playlist not found', 404, { state: 'missing' });
    if (v.state !== 'ok') return fail({ off: 'This link has been turned off', expired: 'This link has expired', password: 'This link needs a password', removed: 'This link was taken down after a report' }[v.state], v.state === 'password' ? 401 : 410, { state: v.state });
    const mine = me === v.main.owner.toLowerCase();
    if (mine) await indexShare(env, v.main); // links from before there was an index
    // previews for everyone, the sender included (so they hear what listeners hear), but the person a link was made for
    const full = !!me && !!v.link.member && me === v.link.member;
    return done({ name: v.main.name, tracks: await shareTracks(env, slug, v.main, full), full, forSomeone: !!v.link.member,
      skin: v.main.skin || null, cat: await ownerCat(env, v.main.owner), mine, you: me ? await memberName(env, me) : '', ...(token ? { token } : {}) });
  }

  if ((act === 'play' || act === 'feedback') && method === 'POST') {
    if (tooMany(request, act, act === 'play' ? 60 : 15)) return fail('Slow down a little and try again.', 429);
    const v = await visitShare(env, slug, body.token);
    if (v.state !== 'ok') return fail('Link not available', 410);
    if (me === v.main.owner.toLowerCase()) return done({ own: true }); // your own listens don't count
    const sid = String(body.sid || '');
    if (!/^[a-z0-9]{12,40}$/i.test(sid)) return fail('Bad request');
    const keys = new Set(v.main.tracks.map(shareTrackKey));

    if (act === 'play') {
      const p = {};
      for (const [k, n] of Object.entries(body.plays || {}).slice(0, 60)) if (keys.has(k) && n > 0) p[k] = Math.min(99, Math.floor(n)) || 1;
      await env.PROMOCAT_KV.put('shareplay:' + shareBase(v.main, v.link) + sid, '1', { ...SHARE_TTL, metadata: { at: Date.now(), p, ...(me ? { u: await memberName(env, me) } : {}) } });
      return done({});
    }

    return fail('Shared links no longer take feedback', 410);
    if (!keys.has(body.track)) return fail('Track not found', 404);
    const rating = Math.max(0, Math.min(5, Math.floor(Number(body.rating) || 0))), comment = clipText(body.comment, 600);
    if (!rating && !body.support && !comment) return fail('Add a rating or a comment first');
    const t = v.main.tracks.find(t => shareTrackKey(t) === body.track);
    const name = me ? await memberName(env, me) : clipText(body.name, 90);
    if (!name) return fail('Add your name first');
    const key = 'sharefb:' + shareBase(v.main, v.link) + sid + ':' + body.track;
    const before = await env.PROMOCAT_KV.get(key);
    await env.PROMOCAT_KV.put(key, '1', { ...SHARE_TTL, metadata: { at: Date.now(), n: name, m: me ? 1 : 0, r: rating, s: body.support ? 1 : 0, c: comment, t: clipText(t.title, 90) } });
    if (!before) await addNotification(env, v.main.owner, { type: 'share_feedback', from: name, shareSlug: v.main.slug,
      message: `${name} ${rating ? `rated "${t.title}" ${rating}/5` : `left feedback on "${t.title}"`}${body.support ? ' and will play it' : ''}` }).catch(() => {});
    return done({});
  }

  // ── owner only from here ──
  if (!me) return fail('Unauthorised', 401);
  const link = await kvJson(env, 'share:' + slug, null);
  if (!link) return fail('Share not found', 404);
  if (link.owner?.toLowerCase() !== me) return fail('Forbidden', 403);

  // Edited playlists keep the same link
  if (act === '' && method === 'PUT') {
    if (link.parent) return fail('Edit the main link instead');
    if (!Array.isArray(body.tracks) || !body.tracks.length) return fail('tracks required');
    link.name = cleanText(body.name, 200) || link.name || 'Shared Playlist';
    link.tracks = body.tracks.slice(0, 500).map(toShareTrack);
    link.updatedAt = Date.now();
    await putShare(env, link);
    await indexShare(env, link);
    return done({ slug, state: shareState(link) });
  }
  if (act === 'skin' && method === 'PUT') {
    link.skin = body.skin || null;
    await putShare(env, link);
    return done({});
  }
  if (act === 'settings' && method === 'PUT') {
    if ('label' in body) link.label = clipText(body.label, 90);
    if ('expiresAt' in body) {
      const at = body.expiresAt ? Number(body.expiresAt) : null;
      if (at !== null && !(at > 0)) return fail('Pick a valid date');
      link.expiresAt = at;
    }
    if ('off' in body) link.off = !!body.off;
    if ('password' in body) {
      const pw = String(body.password || '');
      if (pw && pw.length < 4) return fail('Use at least 4 characters for the password');
      const salt = randomSalt();
      link.pass = pw ? { salt, hash: await hashPassword(pw, salt) } : null;
    }
    await putShare(env, link);
    return done({ link: shareSettings(link) });
  }
  if (act === 'links' && method === 'POST') {
    if (link.parent) return fail('Add links to the main link');
    const links = link.links || [];
    if (links.length >= 50) return fail('That\'s 50 links for this playlist. Delete one you no longer need.');
    // Made for a PromoCat member: once signed in, they (and only they) hear the full tracks
    let member = '';
    if (body.member) {
      const u = await loadUser(env, String(body.member).replace(/^@/, ''));
      if (!u) return fail('There\'s no PromoCat member called @' + clipText(body.member, 60));
      member = u.username.toLowerCase();
      if (member === me) return fail('That\'s you. Pick someone else.');
    }
    const label = clipText(body.label, 90) || (member ? await memberName(env, member) : '');
    if (!label) return fail('Who is the link for?');
    const child = { slug: randomId() + randomId(), parent: link.slug, owner: link.owner, label, createdAt: Date.now(),
      expiresAt: link.expiresAt || null, pass: link.pass || null, ...(member ? { member } : {}) }; // starts with the main link's rules
    await putShare(env, child);
    link.links = [...links, child.slug];
    await putShare(env, link);
    if (member) await addNotification(env, member, { type: 'share_link', from: user.username, shareSlug: child.slug,
      message: '@' + user.username + ' shared "' + clipText(link.name, 90) + '" with you' }).catch(() => {});
    return done({ link: shareSettings(child) });
  }
  if (act === 'feedback' && method === 'DELETE') {
    const id = String(body.id || '');
    if (!/^[\w:]+$/.test(id)) return fail('Bad request');
    await env.PROMOCAT_KV.delete('sharefb:' + me + ':' + (link.parent || slug) + ':' + id);
    return done({});
  }
  if (act === '' && method === 'DELETE') {
    if (!link.parent) return fail('Turn the main link off instead');
    const main = await kvJson(env, 'share:' + link.parent, null);
    if (main) { main.links = (main.links || []).filter(x => x !== slug); await putShare(env, main); }
    await env.PROMOCAT_KV.delete('share:' + slug);
    await dropShareKeys(env, ['shareplay:', 'sharefb:'].map(p => p + me + ':' + link.parent + ':' + slug + ':'));
    return done({});
  }
  if (act === 'manage' && method === 'GET') {
    const main = link.parent ? await kvJson(env, 'share:' + link.parent, null) : link;
    if (!main) return fail('Share not found', 404);
    const kids = (await Promise.all((main.links || []).map(s => kvJson(env, 'share:' + s, null)))).filter(Boolean);
    await indexShare(env, main); // links made before there was an index
    const base = me + ':' + main.slug + ':', rest = (k, p) => k.name.slice(p.length + base.length).split(':');
    const plays = await listReviews(env, 'shareplay:' + base);
    return done({ name: main.name, skin: main.skin || null, links: [main, ...kids].map(shareSettings),
      tracks: main.tracks.map(t => ({ k: shareTrackKey(t), title: t.title, artist: t.artist })),
      listeners: plays.map(k => { const [link, sid] = rest(k, 'shareplay:'), d = k.metadata || {}; return { link, sid, at: d.at || 0, user: d.u || '', plays: d.p || {} }; }).sort((a, b) => b.at - a.at),
      feedback: [] });
  }
  return fail('Not found', 404);
}

// ── "Are you human" check on sign-up ──
// If the check itself is misconfigured we let people in and log it, rather than lock everyone out.
async function passedTurnstile(request, env, token) {
  if (!env.TURNSTILE_SECRET) return true;
  if (!token) return false;
  try {
    const form = new FormData();
    form.append('secret', env.TURNSTILE_SECRET);
    form.append('response', String(token).slice(0, 2048));
    const ip = request.headers.get('CF-Connecting-IP');
    if (ip) form.append('remoteip', ip);
    const r = await (await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: form })).json();
    if (r.success) return true;
    const codes = r['error-codes'] || [];
    if (codes.some(c => /secret|internal-error/.test(c))) { console.error('Turnstile check not working:', codes.join()); return true; }
    return false;
  } catch (e) { console.error('Turnstile unreachable:', e.message); return true; }
}

function connectionKey(a, b) {
  const [x, y] = [a.toLowerCase(), b.toLowerCase()].sort();
  return 'conn:' + x + ':' + y;
}

// Canonical chat room key — alphabetically sorted so A↔B is always the same key
function chatRoomKey(a, b) {
  const [x, y] = [a.toLowerCase(), b.toLowerCase()].sort();
  return 'chat:' + x + ':' + y;
}

// Rebuild contacts for a user from their accepted connections (idempotent repair)
async function rebuildContactsFromConnections(env, username) {
  const connections = await getConnectionsForUser(env, username, 'both');
  const accepted    = connections.filter(c => c.status === 'accepted');
  for (const conn of accepted) {
    await addToContacts(env, username, conn.username);
  }
}

// Get all connections for a user filtered by direction
async function getConnectionsForUser(env, username, direction) {
  const uname = username.toLowerCase();
  const list  = { keys: await listReviews(env, 'conn:') };
  const results = [];

  for (const k of list.keys) {
    if (!k.name.split(':').includes(uname)) continue; // someone else's
    try {
      const raw = await env.PROMOCAT_KV.get(k.name);
      if (!raw) continue;
      const conn = JSON.parse(raw);

      // Skip truly malformed records
      if (!conn) continue;

      // Handle both formats: {from, to} and {users: [sorted array]}
      let connFrom = conn.from, connTo = conn.to;
      if ((!connFrom || !connTo) && Array.isArray(conn.users) && conn.users.length === 2) {
        connFrom = conn.users[0];
        connTo   = conn.users[1];
      }
      if (!connFrom || !connTo) continue;

      const isFrom = connFrom.toLowerCase() === uname;
      const isTo   = connTo.toLowerCase()   === uname;
      if (!isFrom && !isTo) continue;

      const otherUsername = isFrom ? connTo : connFrom;
      if (!otherUsername) continue;

      if (direction === 'outgoing' && !isFrom) continue;
      if (direction === 'incoming' && !isTo)   continue;
      // 'both' = no filter

      // Get other user's display name
      const otherData = await env.PROMOCAT_KV.get('user:' + otherUsername.toLowerCase());
      const other     = otherData ? JSON.parse(otherData) : {};
      const profile   = (other.profiles || [])[0] || {};
      const name      = profile.name || otherUsername;
      const photo     = other.preferences?.userProfile?.photo || profile.photo || '';

      results.push({
        username:  otherUsername,
        name,
        role:      other.role || 'user',
        photo,
        status:    conn.status,
        createdAt: conn.createdAt,
        note:      conn.note || '',
      });
    } catch(e) { /* skip malformed connection record */ }
  }

  return results;
}

// ════════════════════════════════════════════════════════════════════════════
// ARTIST & LABEL PAGES
//
// One record per page, KV key 'entity:<id>' (id = 'artist:<slug>' | 'label:<slug>').
//   { v:2, id, type, name, createdBy, team:{ username: role }, ...press kit,
//     roster:[{id,status}]  (labels)   labels:[{id,status}]  (artists),
//     senders:{ username:{status:'pending'|'accepted', trusted, at} }, autoSend  (labels) }
// 'userlabels:<username>' = ids of the labels that user asked to connect with.
// 'pagereview:<id>:<promo id>:<username>' = a team member's rating, kept in the key's metadata.
// 'userpages:<username>' = ids of the pages that user is on the team of.
// 'pageinbox:<id>'       = promos submitted to the page, with their decision.
//
// Roles: owner > admin (team + roster) > manager (press kit + promos) > staff.
//
// ensureUserPages() folds the older systems into this the first time each user
// is seen: v1 entities, press kits stored on the user record, and labelStaff
// lists. Whatever it replaces is first copied to a 'backup:' key.
// ════════════════════════════════════════════════════════════════════════════
const PAGE_RANK   = { staff: 1, manager: 2, admin: 3, owner: 4 };
const PAGE_TEXT   = { tagline: 200, location: 120, genre: 120, bio: 8000, founded: 20, pressQuote: 500, pressSource: 120 };
const PAGE_KIT    = [...Object.keys(PAGE_TEXT), 'photo', 'heroImage', 'gallery', 'profilePhotoIdx', 'links', 'contacts'];
const PAGE_LINKS  = { web: '🌐 WEBSITE', soundcloud: '☁️ SOUNDCLOUD', instagram: '📸 INSTAGRAM', facebook: '👥 FACEBOOK',
                      tiktok: '🎵 TIK TOK', youtube: '▶️ YOUTUBE', spotify: '🎧 SPOTIFY', beatport: '📊 BEATPORT' };
const PAGE_INBOX_MAX = 300;

const pageRank = (page, username) => PAGE_RANK[page.team[String(username).toLowerCase()]] || 0;
const pageSlug = name => String(name).toLowerCase().replace(/[^a-z0-9_\-]/g, '');

function upgradePage(p) {
  if (p.v === 2) return p;
  const { admins = [], members = [], memberRoles = {}, banner, contact, ...rest } = p;
  const team = {};
  for (const m of members) team[m.toLowerCase()] = PAGE_RANK[memberRoles[m.toLowerCase()]] ? memberRoles[m.toLowerCase()] : 'staff';
  for (const a of admins)  team[a.toLowerCase()] = 'admin';
  const owner = (p.createdBy || admins[0] || members[0] || '').toLowerCase();
  if (owner) team[owner] = 'owner';
  const page = { ...rest, v: 2, team, createdBy: owner };
  if (banner && !page.heroImage) page.heroImage = banner;
  if (contact && (contact.name || contact.email || contact.phone) && !page.contacts) page.contacts = { booking: contact };
  if (page.links && !Array.isArray(page.links))
    page.links = Object.entries(page.links).filter(([k, u]) => u && PAGE_LINKS[k]).map(([k, u]) => ({ label: PAGE_LINKS[k], url: u }));
  return page;
}

async function kvJson(env, key, fallback) {
  const raw = await env.PROMOCAT_KV.get(key);
  if (!raw) return fallback;
  try { return JSON.parse(raw); } catch(e) { return fallback; }
}
async function loadPage(env, id) {
  const p = await kvJson(env, 'entity:' + id, null);
  return p ? upgradePage(p) : null;
}
async function putPage(env, page) {
  await dirPut(env, page.type === 'label' ? 'l' : 'a', page.id, { n: page.name, t: page.tagline, p: page.photo, v: page.verified ? 1 : 0, o: page.createdBy, h: page.handle || '' }, page);
  return env.PROMOCAT_KV.put('entity:' + page.id, JSON.stringify(page));
}

// ── One holder per artist or label name ──
// "RUN DMT", "Run-DMT" and "run.dmt" are the same name. The first page to take a name keeps it;
// later ones add something of their own, or a number. Held by one object for the whole world
// (class Names), so two people can never take the same name at the same moment.
const nameKey = v => String(v || '').normalize('NFKD').toLowerCase().replace(/[^\p{L}\p{N}]/gu, '');
async function names(env, body) {
  if (!env.NAMES) return { ok: true };   // not set up (local tests without it): no check
  const r = await env.NAMES.get(env.NAMES.idFromName('all')).fetch('https://names/', { method: 'POST', body: JSON.stringify(body) });
  return r.json();
}
// Take a name for this page: { name } on success; { taken, suggestion } if it's someone else's and
// no number was asked for; { error } otherwise
async function claimPageName(env, page, wanted, { suffix = '', auto = false } = {}) {
  let full = String(wanted || '').trim().replace(/\s+/g, ' ').slice(0, 80);
  const add = String(suffix || '').trim().replace(/\s+/g, ' ').slice(0, 40);
  if (add) full = (full + ' ' + add).slice(0, 80);
  const key = nameKey(full);
  if (!key) return { error: 'The name needs at least one letter or number' };
  let r = await names(env, { op: 'claim', key, id: page.id });
  if (r.ok) return { name: full, key };
  for (let tries = 0; tries < 6; tries++) {
    const n = (await names(env, { op: 'next', key })).n || 2, nm = (full.slice(0, 76) + ' ' + n);
    if (!auto) return { taken: true, suggestion: nm, name: full };
    r = await names(env, { op: 'claim', key: nameKey(nm), id: page.id });
    if (r.ok) return { name: nm, key: nameKey(nm) };
  }
  return { error: 'Could not find a free name. Try adding something of your own.' };
}
export class Names {
  constructor(state, env) { this.storage = state.storage; this.env = env; }
  async seed() {   // the first time: every existing page keeps its name, oldest first
    if (await this.storage.get('seeded')) return;
    const pages = (await allPages(this.env)).map(upgradePage).sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0)), m = new Map();
    for (const p of pages) { const k = nameKey(p.name); if (k && !m.has('n:' + k)) m.set('n:' + k, p.id); }
    const all = [...m]; for (let i = 0; i < all.length; i += 100) await this.storage.put(Object.fromEntries(all.slice(i, i + 100)));
    await this.storage.put('seeded', 1);
  }
  // The first time handles are asked about: every person keeps their @username; then each page,
  // oldest first, gets the @ of its name, shared with its owner if it's their own username,
  // or the next number if someone else has it
  async seedHandles() {
    if (await this.storage.get('seededH')) return;
    const held = new Map();
    for (const k of await listReviews(this.env, 'user:')) {
      const name = k.name.slice(5), hk = handleKey(name);
      if (hk && !held.has(hk)) held.set(hk, 'u:' + name);
    }
    const pages = (await allPages(this.env)).map(upgradePage).sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0));
    for (const p of pages) {
      let h = cleanHandle(p.handle || defaultHandle(p)), hk = handleKey(h);
      const mine = held.get(hk) === 'u:' + String(p.createdBy || '').toLowerCase();
      if (mine) held.set(hk, held.get(hk) + '|' + p.id);
      else {
        if (held.has(hk) || RESERVED_NAMES.has(hk)) { let n = 2; while (held.has(hk + n)) n++; h = h.slice(0, 27) + n; hk = handleKey(h); }
        held.set(hk, p.id);
      }
      p.handle = h; await putPage(this.env, p);   // also puts the @ in search
    }
    const all = [...held].map(([k, v]) => ['n:h~' + k, v]);
    for (let i = 0; i < all.length; i += 100) await this.storage.put(Object.fromEntries(all.slice(i, i + 100)));
    await this.storage.put('seededH', 1);
  }
  async fetch(request) {
    await this.seed();
    const b = await request.json(), k = 'n:' + String(b.key || ''), out = d => new Response(JSON.stringify(d));
    if (String(b.key || '').startsWith('h~')) await this.seedHandles();
    if (b.op === 'swap') { const had = (await this.storage.get(k)) || null; if (had !== (b.from || null)) return out({ taken: had }); if (b.to) await this.storage.put(k, b.to); else await this.storage.delete(k); return out({ ok: true }); }
    if (b.op === 'claim') { const had = await this.storage.get(k); if (had && had !== b.id) return out({ taken: had }); await this.storage.put(k, b.id); return out({ ok: true }); }
    if (b.op === 'release') { if (await this.storage.get(k) === b.id) await this.storage.delete(k); return out({ ok: true }); }
    if (b.op === 'next') { for (let n = 2; n < 1000; n++) if (!await this.storage.get(k + n)) return out({ n }); return out({ n: 1000 }); }
    if (b.op === 'holder') return out({ id: (await this.storage.get(k)) || null });
    return out({ error: 'op' });
  }
}

// ── @handles: one set for people, artists and labels ──
// @rundmt means one thing on PromoCat. People hold their username; a page holds the @ it picked
// (its name by default). A page may share its owner's own username: then it's the same act.
// Held by the name service as "h~<key>": "u:<username>", a page id, or "u:<username>|<page id>".
const handleKey = v => String(v || '').normalize('NFKD').toLowerCase().replace(/[^a-z0-9]/g, '');
const cleanHandle = v => String(v || '').normalize('NFKD').toLowerCase().replace(/^@/, '').replace(/[^a-z0-9_]/g, '').slice(0, 30);
const defaultHandle = p => cleanHandle(p.name) || cleanHandle(String(p.id || '').split(':')[1]) || 'artist';
const handleOf = p => p.handle || defaultHandle(p);
const holderPage = v => (String(v || '').match(/(?:^|\|)((?:artist|label):[^|]+)$/) || [])[1] || null;
// Take @wanted for this page. { handle } on success; { taken, suggestion } if someone else has it
async function claimHandle(env, page, wanted, { auto = false } = {}) {
  let h = cleanHandle(wanted);
  if (h.replace(/_/g, '').length < 2) return { error: 'An @ needs at least 2 letters or numbers' };
  if (!env.NAMES) return { handle: h };
  const owner = 'u:' + String(page.createdBy || '').toLowerCase();
  for (let tries = 0; tries < 6; tries++) {
    const hk = handleKey(h), key = 'h~' + hk;
    const had = RESERVED_NAMES.has(hk) ? 'reserved' : (await names(env, { op: 'holder', key })).id;
    let got = false;
    if (had === page.id || had === owner + '|' + page.id) got = true;
    else if (!had) got = (await names(env, { op: 'claim', key, id: page.id })).ok;
    else if (had === owner) got = (await names(env, { op: 'swap', key, from: owner, to: owner + '|' + page.id })).ok;   // their own username
    if (got) {
      if (page.handle && handleKey(page.handle) !== hk) await releaseHandle(env, page);
      return { handle: h };
    }
    const n = (await names(env, { op: 'next', key })).n || 2, next = h.slice(0, 27) + n;
    if (!auto) return { taken: true, handle: h, suggestion: next };
    h = next;
  }
  return { error: 'Couldn’t find a free @. Try another.' };
}
async function releaseHandle(env, page) {
  if (!env.NAMES || !page.handle) return;
  const key = 'h~' + handleKey(page.handle), had = (await names(env, { op: 'holder', key })).id;
  if (had === page.id) await names(env, { op: 'swap', key, from: had, to: null });
  else if (had && had.endsWith('|' + page.id)) await names(env, { op: 'swap', key, from: had, to: had.split('|')[0] });
}

// ── The directory: one small entry per artist page, label page and person ──
// Search reads only this (a list of keys with their metadata), never every record.
// An entry is rewritten only when what it shows has changed.
const dirPhoto = v => typeof v === 'string' && /^https:\/\/[^\s"'<>]{1,300}$/.test(v) ? v : '';
async function dirPut(env, kind, id, m, rec) {
  const meta = { n: String(m.n || '').slice(0, 80), t: String(m.t || '').slice(0, 60), p: dirPhoto(m.p), v: m.v ? 1 : 0, o: m.o || '', ...(m.h ? { h: String(m.h).slice(0, 30) } : {}) };
  const sig = JSON.stringify(meta);
  if (rec && rec._dir === sig) return;
  if (rec) rec._dir = sig;
  await env.PROMOCAT_KV.put('dir:' + kind + ':' + id, '', { metadata: meta });
  _dirCache.at = 0;
}
const dirDel = async (env, kind, id) => { await env.PROMOCAT_KV.delete('dir:' + kind + ':' + id); _dirCache.at = 0; };
function userDirMeta(u) {
  const profile = (u.profiles || [])[0] || {};
  return { n: u.preferences?.displayName || u.displayName || profile.name || '', t: profile.tagline || '', p: u.preferences?.userProfile?.photo || profile.photo || '' };
}
const _dirCache = { at: 0, list: null };
async function dirAll(env) {
  if (_dirCache.list && Date.now() - _dirCache.at < 20000) return _dirCache.list;
  if (!await env.PROMOCAT_KV.get('dir:built')) {   // the first search: fill it from everything there is
    for (const k of await listReviews(env, 'user:')) { const u = await kvJson(env, k.name, null); if (u?.username) await dirPut(env, 'u', u.username.toLowerCase(), userDirMeta(u)); }
    for (const p of await allPages(env)) { const pg = upgradePage(p); await dirPut(env, pg.type === 'label' ? 'l' : 'a', pg.id, { n: pg.name, t: pg.tagline, p: pg.photo, v: pg.verified ? 1 : 0, o: pg.createdBy, h: handleOf(pg) }); }
    await env.PROMOCAT_KV.put('dir:built', String(Date.now()));
  }
  const list = (await listReviews(env, 'dir:')).filter(k => k.name !== 'dir:built' && k.metadata).map(k => {
    const [, kind, ...rest] = k.name.split(':'); return { kind, id: rest.join(':'), ...k.metadata };
  });
  _dirCache.list = list; _dirCache.at = Date.now();
  return list;
}
// Best matches first: the whole name, then the start of it, then anywhere; verified first among equals
function dirSearch(list, q, kinds, me) {
  const ql = q.toLowerCase(), qk = nameKey(q), email = q.includes('@');
  const score = e => {
    const n = String(e.n || '').toLowerCase(), nk = nameKey(e.n), id = e.kind === 'u' ? e.id : String(e.h || '');
    if (e.kind === 'u' && email) return id === ql ? 4 : 0;   // an email address only finds someone who already knows all of it
    if (nk && nk === qk || id === ql) return 4;
    if (n.startsWith(ql) || (qk && nk.startsWith(qk)) || (id && id.startsWith(ql))) return 3;
    if (n.includes(ql) || (qk && nk.includes(qk)) || (id && !id.includes('@') && id.includes(ql))) return 2;
    return 0;
  };
  return list.filter(e => kinds.includes(e.kind) && !(e.kind === 'u' && e.id === me)).map(e => [score(e), e]).filter(x => x[0])
    .sort((a, b) => b[0] - a[0] || b[1].v - a[1].v || String(a[1].n).localeCompare(String(b[1].n))).map(x => x[1]);
}

async function allPages(env) {
  const pages = [];
  let cursor;
  do {
    const l = await env.PROMOCAT_KV.list({ prefix: 'entity:', cursor });
    for (const k of l.keys) {
      const p = await kvJson(env, k.name, null);
      if (p && p.id) pages.push(p);
    }
    cursor = l.list_complete === false ? l.cursor : undefined;
  } while (cursor);
  return pages;
}

async function freePageId(env, type, name) {
  const base = type + ':' + (pageSlug(name) || randomId());
  let id = base;
  for (let n = 2; await env.PROMOCAT_KV.get('entity:' + id); n++) id = base + '-' + n;
  return id;
}

async function setUserPage(env, username, id, on) {
  const ids = (await ensureUserPages(env, username)).filter(x => x !== id);
  if (on) ids.push(id);
  await env.PROMOCAT_KV.put('userpages:' + username.toLowerCase(), JSON.stringify(ids));
}

async function ensureUserPages(env, username) {
  const u   = username.toLowerCase();
  const had = await kvJson(env, 'userpages:' + u, null);
  if (had) return had;
  const userData = await loadUser(env, u);
  if (!userData) return [];

  // 1. v1 entities this user belongs to
  const mine = new Map();
  for (const raw of await allPages(env)) {
    const page = upgradePage(raw);
    if (!page.team[u]) continue;
    if (raw.v !== 2) {
      await env.PROMOCAT_KV.put('backup:entity:' + page.id, JSON.stringify(raw));
      await putPage(env, page);
    }
    mine.set(page.id, page);
  }

  // 2. Press kits kept on the user record → artist pages
  const profiles = (userData.profiles || []).filter(p => p && p.name && !p.pageId);
  if (profiles.length) {
    await env.PROMOCAT_KV.put('backup:profiles:' + u, JSON.stringify(userData.profiles));
    const used = new Set();
    for (const p of profiles) {
      const slug = pageSlug(p.name);
      let page = [...mine.values()].find(x => x.type === 'artist' && x.createdBy === u && slug && pageSlug(x.name) === slug && !used.has(x.id));
      if (!page) page = { v: 2, id: await freePageId(env, 'artist', p.name), type: 'artist', name: String(p.name).trim(),
                          team: { [u]: 'owner' }, createdBy: u, createdAt: Date.now() };
      used.add(page.id);
      // The press kit was always the fuller copy; the entity only fills its gaps.
      for (const k of PAGE_KIT) {
        const v = p[k];
        if (v !== undefined && v !== null && v !== '' && !(Array.isArray(v) && !v.length)) page[k] = v;
      }
      await putPage(env, page);
      mine.set(page.id, page);
    }
  }

  // 3. labelStaff list → team of a label page
  const staff = Array.isArray(userData.labelStaff) ? userData.labelStaff : [];
  if (staff.length) {
    const name = userData.displayName || userData.username;
    const page = [...mine.values()].find(x => x.type === 'label' && x.createdBy === u)
      || { v: 2, id: await freePageId(env, 'label', name), type: 'label', name,
           team: { [u]: 'owner' }, createdBy: u, createdAt: Date.now() };
    const added = [];
    for (const s of staff) {
      const sn = String(s).toLowerCase();
      if (page.team[sn] || !await loadUser(env, sn)) continue;
      page.team[sn] = 'staff';
      added.push(sn);
    }
    await putPage(env, page);
    mine.set(page.id, page);
    // Staff already migrated need the new page added; the rest find it themselves.
    for (const sn of added) {
      const ids = await kvJson(env, 'userpages:' + sn, null);
      if (ids && !ids.includes(page.id)) await env.PROMOCAT_KV.put('userpages:' + sn, JSON.stringify([...ids, page.id]));
    }
  }

  // 4. Unanswered approval requests that only lived in a notification
  for (const n of await getNotifications(env, u)) {
    if (n.type !== 'entity_drop_request' || n.read || !n.trackData || !mine.has(n.entityId)) continue;
    try {
      let track = JSON.parse(n.trackData);
      if (typeof track === 'string') track = JSON.parse(track);
      const box = await kvJson(env, 'pageinbox:' + n.entityId, []);
      if (!box.some(s => s.id === track.id)) {
        box.unshift({ id: track.id, track, from: track.senderUsername, at: track.receivedAt, status: 'pending' });
        await env.PROMOCAT_KV.put('pageinbox:' + n.entityId, JSON.stringify(box));
      }
    } catch(e) { /* unreadable request — the track itself is still in their inbox */ }
  }

  const ids = [...mine.keys()];
  if (profiles.length || staff.length) await syncProfileSummary(env, u, [...mine.values()]);
  await env.PROMOCAT_KV.put('userpages:' + u, JSON.stringify(ids)); // last: marks the migration done
  return ids;
}

// Search results, connections and chat show a user's first artist name/photo from
// userData.profiles. Keep that as a small summary of the artist pages they own.
async function syncProfileSummary(env, username, pages) {
  const u = username.toLowerCase();
  if (!pages) {
    pages = [];
    for (const id of await ensureUserPages(env, u)) { const p = await loadPage(env, id); if (p) pages.push(p); }
  }
  const userData = await loadUser(env, u);
  if (!userData) return;
  userData.profiles = pages.filter(p => p.type === 'artist' && p.createdBy === u)
    .map(p => ({ pageId: p.id, name: p.name, tagline: p.tagline || '', photo: p.photo || '' }));
  delete userData.labelStaff;
  await saveUser(env, userData);
}

function cleanKit(body) {
  const out = {};
  const str = (v, n) => String(v ?? '').trim().slice(0, n);
  const img = v => { const s = str(v, 6e6); return /^(https?:\/\/[^\s"'<>`]+|data:image\/(jpeg|jpg|png|webp|gif);base64,[a-z0-9+\/=]+)$/i.test(s) ? s : ''; };
  for (const [k, n] of Object.entries(PAGE_TEXT)) if (body[k] !== undefined) out[k] = str(body[k], n);
  for (const k of ['photo', 'heroImage']) if (body[k] !== undefined) out[k] = img(body[k]);
  if (Array.isArray(body.gallery)) out.gallery = body.gallery.map(img).filter(Boolean).slice(0, 10);
  if (body.profilePhotoIdx !== undefined) out.profilePhotoIdx = Number.isInteger(body.profilePhotoIdx) ? body.profilePhotoIdx : -1;
  if (Array.isArray(body.links)) out.links = body.links.slice(0, 20)
    .map(l => ({ label: str(l?.label, 40), url: str(l?.url, 500) })).filter(l => l.label && /^https?:\/\/[^\s"'<>`]+$/i.test(l.url));
  if (body.contacts && typeof body.contacts === 'object') {
    out.contacts = {};
    for (const k of ['booking', 'mgmt', 'pub']) {
      const c = body.contacts[k] || {};
      out.contacts[k] = { name: str(c.name, 120), email: str(c.email, 200), phone: str(c.phone, 60) };
    }
  }
  return out;
}

function pageLimits(role) {
  if (role === 'admin') return { artist: Infinity, label: Infinity };
  if (role === 'pro')   return { artist: Infinity, label: 3 };
  if (role === 'label') return { artist: Infinity, label: 3 };
  if (role === 'plus')  return { artist: 2, label: 1 };
  return { artist: 1, label: 0 };
}

// "Kez", "Kez feat. Ana" and "Ana & Kez" are all by the Kez page
const artistParts = a => String(a || '').split(/\s*(?:,|&|\+|\/|;|\bx\b|\bfeat\.?|\bft\.?|\bfeaturing\b|\bwith\b|\bvs\.?)\s*/i).map(nameKey).filter(Boolean);
const byArtist = (artist, page) => artistParts(artist).includes(nameKey(page.name));
// Which of the sender's artist pages a track belongs to, from its artist name
async function artistPageFor(env, username, artist) {
  const me = username.toLowerCase();
  for (const id of await ensureUserPages(env, me)) {
    const p = await loadPage(env, id);
    if (p?.type === 'artist' && p.team[me] && byArtist(artist, p)) return p;
  }
  return null;
}
// ── The public page: thepromocat.com/@handle ──
// Anyone can see an artist's info and five 30-second snippets: the ones the artist pinned, then
// (unless they switched it off) previews from their own shared links, so nothing turns up here that
// wasn't already out there. Contacts, the team and everything else stay inside PromoCat.
const pinKey = (pageId, pinId) => 'pins/' + pageId + '/' + pinId + '.wav';
const _snipCache = new Map();
async function pageSnippets(env, page) {
  const hit = _snipCache.get(page.id);
  if (hit && Date.now() - hit.at < 60000) return hit.list;
  const out = [], team = Object.keys(page.team || {}), seen = new Set(), bl = (await blockedSet(env)).k;
  for (const p of (page.pins || []).slice(0, 5)) {
    seen.add(p.key);
    if (await env.PROMOCAT_R2.head(pinKey(page.id, p.id)).catch(() => null))
      if (!bl[pinKey(page.id, p.id)]) out.push({ r2: pinKey(page.id, p.id), title: p.title, artist: p.artist || page.name, len: 30, pinned: true });
  }
  if (page.snippetsAuto !== false && page.type === 'artist' && out.length < 5) {
    const links = [];
    for (const u of team) links.push(...await listReviews(env, 'sharelink:' + u + ':'));
    links.sort((a, b) => (b.metadata?.at || 0) - (a.metadata?.at || 0));
    for (const k of links) {
      if (out.length >= 5) break;
      const sh = await kvJson(env, 'share:' + k.name.split(':')[2], null);
      if (!sh || sh.off || sh.pass || (sh.expiresAt && Date.now() > sh.expiresAt)) continue;   // only links that are open to anyone
      for (const t of sh.tracks || []) {
        if (out.length >= 5) break;
        const key = audioKeyOf(t.url);
        if (!key || seen.has(key) || !team.includes(key.split('/')[0]) || !byArtist(t.artist, page)) continue;
        seen.add(key);
        const c = await env.PROMOCAT_R2.head(clipKey(key)).catch(() => null);
        if (c && !bl[key]) out.push({ r2: clipKey(key), title: t.title || 'Untitled', artist: t.artist || page.name, len: Number(c.customMetadata?.len) || 30, pinned: false });
      }
    }
  }
  _snipCache.set(page.id, { at: Date.now(), list: out });
  if (_snipCache.size > 500) _snipCache.clear();
  return out;
}
async function pageByHandle(env, handle) {
  const hk = handleKey(handle);
  if (!hk) return null;
  if (env.NAMES) { const id = holderPage((await names(env, { op: 'holder', key: 'h~' + hk })).id); return id ? loadPage(env, id) : null; }   // people have no public page
  return (await allPages(env)).map(upgradePage).find(p => handleKey(handleOf(p)) === hk) || null;   // tests without the name holder
}
function publicCard(p) {
  const str = v => typeof v === 'string' ? v : '';
  return { id: p.id, type: p.type, name: p.name, handle: handleOf(p), verified: !!p.verified,
    tagline: str(p.tagline), location: str(p.location), genre: str(p.genre), founded: str(p.founded), bio: str(p.bio),
    pressQuote: str(p.pressQuote), pressSource: str(p.pressSource),
    photo: dirPhoto(p.photo), heroImage: dirPhoto(p.heroImage), links: (p.links || []).filter(l => /^https?:\/\//i.test(l.url)).slice(0, 12) };
}
async function handlePublicPage(path, request, env, url, CORS) {
  const fail = (error, status = 404) => json({ error }, status, CORS);
  if (request.method !== 'GET') return fail('Not found');
  const [h = '', act = '', n = ''] = path.slice(3).split('/').map(x => { try { return decodeURIComponent(x); } catch(e) { return ''; } });
  if (tooMany(request, 'pub', act === 's' ? 240 : 300)) return fail('Slow down a little and try again.', 429);
  const page = upgradePage(await pageByHandle(env, h) || {});
  if (!page.id || page.publicPage === false || (await blockedSet(env)).p[page.id]) return fail('No such page');
  if (act === 's') {   // a snippet playing; checked every time, so unpinning or switching the page off stops it
    const e = Number(url.searchParams.get('e'));
    if (!/^[0-4]$/.test(n) || !(e > Date.now()) || !sameText(url.searchParams.get('t') || '', await audioHmac(env, 'p|' + page.id + '|' + n + '|' + e)))
      return fail('This address has expired. Open the page again.', 403);
    const sn = (await pageSnippets(env, page))[Number(n)];
    return sn ? serveR2(env, sn.r2, request, CORS) : fail('No such snippet');
  }
  if (act) return fail('Not found');
  const user = await getUser(request, env).catch(() => null), me = user?.username?.toLowerCase() || '';
  const viewer = { loggedIn: !!me, onTeam: !!(me && page.team[me]), connected: false };
  if (me && !viewer.onTeam) for (const u of Object.keys(page.team))
    if ((await kvJson(env, connectionKey(me, u), null))?.status === 'accepted') { viewer.connected = true; break; }
  const exp = passExp(), base = API_ORIGIN + '/p/' + encodeURIComponent(handleOf(page)) + '/s/';
  const snippets = await Promise.all((await pageSnippets(env, page)).map(async (x, i) =>
    ({ title: x.title, artist: x.artist, len: x.len, pinned: x.pinned, src: base + i + '?e=' + exp + '&t=' + await audioHmac(env, 'p|' + page.id + '|' + i + '|' + exp) })));
  return json({ ok: true, page: publicCard(page), snippets, viewer }, 200, CORS);
}

// Who can send a page promos: nobody (off), people it accepted (connections), or anyone, through review (open)
const PAGE_PROMOS = ['off', 'connections', 'open'];
const pagePromos = p => PAGE_PROMOS.includes(p?.promos) ? p.promos : 'connections';
// a page whose owner is gone (or never was): the only kind someone outside it can claim
async function pageOwnerless(env, page) {
  const owner = Object.keys(page.team || {}).find(n => page.team[n] === 'owner');
  return !owner || !await loadUser(env, owner);
}
const pageCard = p => ({ id: p.id, type: p.type, name: p.name, handle: handleOf(p), tagline: p.tagline || '', photo: p.photo || '', verified: !!p.verified, promos: pagePromos(p) });

async function areConnected(env, a, b) {
  return (await kvJson(env, connectionKey(a, b), null))?.status === 'accepted';
}

async function notifyPage(env, page, minRank, notif) {
  for (const [name, role] of Object.entries(page.team)) {
    if (PAGE_RANK[role] < minRank) continue;
    try { await addNotification(env, name, { pageId: page.id, ...notif }); } catch(e) {}
  }
}

async function setUserLabel(env, username, id, on) {
  const key = 'userlabels:' + username.toLowerCase();
  const ids = (await kvJson(env, key, [])).filter(x => x !== id);
  if (on) ids.push(id);
  await env.PROMOCAT_KV.put(key, JSON.stringify(ids));
}

// Following an artist or label page: news from it, nothing more. Two lists, so each side reads one key.
const FOLLOW_MAX = 5000, FOLLOWS_MAX = 1000, FOLLOW_NOTIFY = 300;
async function setFollow(env, username, pageId, on) {
  const u = username.toLowerCase(), fk = 'pagefollow:' + pageId, mk = 'follows:' + u;
  const fans = (await kvJson(env, fk, [])).filter(x => x !== u), mine = (await kvJson(env, mk, [])).filter(x => x !== pageId);
  if (on) { if (mine.length >= FOLLOWS_MAX) return 'You follow as many pages as you can'; if (fans.length >= FOLLOW_MAX) return 'This page can\'t take more followers right now'; fans.push(u); mine.push(pageId); }
  await env.PROMOCAT_KV.put(fk, JSON.stringify(fans));
  await env.PROMOCAT_KV.put(mk, JSON.stringify(mine));
  return null;
}
// Tell a page's followers some news; its own team hears about it some other way
async function tellFollowers(env, page, notif) {
  const team = new Set(Object.keys(page.team || {}));
  // one request can only reach so many accounts; past that, a queue will be needed
  for (const u of (await kvJson(env, 'pagefollow:' + page.id, [])).filter(x => !team.has(x)).slice(0, FOLLOW_NOTIFY))
    await addNotification(env, u, { pageId: page.id, title: page.name, ...notif }).catch(() => {});
}

// Team feedback. One key per person, so people rating at the same time can't overwrite each other.
async function putReview(env, pageId, promoId, username, review) {
  const fits = new TextEncoder().encode(JSON.stringify(review)).length < 950; // KV metadata limit is 1024 bytes
  await env.PROMOCAT_KV.put(`pagereview:${pageId}:${promoId}:${username.toLowerCase()}`, JSON.stringify(review),
    { metadata: fits ? review : { r: review.r, at: review.at, long: true } });
}
async function listReviews(env, prefix) {
  const keys = [];
  let cursor;
  do {
    const l = await env.PROMOCAT_KV.list({ prefix, cursor });
    keys.push(...l.keys);
    cursor = l.list_complete === false ? l.cursor : undefined;
  } while (cursor);
  return keys;
}
async function pageReviews(env, pageId) {
  const prefix = 'pagereview:' + pageId + ':', out = {};
  for (const k of await listReviews(env, prefix)) {
    const [promoId, ...who] = k.name.slice(prefix.length).split(':');
    const v = k.metadata && !k.metadata.long ? k.metadata : await kvJson(env, k.name, null);
    if (v) (out[promoId] = out[promoId] || []).push({ by: who.join(':'), rating: v.r || 0, feedback: v.f || '', at: v.at });
  }
  return out;
}
async function dropReviews(env, pageId, promoId) {
  for (const k of await listReviews(env, 'pagereview:' + pageId + ':' + (promoId ? promoId + ':' : ''))) await env.PROMOCAT_KV.delete(k.name);
}

// A track as it lands in an inbox
function dropTrack(user, b) {
  const permission = ['download', 'free'].includes(b.permission) ? b.permission : 'stream';
  const files = permission !== 'stream';
  return {
    id:             randomId(),
    url:            cleanUrl(b.url),
    title:          cleanText(b.title, 300),
    artist:         cleanText(b.artist, 300) || user.username,
    album:          cleanText(b.album, 300),
    year:           cleanText(b.year, 20),
    bpm:            Number(b.bpm) || '',
    genre:          cleanText(b.genre, 100),
    artUrl:         cleanArt(b.artUrl),
    note:           cleanText(b.note, 2000),
    permission,
    downloadable:   !!b.downloadable,
    wavLink:        files ? cleanUrl(b.wavLink) : '',
    mp3Link:        files ? cleanUrl(b.mp3Link) : '',
    senderUsername: user.username,
    senderPhoto:    user.preferences?.userProfile?.photo || '',
    senderDisplay:  user.displayName || user.username,
    source:         'follower',
    receivedAt:     Date.now(),
    rating:         null,
    feedback:       '',
  };
}

async function logSent(env, username, entry) {
  const u = await loadUser(env, username);
  if (!u) return;
  u.sentTracks = [{ ...entry, sentAt: Date.now(), rating: null, feedback: '' }, ...(Array.isArray(u.sentTracks) ? u.sentTracks : [])].slice(0, 200);
  await saveUser(env, u);
}

async function removePage(env, page) {
  for (const u of await kvJson(env, 'pagefollow:' + page.id, [])) {
    const mk = 'follows:' + u; await env.PROMOCAT_KV.put(mk, JSON.stringify((await kvJson(env, mk, [])).filter(x => x !== page.id)));
  }
  await env.PROMOCAT_KV.delete('pagefollow:' + page.id);
  for (const name of Object.keys(page.senders || {})) await setUserLabel(env, name, page.id, false);
  await dropReviews(env, page.id);
  for (const name of Object.keys(page.team)) {
    const ids = await kvJson(env, 'userpages:' + name, null);
    if (ids) await env.PROMOCAT_KV.put('userpages:' + name, JSON.stringify(ids.filter(x => x !== page.id)));
  }
  for (const l of [...(page.roster || []), ...(page.labels || [])]) {
    const other = await loadPage(env, l.id);
    if (!other) continue;
    for (const k of ['roster', 'labels']) if (other[k]) other[k] = other[k].filter(x => x.id !== page.id);
    await putPage(env, other);
  }
  for (const k of ['entity:', 'pageinbox:', 'backup:entity:']) await env.PROMOCAT_KV.delete(k + page.id);
  await names(env, { op: 'release', key: nameKey(page.name), id: page.id });
  for (const p of page.pins || []) await env.PROMOCAT_R2.delete(pinKey(page.id, p.id)).catch(() => {});
  await releaseHandle(env, page);
  await dirDel(env, page.type === 'label' ? 'l' : 'a', page.id);
  for (const k of await listReviews(env, 'claim:' + page.id + ':')) await env.PROMOCAT_KV.delete(k.name);
}

// Account deletion: hand owned pages to another admin, or delete them.
async function releaseUserPages(env, username) {
  const u = username.toLowerCase();
  for (const id of await ensureUserPages(env, u)) {
    const page = await loadPage(env, id);
    if (!page) continue;
    const wasOwner = page.team[u] === 'owner';
    const heir = Object.keys(page.team).find(n => page.team[n] === 'admin');
    if (wasOwner && !heir) { await removePage(env, page); continue; }
    delete page.team[u];
    if (wasOwner) { page.team[heir] = 'owner'; page.createdBy = heir; }
    await putPage(env, page);
  }
  for (const id of await kvJson(env, 'userlabels:' + u, [])) {
    const page = await loadPage(env, id);
    if (page?.senders?.[u]) { delete page.senders[u]; await putPage(env, page); }
  }
  for (const k of ['userpages:', 'userlabels:', 'backup:profiles:']) await env.PROMOCAT_KV.delete(k + u);
}

async function handlePages(path, request, env, url, CORS) {
  const ok   = (data = {}) => json({ ok: true, ...data }, 200, CORS);
  const fail = (error, status = 400) => json({ error }, status, CORS);
  const user = await getUser(request, env);
  if (!user) return fail('Unauthorised', 401);
  const me     = user.username.toLowerCase();
  const method = request.method;
  const parts  = path.split('/').slice(2).map(decodeURIComponent); // after /pages
  const body   = method === 'POST' || method === 'PUT' ? await request.json().catch(() => ({})) : {};

  // GET /pages — pages I'm on the team of
  if (!parts.length && method === 'GET') {
    const pages = [];
    for (const id of await ensureUserPages(env, me)) {
      const p = await loadPage(env, id);
      if (!p || !p.team[me]) continue;
      const box = await kvJson(env, 'pageinbox:' + id, []);
      const { senders = {}, _dir, ...rest } = p;
      pages.push({ ...rest, verified: !!p.verified, myRole: p.team[me], pending: box.filter(s => s.status === 'pending').length,
                   requests: Object.values(senders).filter(x => x.status === 'pending').length });
    }
    return ok({ pages });
  }

  // POST /pages — create
  if (!parts.length && method === 'POST') {
    const name = String(body.name || '').trim().slice(0, 80);
    if (body.type !== 'artist' && body.type !== 'label') return fail('type must be artist or label');
    if (!name) return fail('Name required');
    const role = (await loadUser(env, me))?.role || 'user';
    let owned = 0;
    for (const id of await ensureUserPages(env, me)) {
      const p = await loadPage(env, id);
      if (p && p.createdBy === me && p.type === body.type) owned++;
    }
    const limit = pageLimits(role)[body.type];
    if (!limit) return fail('Label pages need a Plus or Pro plan', 403);
    if (owned >= limit) return fail(`Your plan allows ${limit} ${body.type} page${limit > 1 ? 's' : ''}`, 403);
    const page = { v: 2, id: await freePageId(env, body.type, name), type: body.type, name,
                   team: { [me]: 'owner' }, createdBy: me, createdAt: Date.now(), ...cleanKit(body) };
    const got = await claimPageName(env, page, name, { suffix: body.suffix, auto: !!body.auto });
    if (got.taken) return json({ error: `"${got.name}" is already taken on PromoCat`, taken: true, suggestion: got.suggestion }, 409, CORS);
    if (got.error) return fail(got.error);
    page.name = got.name;
    const hg = await claimHandle(env, page, body.handle || defaultHandle(page), { auto: !body.handle });
    if (hg.taken) { await names(env, { op: 'release', key: got.key, id: page.id }); return json({ error: `@${hg.handle} is taken`, handleTaken: true, suggestion: hg.suggestion }, 409, CORS); }
    if (hg.error) { await names(env, { op: 'release', key: got.key, id: page.id }); return fail(hg.error); }
    page.handle = hg.handle;
    await putPage(env, page);
    await setUserPage(env, me, page.id, true);
    if (page.type === 'artist') await syncProfileSummary(env, me);
    return ok({ page: { ...page, myRole: 'owner', pending: 0 } });
  }

  // GET /pages/following — the artist and label pages I follow
  if (parts[0] === 'following' && method === 'GET') {
    const pages = [], gone = [];
    for (const id of await kvJson(env, 'follows:' + me, [])) { const p = await loadPage(env, id); if (p) pages.push(pageCard(p)); else gone.push(id); }
    if (gone.length) await env.PROMOCAT_KV.put('follows:' + me, JSON.stringify((await kvJson(env, 'follows:' + me, [])).filter(x => !gone.includes(x))));
    return ok({ pages });
  }

  // GET /pages/connected — pages I'm connected with, or have asked to connect with
  if (parts[0] === 'connected' && method === 'GET') {
    const labels = [];
    for (const id of await kvJson(env, 'userlabels:' + me, [])) {
      const p = await loadPage(env, id), s = p?.senders?.[me];
      if (s) labels.push({ ...pageCard(p), status: s.status });
    }
    return ok({ labels });
  }

  // GET /pages/handle?h=&page= — is this @ free (for that page, if it's being edited)?
  if (parts[0] === 'handle' && method === 'GET') {
    const h = cleanHandle(url.searchParams.get('h')), hk = handleKey(h), pid = url.searchParams.get('page') || '';
    if (h.replace(/_/g, '').length < 2) return ok({ handle: h, free: false, why: 'short' });
    if (RESERVED_NAMES.has(hk)) return ok({ handle: h, free: false });
    const had = env.NAMES ? (await names(env, { op: 'holder', key: 'h~' + hk })).id : null;
    const free = !had || (pid && (had === pid || had.endsWith('|' + pid))) || had === 'u:' + me;
    return ok({ handle: h, free, suggestion: free ? null : h.slice(0, 27) + ((await names(env, { op: 'next', key: 'h~' + hk })).n || 2) });
  }

  // GET /pages/search?q=&type= — artist pages for label rosters, or labels to connect with
  if (parts[0] === 'search' && method === 'GET') {
    const q = (url.searchParams.get('q') || '').trim();
    const type = url.searchParams.get('type') === 'label' ? 'label' : 'artist';
    if (q.length < 2) return ok({ pages: [] });
    const pages = [];
    for (const e of dirSearch(await dirLive(env), q, [type === 'label' ? 'l' : 'a'], me).slice(0, 12)) {
      const p = await loadPage(env, e.id);
      if (p) pages.push({ ...pageCard(p), owner: p.createdBy, connection: p.senders?.[me]?.status || null, mine: !!p.team[me] });
    }
    return ok({ pages });
  }

  // GET /pages/of/:username — pages whose promos this user can approve
  if (parts[0] === 'of' && method === 'GET') {
    const pages = [];
    for (const id of await ensureUserPages(env, parts[1] || '')) {
      const p = await loadPage(env, id);
      if (p && pageRank(p, parts[1]) >= PAGE_RANK.manager) pages.push(pageCard(p));
    }
    return ok({ pages });
  }

  const page = await loadPage(env, parts[0]);
  if (!page) return fail('Page not found', 404);
  const rank = pageRank(page, me);
  const need = role => rank >= PAGE_RANK[role] ? null : fail(`Only a page ${role}${role === 'owner' ? '' : ' or above'} can do that`, 403);
  const [, sub, subId] = parts;

  if (!sub && method === 'GET') {
    const linked = [];
    for (const l of (page.type === 'label' ? page.roster : page.labels) || []) {
      if (l.status !== 'active' && rank < PAGE_RANK.admin) continue;
      const other = await loadPage(env, l.id);
      if (other) linked.push({ ...pageCard(other), status: l.status });
    }
    const { team, roster, labels, senders = {}, autoSend, _dir, ...kit } = page;
    const takenDown = !!(await blockedSet(env)).p[page.id];
    if (takenDown && !rank && user.role !== 'admin') return fail('This page was taken down after a report.', 451);
    if (takenDown) kit.takenDown = true;
    const claim = await kvJson(env, 'claim:' + page.id + ':' + me, null), fans = await kvJson(env, 'pagefollow:' + page.id, []), ownerless = !rank && await pageOwnerless(env, page);
    return ok({ page: { ...kit, handle: handleOf(page), publicPage: page.publicPage !== false, snippetsAuto: page.snippetsAuto !== false, verified: !!page.verified, myClaim: claim ? { status: claim.status, code: claim.code } : null, myRole: team[me] || null, linked, connection: senders[me]?.status || null, promos: pagePromos(page), following: fans.includes(me), followers: fans.length, ownerless,
                        ...(rank ? { team, autoSend: !!autoSend } : {}), ...(rank >= PAGE_RANK.manager ? { senders } : {}) } });
  }

  if (!sub && method === 'PUT') {
    const no = need('manager'); if (no) return no;
    const wanted = body.name !== undefined ? String(body.name).trim().replace(/\s+/g, ' ').slice(0, 80) : '';
    if ((wanted && nameKey(wanted) !== nameKey(page.name)) || body.suffix) {
      if (page.verified && user.role !== 'admin') return fail('This page is verified, so its name is locked. Ask PromoCat to change it.', 403);
      const got = await claimPageName(env, page, wanted || page.name, { suffix: body.suffix, auto: !!body.auto });
      if (got.taken) return json({ error: `"${got.name}" is already taken on PromoCat`, taken: true, suggestion: got.suggestion }, 409, CORS);
      if (got.error) return fail(got.error);
      await names(env, { op: 'release', key: nameKey(page.name), id: page.id });
      page.name = got.name;
    } else if (wanted) page.name = wanted;   // only the capitals or spacing changed: still the same name
    if (body.handle !== undefined && cleanHandle(body.handle) !== handleOf(page)) {
      if (page.verified && user.role !== 'admin') return fail('This page is verified, so its @ is locked. Ask PromoCat to change it.', 403);
      if (!page.handle) page.handle = defaultHandle(page);
      const hg = await claimHandle(env, page, body.handle);
      if (hg.taken) return json({ error: `@${hg.handle} is taken`, handleTaken: true, suggestion: hg.suggestion }, 409, CORS);
      if (hg.error) return fail(hg.error);
      page.handle = hg.handle;
    }
    Object.assign(page, cleanKit(body));
    await putPage(env, page);
    if (page.type === 'artist') await syncProfileSummary(env, page.createdBy);
    return ok({ page: { ...page, myRole: page.team[me] } });
  }

  if (!sub && method === 'DELETE') {
    const no = need('owner'); if (no) return no;
    await removePage(env, page);
    if (page.type === 'artist') await syncProfileSummary(env, me);
    return ok();
  }

  // GET /pages/:id/shared — which tracks in my inbox this artist's team sent me (ids only: the app has them)
  if (sub === 'shared' && method === 'GET') {
    const u = await loadUser(env, me), ids = [];
    for (const t of u?.inbox || []) {
      const from = String(t.senderUsername || '').toLowerCase();
      if (t.artistPage === page.id || (!t.artistPage && page.team[from] && byArtist(t.artist, page))) ids.push(t.id);
    }
    return ok({ ids });
  }

  // POST /pages/:id/claim { note, proof, cancel } — this is me / us: verify the page (and give it to me if it isn't mine)
  // The request carries a code to put on an account only the real artist or label controls (an Instagram
  // bio, SoundCloud, Bandcamp, their website); PromoCat checks it there before approving.
  if (sub === 'claim' && method === 'POST') {
    const key = 'claim:' + page.id + ':' + me, had = await kvJson(env, key, null);
    if (body.cancel) { await env.PROMOCAT_KV.delete(key); return ok({ claim: null }); }
    if (page.verified && page.team[me] === 'owner') return fail('This page is already verified');
    // people make their own pages; only a page left with no owner can be claimed by someone outside it
    if (!page.team[me] && !body.cancel && !await pageOwnerless(env, page)) return fail('This page already belongs to someone. If it’s pretending to be you, report it.', 409);
    const code = had?.code || 'promocat-' + randomId().slice(0, 6);
    const proof = String(body.proof || '').trim().slice(0, 500), note = String(body.note || '').trim().slice(0, 1000);
    if (!body.draft && !/^https?:\/\/\S+/i.test(proof)) return fail('Add the link where you put the code');
    const claim = { pageId: page.id, name: page.name, type: page.type, user: me, owner: page.createdBy, onTeam: page.team[me] || null,
                    code, proof, note, at: had?.at || Date.now(), status: body.draft ? 'draft' : 'pending' };
    await env.PROMOCAT_KV.put(key, JSON.stringify(claim));
    if (!body.draft && had?.status !== 'pending')
      await addNotification(env, 'johnadmin', { type: 'page_claim', from: user.username, title: page.name, action: 'admin',
        message: `@${user.username} asked to ${page.team[me] === 'owner' ? 'verify' : 'claim'} ${page.name}` });
    return ok({ claim: { status: claim.status, code } });
  }

  // POST /pages/:id/follow { on } — follow a page for its news, or stop
  if (sub === 'follow' && method === 'POST') {
    if (body.on !== false && (await blockedSet(env)).p[page.id]) return fail('This page was taken down', 451);
    const err = await setFollow(env, me, page.id, body.on !== false);
    if (err) return fail(err, 409);
    return ok({ following: body.on !== false, followers: (await kvJson(env, 'pagefollow:' + page.id, [])).length });
  }

  // POST /pages/:id/connect { action: 'request'|'cancel', note } — a sender's side of a page connection
  if (sub === 'connect' && method === 'POST') {
    const takes = pagePromos(page);
    if (body.action === 'request' && takes === 'off') return fail(`${page.name} isn't taking promos right now`, 403);
    page.senders = page.senders || {};
    const had = page.senders[me];
    if (body.action === 'request') {
      if (rank) return fail('You\'re already on this page\'s team', 409);
      if (had) return ok({ connection: had.status });
      // an open page needs no answer: anyone can send, and every promo is reviewed
      page.senders[me] = { status: takes === 'open' ? 'accepted' : 'pending', at: Date.now(), note: String(body.note || '').trim().slice(0, 200) };
    } else if (body.action === 'cancel') {
      delete page.senders[me];
    } else return fail('action must be request or cancel');
    await putPage(env, page);
    await setUserLabel(env, me, page.id, body.action === 'request');
    if (body.action === 'request' && page.senders[me].status === 'pending') await notifyPage(env, page, PAGE_RANK.manager, { type: 'page_connect', from: user.username,
      title: page.name, message: `@${user.username} wants to connect with ${page.name}` });
    return ok({ connection: page.senders[me]?.status || null });
  }

  // POST /pages/:id/senders { username, action: 'accept'|'remove'|'trust'|'untrust' } — the label's side
  if (sub === 'senders' && method === 'POST') {
    const no = need('manager'); if (no) return no;
    const who = String(body.username || '').toLowerCase().trim();
    page.senders = page.senders || {};
    const was = page.senders[who];
    if (body.action === 'remove') {
      if (!was) return fail('Not connected', 404);
      delete page.senders[who];
    } else if (body.action === 'accept' || body.action === 'untrust') {
      if (!was) return fail('That request was withdrawn', 404);
      page.senders[who] = { ...was, status: 'accepted', trusted: body.action === 'accept' && !!was.trusted };
    } else if (body.action === 'trust') {
      // Also works for someone who sent a promo through a manager and never connected with the label
      if (!was && !(await kvJson(env, 'pageinbox:' + page.id, [])).some(s => s.from.toLowerCase() === who)) return fail('Not connected', 404);
      if (!await loadUser(env, who)) return fail('User not found', 404);
      page.senders[who] = { at: Date.now(), ...was, status: 'accepted', trusted: true };
    } else return fail('action must be accept, remove, trust or untrust');
    await putPage(env, page);
    await setUserLabel(env, who, page.id, body.action !== 'remove');
    if (was?.status === 'pending' && body.action !== 'remove') await addNotification(env, who, { type: 'page_connected', pageId: page.id,
      from: user.username, title: page.name, message: `${page.name} accepted your connection. You can send it promos now.` });
    return ok({ senders: page.senders });
  }

  // POST /pages/:id/settings { autoSend, promos } — skip approval for everyone; who can send promos
  if (sub === 'settings' && method === 'POST') {
    const no = need('admin'); if (no) return no;
    if ('autoSend' in body) page.autoSend = !!body.autoSend;
    if ('promos' in body) { if (!PAGE_PROMOS.includes(body.promos)) return fail('promos must be off, connections or open'); page.promos = body.promos; }
    await putPage(env, page);
    return ok({ autoSend: !!page.autoSend, promos: pagePromos(page) });
  }

  // POST /pages/:id/public { publicPage, snippetsAuto, pins: [{ id?, url, title, artist, start }] }
  // The public page at thepromocat.com/@handle and the (up to) five 30-second snippets on it.
  // A pin is one of the team's own tracks; its app cuts the 30 seconds and sends them to /pin-clip.
  if (sub === 'public' && method === 'POST') {
    const no = need('manager'); if (no) return no;
    if (body.publicPage !== undefined) page.publicPage = !!body.publicPage;
    if (body.snippetsAuto !== undefined) page.snippetsAuto = !!body.snippetsAuto;
    if (Array.isArray(body.pins)) {
      if (body.pins.length > 5) return fail('Up to 5 snippets');
      const had = new Map((page.pins || []).map(p => [p.id, p])), pins = [];
      for (const p of body.pins) {
        const key = audioKeyOf(p?.url) || had.get(p?.id)?.key;
        if (!key || !page.team[key.split('/')[0]] || !await env.PROMOCAT_KV.get('file:' + key)) return fail('A snippet has to come from a track someone on the team uploaded');
        const old = had.get(p.id);
        pins.push({ id: old ? old.id : randomId().slice(0, 10), key, title: cleanText(p.title, 200) || old?.title || 'Untitled',
                    artist: cleanText(p.artist, 200) || old?.artist || page.name, start: Math.max(0, Math.min(36000, Number(p.start) || 0)) });
        if (old && old.start !== pins[pins.length - 1].start) await env.PROMOCAT_R2.delete(pinKey(page.id, old.id)).catch(() => {});   // a new start: a new cut
      }
      for (const [id] of had) if (!pins.some(p => p.id === id)) await env.PROMOCAT_R2.delete(pinKey(page.id, id)).catch(() => {});
      page.pins = pins;
      var fresh = pins.filter(p => !had.has(p.id));
    }
    await putPage(env, page);
    _snipCache.delete(page.id);
    if (fresh?.length && page.publicPage !== false) await tellFollowers(env, page, { type: 'page_news', from: user.username,
      message: `${page.name} added ${fresh.length === 1 ? '“' + clipText(fresh[0].title, 80) + '”' : fresh.length + ' new tracks'} to its page` });
    const have = await Promise.all((page.pins || []).map(p => env.PROMOCAT_R2.head(pinKey(page.id, p.id)).catch(() => null)));
    return ok({ publicPage: page.publicPage !== false, snippetsAuto: page.snippetsAuto !== false, handle: handleOf(page),
                pins: (page.pins || []).map((p, i) => ({ id: p.id, url: 'r2://' + p.key, title: p.title, artist: p.artist, start: p.start, ready: !!have[i] })) });
  }
  // GET /pages/:id/public — the same, for the page's own team
  if (sub === 'public' && method === 'GET') {
    const no = need('manager'); if (no) return no;
    const have = await Promise.all((page.pins || []).map(p => env.PROMOCAT_R2.head(pinKey(page.id, p.id)).catch(() => null)));
    return ok({ publicPage: page.publicPage !== false, snippetsAuto: page.snippetsAuto !== false, handle: handleOf(page),
                pins: (page.pins || []).map((p, i) => ({ id: p.id, url: 'r2://' + p.key, title: p.title, artist: p.artist, start: p.start, ready: !!have[i] })),
                snippets: (await pageSnippets(env, page)).map(x => ({ title: x.title, artist: x.artist, pinned: x.pinned })) });
  }

  // POST /pages/:id/submit { url, title, ... } — send a promo straight to an artist or label page
  if (sub === 'submit' && method === 'POST') {
    const takes = pagePromos(page);
    if (!rank && takes === 'off') return fail(`${page.name} isn't taking promos right now`, 403);
    if (!rank && takes !== 'open' && page.senders?.[me]?.status !== 'accepted') return fail(`Connect with ${page.name} first`, 403);
    if (!cleanUrl(body.url) || !cleanText(body.title, 300).trim()) return fail('url and title required');
    const track  = dropTrack(user, body);
    const status = await submitToPage(env, page, track);
    if (!status) return json({ ok: false, duplicate: true, error: `You already sent "${track.title}" to ${page.name}` }, 409, CORS);
    await logSent(env, me, { id: track.id, to: '', toDisplay: page.name, pageId: page.id, status, title: track.title, artist: track.artist, permission: track.permission });
    return ok({ trackId: track.id, status });
  }

  // POST /pages/:id/team { username, role } | { username, remove:true }
  if (sub === 'team' && method === 'POST') {
    const who = String(body.username || '').toLowerCase().trim().replace(/^@/, '');
    if (!who) return fail('username required');
    if (!(body.remove && who === me)) { const no = need('admin'); if (no) return no; } // anyone may leave
    if (body.role === 'owner') {   // hand the page over; the old owner stays on as an admin
      if (page.team[me] !== 'owner' && user.role !== 'admin') return fail('Only the page owner can hand it over', 403);
      if (!page.team[who] || page.team[who] === 'owner') return fail('Add them to the team first', 400);
      const was = page.createdBy;
      page.team[was] = 'admin'; page.team[who] = 'owner'; page.createdBy = who;
      await putPage(env, page);
      if (page.type === 'artist') { await syncProfileSummary(env, was); await syncProfileSummary(env, who); }
      await addNotification(env, who, { type: 'page_team', pageId: page.id, from: user.username, title: page.name, message: `@${user.username} made you the owner of ${page.name}` });
      return ok({ team: page.team });
    }
    if (page.team[who] === 'owner') return fail('The page owner can\'t be changed or removed. They can hand the page over first.', 403);
    if (body.remove) {
      if (!page.team[who]) return fail('Not on this team', 404);
      delete page.team[who];
      await putPage(env, page);
      await setUserPage(env, who, page.id, false);
      return ok({ team: page.team });
    }
    if (!['admin', 'manager', 'staff'].includes(body.role)) return fail('role must be admin, manager or staff');
    const isNew = !page.team[who];
    if (isNew) {
      if (!await loadUser(env, who)) return fail('User not found: ' + who, 404);
      if (!await areConnected(env, me, who)) return fail(`Connect with @${who} first, then add them to the team`, 403);
    }
    page.team[who] = body.role;
    await putPage(env, page);
    if (isNew) {
      await setUserPage(env, who, page.id, true);
      await addNotification(env, who, { type: 'page_team', pageId: page.id, from: user.username, title: page.name,
        message: `@${user.username} added you to ${page.name} as ${body.role}` });
    }
    return ok({ team: page.team });
  }

  // POST /pages/:id/roster { id: otherPageId, action: 'invite'|'accept'|'remove' }
  // Labels invite; the artist's admins accept; either side can end it.
  if (sub === 'roster' && method === 'POST') {
    const other = await loadPage(env, body.id);
    if (!other || other.type === page.type) return fail('Page not found', 404);
    const no = need('admin'); if (no) return no;
    const label = page.type === 'label' ? page : other, artist = page.type === 'label' ? other : page;
    label.roster  = label.roster  || [];
    artist.labels = artist.labels || [];
    const entry = label.roster.find(x => x.id === artist.id);
    const set = status => {
      label.roster  = label.roster.filter(x => x.id !== artist.id);
      artist.labels = artist.labels.filter(x => x.id !== label.id);
      if (status) { label.roster.push({ id: artist.id, status }); artist.labels.push({ id: label.id, status }); }
    };
    let status = null;
    if (body.action === 'invite') {
      if (page !== label) return fail('Only a label can invite', 403);
      if (entry) return fail('Already on the roster or invited', 409);
      status = pageRank(artist, me) >= PAGE_RANK.admin ? 'active' : 'invited';
      set(status);
      if (status === 'invited') await notifyPage(env, artist, PAGE_RANK.admin, { type: 'page_roster_invite', from: user.username,
        title: label.name, message: `${label.name} wants to add ${artist.name} to its roster` });
    } else if (body.action === 'accept') {
      if (page !== artist || entry?.status !== 'invited') return fail('No invitation to accept', 409);
      set(status = 'active');
      await notifyPage(env, label, PAGE_RANK.admin, { type: 'page_roster', from: user.username,
        title: label.name, message: `${artist.name} joined the ${label.name} roster` });
    } else if (body.action === 'remove') {
      set(null);
    } else return fail('action must be invite, accept or remove');
    await putPage(env, label);
    await putPage(env, artist);
    return ok({ status });
  }

  if (sub === 'inbox') {
    const no = need(method === 'GET' ? 'staff' : 'manager'); if (no) return no;
    const box = await kvJson(env, 'pageinbox:' + page.id, []);
    if (method === 'GET') {
      if (rank >= PAGE_RANK.manager) {
        const reviews = await pageReviews(env, page.id);
        for (const s of box) s.reviews = reviews[s.id] || [];
      }
      return ok({ items: box });
    }

    // POST /pages/:id/inbox/:submissionId { action: 'approve'|'decline', to: [usernames], note } | { action: 'reply', note }
    const item = box.find(s => s.id === subId), note = String(body.note || '').trim().slice(0, 500);
    if (!item) return fail('Promo not found', 404);
    const saveBox = () => env.PROMOCAT_KV.put('pageinbox:' + page.id, JSON.stringify(box));

    if (body.action === 'reply') {
      if (!note) return fail('Write a reply first');
      item.reply = note;
      await saveBox();
      await tellSender(env, page, item, user.username, { type: 'page_promo_reply', message: `${page.name} replied about "${item.track.title}": ${note}` });
      return ok({ item });
    }

    if (item.status !== 'pending') return fail(`Already ${item.status === 'approved' ? 'shared' : 'declined'}${item.by ? ' by @' + item.by : ''}`, 409);
    if (body.action !== 'approve' && body.action !== 'decline') return fail('action must be approve, decline or reply');
    let to = [];
    if (body.action === 'approve') {
      const team = Object.keys(page.team), from = item.from.toLowerCase();
      to = (Array.isArray(body.to) ? team.filter(n => body.to.map(x => String(x).toLowerCase()).includes(n)) : team).filter(n => n !== from);
      if (!to.length) return fail('Choose at least one person to share it with');
      item.to = to;
    }
    item.status = body.action === 'approve' ? 'approved' : 'declined';
    item.by = user.username; item.decidedAt = Date.now(); item.reply = note;
    await saveBox(); // before delivery: no double approval
    const sent = await deliverPromo(env, page, item, to, me);
    await tellSender(env, page, item, user.username, { type: 'page_promo_' + item.status,
      message: (item.status === 'approved' ? `${page.name} shared "${item.track.title}" with its team` : `${page.name} declined "${item.track.title}"`) + (note ? `: ${note}` : '') });
    return ok({ item, sent });
  }

  return fail('Not found', 404);
}

// Put an approved promo in team members' own inboxes. Returns how many got it.
async function deliverPromo(env, page, item, names, quiet) {
  const got = await Promise.all(names.map(async name => {
    try {
      const member = await loadUser(env, name);
      if (!member) return 0;
      member.inbox = Array.isArray(member.inbox) ? member.inbox : [];
      if (member.inbox.some(t => t.id === item.id)) return 0;
      member.inbox.push({ ...item.track, viaPage: page.id, viaPageName: page.name, viaPageType: page.type, receivedAt: Date.now(), rating: null, feedback: '' });
      await saveUser(env, member);
      await grantHear(env, name, item.track.url);
      if (name !== quiet) await addNotification(env, name, { type: 'track_drop', from: item.from, trackId: item.id,
        title: page.name, message: `New promo for ${page.name}: "${item.track.title}"` });
      return 1;
    } catch(e) { return 0; } // one bad account shouldn't stop the rest
  }));
  return got.reduce((a, b) => a + b, 0);
}

// Update the sender's sent list and notify them
async function tellSender(env, page, item, by, notif) {
  const sender = await loadUser(env, item.from);
  if (!sender) return;
  const entry = sender.sentTracks?.find(t => t.id === item.id);
  if (entry) { entry.status = item.status; if (item.reply) entry.feedback = item.reply; await saveUser(env, sender); }
  await addNotification(env, item.from, { from: by, title: page.name, ...notif });
}

// Put a submitted promo in a page's shared inbox. Waits for approval, unless the
// page skips it or trusts the sender. Returns the status, or null for a repeat.
async function submitToPage(env, page, track) {
  const box  = await kvJson(env, 'pageinbox:' + page.id, []);
  const norm = s => (s || '').toLowerCase().replace(/[^a-z0-9]/g, '');
  const from = track.senderUsername.toLowerCase();
  if (box.some(s => s.from.toLowerCase() === from
      && (s.track.url === track.url || (norm(track.title) && norm(s.track.title) === norm(track.title) && norm(s.track.artist) === norm(track.artist))))) return null;
  const sender = page.senders?.[from], team = Object.keys(page.team).filter(n => n !== from);
  const solo = page.type === 'artist' && Object.keys(page.team).length === 1;   // the artist alone: nobody else to review it
  const auto = team.length > 0 && (solo || page.autoSend || (sender?.status === 'accepted' && sender.trusted) || pageRank(page, from) >= PAGE_RANK.manager);
  const item = { id: track.id, track, from: track.senderUsername, at: track.receivedAt, status: auto ? 'approved' : 'pending', ...(auto ? { auto: true, to: team, decidedAt: Date.now() } : {}) };
  box.unshift(item);
  const gone = [];
  while (box.length > PAGE_INBOX_MAX) {
    const done = box.findLastIndex(s => s.status !== 'pending');
    gone.push(...box.splice(done < 0 ? box.length - 1 : done, 1));
  }
  await env.PROMOCAT_KV.put('pageinbox:' + page.id, JSON.stringify(box));
  for (const s of gone) await dropReviews(env, page.id, s.id);
  if (auto) await deliverPromo(env, page, item, team);
  else await notifyPage(env, page, PAGE_RANK.manager, { type: 'page_promo', from: track.senderUsername, title: page.name,
    message: `@${track.senderUsername} sent "${track.title}" to ${page.name} for approval` });
  return item.status;
}

// Notification helpers
async function getNotifications(env, username) {
  const raw = await env.PROMOCAT_KV.get('notif:' + username.toLowerCase());
  return raw ? JSON.parse(raw) : [];
}

async function addNotification(env, username, notif) {
  const notifs = await getNotifications(env, username);
  const now = Date.now();
  notifs.unshift({
    id:        randomId(),
    ...notif,
    at:        now,
    createdAt: now,
    read:      false,
  });
  const trimmed = notifs.slice(0, 100);
  await env.PROMOCAT_KV.put('notif:' + username.toLowerCase(), JSON.stringify(trimmed));

  // Send push notification if user has a subscription
  try {
    const announce = notif.type === 'announcement';
    await sendPushNotification(env, username, {
      title: announce && notif.title || 'PromoCat',
      body:  notif.message || notif.body || 'You have a new notification',
      icon:  '/icons/icon-192.png',
      badge: '/icons/badge-96.png',
      tag:   announce ? 'announce-' + (notif.batch || now) : notif.type || 'promocat-notif',   // one announcement doesn't replace another
      ...(notif.url ? { url: notif.url } : {}),
    });
  } catch(e) { /* push failure should never break notification saving */ }
}

// Who a mass message goes to: username → the page it's about (for reminders to claim one)
async function massAudience(env, audience, me) {
  const out = new Map();
  if (audience === 'all') {
    for (const k of await listReviews(env, 'user:')) { const u = k.name.slice(5); if (u !== me) out.set(u, ''); }
    return out;
  }
  for (const p of (await allPages(env)).map(upgradePage).sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0))) {
    if (audience === 'unverified') {
      if (p.verified) continue;
      const owner = Object.keys(p.team || {}).find(u => p.team[u] === 'owner') || String(p.createdBy || '').toLowerCase();
      if (owner && owner !== me && !out.has(owner)) out.set(owner, p.id);
    } else for (const u of Object.keys(p.team || {})) if (u !== me && !out.has(u)) out.set(u, p.id);
  }
  return out;
}

// ── Reports of illegal or stolen material ──
// Anyone can report a track, a shared link or a public page. PromoCat (an admin) reviews each one.
// A takedown blocks the thing, reversibly: it stops playing and showing for everyone, and its owner is told why.
// KV: flag:<time>:<id> = the report;  blocked = { k: { trackKey: flagId }, l: { linkSlug: flagId }, p: { pageId: flagId } }
const FLAG_REASONS = { stolen: 'stolen or shared without permission', illegal: 'illegal', abuse: 'abusive or harassing', spam: 'spam', fake: 'pretending to be someone else', other: 'other' };
let _blocked = null;
async function flagTarget(env, user, b) {
  const kind = String(b.kind || ''), target = String(b.target || '').slice(0, 200);
  if (kind === 'link') {
    if (!/^[a-z0-9]{16,80}$/i.test(target)) return { error: 'Link not found', status: 404 };
    const link = await kvJson(env, 'share:' + target, null), main = link?.parent ? await kvJson(env, 'share:' + link.parent, null) : link;
    if (!main) return { error: 'Link not found', status: 404 };
    const out = { kind, target: main.slug, what: '“' + clipText(main.name, 80) + '”', owner: main.owner.toLowerCase() };
    if (b.track !== undefined && b.track !== '') {
      const t = main.tracks[Number(b.track)], key = t && audioKeyOf(t.url);
      if (!t) return { error: 'Track not found', status: 404 };
      Object.assign(out, { title: clipText(t.title, 120), artist: clipText(t.artist, 120), ...(key ? { key, owner: key.split('/')[0] } : {}) });
      out.what = '“' + (out.title || 'Untitled') + '” in ' + out.what;
    }
    return out;
  }
  if (kind === 'page') {
    const page = upgradePage(await pageByHandle(env, target) || await loadPage(env, target) || {});
    if (!page.id) return { error: 'Page not found', status: 404 };
    const owner = Object.keys(page.team || {}).find(u => page.team[u] === 'owner') || String(page.createdBy || '').toLowerCase();
    const out = { kind, target: page.id, what: page.name + ' (@' + handleOf(page) + ')', owner };
    if (b.track !== undefined && b.track !== '') {
      const sn = (await pageSnippets(env, page))[Number(b.track)];
      if (!sn) return { error: 'Snippet not found', status: 404 };
      const key = sourceKey(sn.r2);
      Object.assign(out, { key, title: clipText(sn.title, 120), artist: clipText(sn.artist, 120), ...(sn.pinned ? {} : { owner: key.split('/')[0] }) });
      out.what = '“' + (out.title || 'Untitled') + '” on ' + out.what;
    }
    return out;
  }
  if (kind === 'track') {   // something sent to you in PromoCat
    if (!user) return { error: 'Log in to report this', status: 401 };
    const key = audioKeyOf(target);
    if (!key || !await canHear(env, user, key, b.pageId, { page: {} })) return { error: 'Track not found', status: 404 };
    return { kind, target: key, key, owner: key.split('/')[0], title: clipText(b.title, 120), artist: clipText(b.artist, 120), what: '“' + (clipText(b.title, 120) || 'Untitled') + '”' };
  }
  if (kind === 'post') {   // a forum post
    if (!user) return { error: 'Log in to report this', status: 401 };
    if (!/^\d{1,12}$/.test(target)) return { error: 'Post not found', status: 404 };
    const p = await forum(env, { op: 'flag-post', post: target });
    if (!p.u) return { error: 'Post not found', status: 404 };
    return { kind, target, thread: p.thread, owner: p.u, text: p.text, what: 'a post in “' + clipText(p.title, 80) + '”' };
  }
  return { error: 'Nothing to report' };
}
async function blockedSet(env) {
  if (_blocked && Date.now() - _blocked.at < 15000) return _blocked.v;
  const v = await kvJson(env, 'blocked', null) || {};
  v.k = v.k || {}; v.l = v.l || {}; v.p = v.p || {};
  _blocked = { at: Date.now(), v };
  return v;
}
async function setBlocked(env, kind, id, flagId) {
  _blocked = null;
  const v = await blockedSet(env);
  if (flagId) v[kind][id] = flagId; else delete v[kind][id];
  await env.PROMOCAT_KV.put('blocked', JSON.stringify(v));
  _blocked = { at: Date.now(), v };
  if (kind === 'p') _snipCache.delete(id);
  else _snipCache.clear();   // a blocked track can be a page's snippet
}
// The track behind a served file: an upload, its 30-second preview, or a pinned snippet
const sourceKey = key => key.startsWith('clips/') && key.endsWith('.wav') ? key.slice(6, -4) : key;
async function dirLive(env) { const b = await blockedSet(env); return (await dirAll(env)).filter(e => !b.p[e.id]); }

async function sendPushNotification(env, username, payload) {
  if (!env.VAPID_PUBLIC_KEY || !env.VAPID_PRIVATE_KEY) return; // not configured

  const subRaw = await env.PROMOCAT_KV.get('push:' + username.toLowerCase());
  if (!subRaw) return; // user not subscribed

  const subscription = JSON.parse(subRaw);

  // Build VAPID JWT
  const vapidJwt = await buildVapidJwt(
    subscription.endpoint,
    env.VAPID_PUBLIC_KEY,
    env.VAPID_PRIVATE_KEY,
    env.VAPID_SUBJECT || 'mailto:admin@thepromocat.com'
  );

  const body = JSON.stringify(payload);
  const res = await fetch(subscription.endpoint, {
    method:  'POST',
    headers: {
      'Content-Type':  'application/octet-stream',
      'Authorization': vapidJwt,
      'Content-Encoding': 'aes128gcm',
      'TTL': '86400',
    },
    body: await encryptPushPayload(body, subscription),
  });

  if (res.status === 410 || res.status === 404) {
    // Subscription expired — remove it
    await env.PROMOCAT_KV.delete('push:' + username.toLowerCase());
  }
}

// Build a VAPID Authorization header JWT using Web Crypto
async function buildVapidJwt(endpoint, publicKeyB64, privateKeyB64, subject) {
  const endpointUrl = new URL(endpoint);
  const audience    = endpointUrl.protocol + '//' + endpointUrl.host;
  const exp         = Math.floor(Date.now() / 1000) + 12 * 3600;

  const header  = urlBase64(JSON.stringify({ typ: 'JWT', alg: 'ES256' }));
  const payload = urlBase64(JSON.stringify({ aud: audience, exp, sub: subject }));
  const data    = header + '.' + payload;

  // Accept either kind of key file: a full PKCS#8 key, or the bare 32 bytes most generators give
  const priv = base64ToBuffer(privateKeyB64), alg = { name: 'ECDSA', namedCurve: 'P-256' };
  const pub  = new Uint8Array(base64ToBuffer(publicKeyB64));
  const key  = priv.byteLength === 32
    ? await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', d: urlBase64Buf(priv), x: urlBase64Buf(pub.slice(1, 33)), y: urlBase64Buf(pub.slice(33, 65)) }, alg, false, ['sign'])
    : await crypto.subtle.importKey('pkcs8', priv, alg, false, ['sign']);
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    new TextEncoder().encode(data)
  );
  const jwt = data + '.' + urlBase64Buf(sig);
  return `vapid t=${jwt},k=${publicKeyB64}`;
}

// Minimal AES-128-GCM push payload encryption (RFC 8291)
async function encryptPushPayload(plaintext, subscription) {
  const keys     = subscription.keys || {};
  const authB64  = keys.auth   || '';
  const p256B64  = keys.p256dh || '';
  if (!authB64 || !p256B64) return new TextEncoder().encode(plaintext);

  const auth    = base64ToBuffer(authB64);
  const p256dh  = base64ToBuffer(p256B64);

  // Generate ephemeral key pair
  const ephemeral = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey', 'deriveBits']);
  const ephPub    = await crypto.subtle.exportKey('raw', ephemeral.publicKey);
  const serverPub = await crypto.subtle.importKey('raw', p256dh, { name: 'ECDH', namedCurve: 'P-256' }, false, []);

  const sharedBits = await crypto.subtle.deriveBits({ name: 'ECDH', public: serverPub }, ephemeral.privateKey, 256);

  const salt = crypto.getRandomValues(new Uint8Array(16));

  const hkdf = async (key, salt, info, bytes) => new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info }, await crypto.subtle.importKey('raw', key, 'HKDF', false, ['deriveBits']), bytes * 8));
  const text  = t => new TextEncoder().encode(t);
  const ikm   = await hkdf(sharedBits, auth, concat(text('WebPush: info\0'), p256dh, ephPub), 32);
  const nonce = await hkdf(ikm, salt, text('Content-Encoding: nonce\0'), 12);
  const contentKey = await crypto.subtle.importKey('raw', await hkdf(ikm, salt, text('Content-Encoding: aes128gcm\0'), 16), 'AES-GCM', false, ['encrypt']);

  const ptBuf  = new TextEncoder().encode(plaintext + '\x02');
  const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, contentKey, ptBuf);

  // Build record — 16-byte salt + 4-byte rs + 1-byte keyid len + ephPub + ciphertext
  const rs   = 4096;
  const head = new Uint8Array(21 + ephPub.byteLength);
  head.set(salt, 0);
  new DataView(head.buffer).setUint32(16, rs, false);
  head[20] = ephPub.byteLength;
  head.set(new Uint8Array(ephPub), 21);
  return concat(head, new Uint8Array(cipher));
}

function urlBase64(str) {
  return btoa(str).replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,'');
}
function urlBase64Buf(buf) {
  return btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,'');
}
function base64ToBuffer(b64) {
  const s = atob(b64.replace(/-/g,'+').replace(/_/g,'/'));
  return Uint8Array.from(s, c => c.charCodeAt(0)).buffer;
}
function concat(...bufs) {
  const len = bufs.reduce((s, b) => s + b.byteLength, 0);
  const out = new Uint8Array(len); let off = 0;
  for (const b of bufs) { out.set(b instanceof Uint8Array ? b : new Uint8Array(b), off); off += b.byteLength; }
  return out;
}

async function markNotificationsRead(env, username) {
  const notifs = await getNotifications(env, username);
  notifs.forEach(n => { n.read = true; });
  await env.PROMOCAT_KV.put('notif:' + username.toLowerCase(), JSON.stringify(notifs));
}

// Add a user to another user's contacts list (idempotent)
async function addToContacts(env, ownerUsername, contactUsername) {
  const ownerData = await loadUser(env, ownerUsername);
  if (!ownerData) return;

  const contactData = await loadUser(env, contactUsername);
  const profile     = contactData ? ((contactData.profiles || [])[0] || {}) : {};
  const name        = profile.name || contactUsername;

  if (!Array.isArray(ownerData.contacts)) ownerData.contacts = [];
  const alreadyAdded = ownerData.contacts.some(c => c.username === contactUsername);
  if (!alreadyAdded) {
    ownerData.contacts.push({
      username:  contactUsername,
      name,
      email:     contactUsername,
      source:    'user',
      addedAt:   Date.now(),
    });
    await saveUser(env, ownerData);
  }
}

// ════════════════════════════════════════════════════════════════════
// FORUM
//   One Durable Object (class Forum) keeps the whole forum in SQLite, so a post is there the moment
//   it's made. The worker checks who is asking, which page they may post as and which track they
//   may attach; the forum object keeps the rules for boards, moderators, bans and unread posts.
//   Members only: nothing here is public.
// ════════════════════════════════════════════════════════════════════
const FORUM_SEED = [
  ['promocat', 'PromoCat', [['announcements', 'Announcements', 'News from PromoCat', 1], ['introductions', 'Introduce Yourself', 'New here? Say hi and tell people what you make.'],
    ['help', 'Help & Feedback', 'Questions about PromoCat, ideas and bug reports']]],
  ['music', 'Music', [['promo-drop', 'Promo Drop', 'Drop previews of your new music'], ['track-feedback', 'Track Feedback', 'Works in progress, and honest notes on them'],
    ['production', 'Production & Studio', 'Gear, software, mixing and mastering'], ['labels', 'Labels & Demos', 'Running a label, sending demos, planning releases'],
    ['gigs', 'Gigs & Events', 'Shows, raves, radio and streams']]],
  ['genres', 'Genres', [['house', 'House & Disco'], ['techno', 'Techno'], ['dnb', 'Drum & Bass and Jungle'], ['bass', 'Dubstep & Bass Music'], ['trance', 'Trance & Progressive'],
    ['breaks', 'Breaks, Garage & UK'], ['ambient', 'Ambient & Downtempo'], ['hiphop', 'Hip Hop & Rap'], ['rnb', 'R&B, Soul & Funk'], ['pop', 'Pop'], ['rock', 'Rock & Metal'],
    ['country', 'Country & Folk'], ['jazz', 'Jazz & Blues'], ['reggae', 'Reggae & Caribbean'], ['latin', 'Latin'], ['world', 'African & World'], ['classical', 'Classical & Score']]],
  ['offtopic', 'Off Topic', [['lounge', 'The Lounge', 'Anything else']]],
];
const FORUM_REACTS = ['fire', 'rewind', 'hundred', 'lol'];
const FORUM_THREADS_PER_PAGE = 30, FORUM_POSTS_PER_PAGE = 25, FORUM_ONLINE_MS = 10 * 60000;

export class Forum {
  constructor(state, env) {
    this.sql = state.storage.sql; this.env = env;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS cats(id TEXT PRIMARY KEY, name TEXT, sort INT);
      CREATE TABLE IF NOT EXISTS boards(id TEXT PRIMARY KEY, cat TEXT, name TEXT, descr TEXT, sort INT, mods_only INT DEFAULT 0);
      CREATE TABLE IF NOT EXISTS threads(id INTEGER PRIMARY KEY AUTOINCREMENT, board TEXT, title TEXT, u TEXT, page TEXT, created INT,
        last_at INT, last_post INT, last_u TEXT, last_page TEXT, replies INT DEFAULT 0, views INT DEFAULT 0, pinned INT DEFAULT 0, locked INT DEFAULT 0, removed INT DEFAULT 0);
      CREATE INDEX IF NOT EXISTS th_board ON threads(board, last_at);
      CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY AUTOINCREMENT, thread INT, u TEXT, page TEXT, body TEXT, track TEXT, quote TEXT,
        created INT, edited INT DEFAULT 0, removed INT DEFAULT 0, removed_by TEXT);
      CREATE INDEX IF NOT EXISTS po_thread ON posts(thread, id);
      CREATE INDEX IF NOT EXISTS po_user ON posts(u, created);
      CREATE TABLE IF NOT EXISTS reacts(post INT, u TEXT, kind TEXT, PRIMARY KEY(post, u, kind));
      CREATE TABLE IF NOT EXISTS reads(u TEXT, thread INT, last INT, PRIMARY KEY(u, thread));
      CREATE TABLE IF NOT EXISTS mods(board TEXT, u TEXT, PRIMARY KEY(board, u));
      CREATE TABLE IF NOT EXISTS bans(board TEXT, u TEXT, until INT, reason TEXT, by TEXT, PRIMARY KEY(board, u));
      CREATE TABLE IF NOT EXISTS members(u TEXT PRIMARY KEY, name TEXT, photo TEXT, plan TEXT, joined INT, posts INT DEFAULT 0, sig TEXT DEFAULT '', seen INT DEFAULT 0, since INT DEFAULT 0);
      CREATE TABLE IF NOT EXISTS pages(id TEXT PRIMARY KEY, name TEXT, handle TEXT, type TEXT, verified INT, photo TEXT);`);
    if (!this.one('SELECT count(*) n FROM cats').n) this.seed();
  }
  q(s, ...a) { return this.sql.exec(s, ...a).toArray(); }
  one(s, ...a) { return this.q(s, ...a)[0] || null; }
  run(s, ...a) { this.sql.exec(s, ...a); }
  seed() {
    FORUM_SEED.forEach(([cid, cname, boards], ci) => {
      this.run('INSERT INTO cats VALUES (?, ?, ?)', cid, cname, ci);
      boards.forEach(([id, name, descr, modsOnly], bi) => this.run('INSERT INTO boards VALUES (?, ?, ?, ?, ?, ?)', id, cid, name,
        descr || (cid === 'genres' ? 'Talk ' + name + ': new music, artists, labels and nights' : ''), bi, modsOnly ? 1 : 0));
    });
  }

  // Who's asking: kept up to date each time they come in
  touch(a) {
    const now = Date.now(), had = this.one('SELECT since FROM members WHERE u = ?', a.u);
    if (!had) this.run('INSERT INTO members(u, name, photo, plan, joined, seen, since) VALUES (?, ?, ?, ?, ?, ?, ?)', a.u, a.name, a.photo, a.plan, a.joined || now, now, now);
    else this.run('UPDATE members SET name = ?, photo = ?, plan = ?, joined = ?, seen = ? WHERE u = ?', a.name, a.photo, a.plan, a.joined || now, now, a.u);
    if (a.as) this.run('INSERT OR REPLACE INTO pages VALUES (?, ?, ?, ?, ?, ?)', a.as.id, a.as.name, a.as.handle, a.as.type, a.as.verified ? 1 : 0, a.as.photo || '');
    return had ? had.since : now;
  }
  isMod(a, board) { return !!a.admin || !!this.one("SELECT 1 x FROM mods WHERE u = ? AND (board = ? OR board = '*')", a.u, board); }
  banned(u, board) { return this.one("SELECT until, reason FROM bans WHERE u = ? AND (board = ? OR board = '*') AND until > ? ORDER BY until DESC", u, board, Date.now()); }
  boardOf(id) { return this.one('SELECT * FROM boards WHERE id = ?', id); }
  threadOf(id) { return this.one('SELECT * FROM threads WHERE id = ?', Number(id) || 0); }
  postOf(id) { return this.one('SELECT * FROM posts WHERE id = ?', Number(id) || 0); }
  online() {
    const rows = this.q('SELECT u, name FROM members WHERE seen > ? ORDER BY seen DESC LIMIT 60', Date.now() - FORUM_ONLINE_MS);
    return { n: this.one('SELECT count(*) n FROM members WHERE seen > ?', Date.now() - FORUM_ONLINE_MS).n, who: rows.map(r => ({ u: r.u, name: r.name })) };
  }
  // who wrote it, as shown beside a post or in a list
  who(u, page) {
    const m = this.one('SELECT u, name, photo, plan, joined, posts, sig FROM members WHERE u = ?', u) || { u, name: u };
    const out = { u: m.u, name: m.name || m.u, photo: m.photo || '', plan: m.plan || 'user', joined: m.joined || 0, posts: m.posts || 0, sig: m.sig || '' };
    if (page) { const p = this.one('SELECT * FROM pages WHERE id = ?', page); if (p) out.page = { id: p.id, name: p.name, handle: p.handle, type: p.type, verified: !!p.verified, photo: p.photo }; }
    return out;
  }
  byline(u, page) { const w = this.who(u, page); return { u: w.u, name: w.page ? w.page.name : w.name, verified: !!w.page?.verified }; }
  unreadWhere() { return 't.removed = 0 AND t.last_at > ? AND t.last_post > COALESCE((SELECT last FROM reads r WHERE r.u = ? AND r.thread = t.id), 0)'; }
  threadRow(t, a, since, mod) {
    const unread = !!this.one('SELECT 1 x FROM threads t WHERE t.id = ? AND ' + this.unreadWhere(), t.id, since, a.u);
    const first = this.one('SELECT track FROM posts WHERE thread = ? ORDER BY id LIMIT 1', t.id);
    return { id: t.id, board: t.board, title: t.title, by: this.byline(t.u, t.page), created: t.created, lastAt: t.last_at, last: this.byline(t.last_u, t.last_page),
      replies: t.replies, views: t.views, pinned: !!t.pinned, locked: !!t.locked, removed: mod ? !!t.removed : undefined, unread, hasTrack: !!first?.track };
  }
  boardRow(b, a, since) {
    const st = this.one('SELECT count(*) threads, COALESCE(sum(replies), 0) + count(*) posts FROM threads WHERE board = ? AND removed = 0', b.id);
    const last = this.one('SELECT * FROM threads WHERE board = ? AND removed = 0 ORDER BY last_at DESC LIMIT 1', b.id);
    const unread = !!this.one('SELECT 1 x FROM threads t WHERE t.board = ? AND ' + this.unreadWhere() + ' LIMIT 1', b.id, since, a.u);
    const mods = this.q('SELECT m.u, COALESCE(n.name, m.u) name FROM mods m LEFT JOIN members n ON n.u = m.u WHERE m.board = ?', b.id);
    return { id: b.id, cat: b.cat, name: b.name, descr: b.descr, modsOnly: !!b.mods_only, threads: st.threads, posts: st.posts, unread, mods,
      last: last ? { id: last.id, title: last.title, at: last.last_at, by: this.byline(last.last_u, last.last_page) } : null };
  }
  post(p, a, mod) {
    const reacts = {}, mine = [];
    for (const r of this.q('SELECT kind, count(*) n, max(u = ?) me FROM reacts WHERE post = ? GROUP BY kind', a.u, p.id)) { reacts[r.kind] = r.n; if (r.me) mine.push(r.kind); }
    const hide = p.removed && !mod, track = p.track ? JSON.parse(p.track) : null;
    if (track) delete track.key;
    return { id: p.id, thread: p.thread, by: this.who(p.u, p.page), created: p.created, edited: p.edited || 0, removed: !!p.removed,
      body: hide ? '' : p.body, track: hide ? null : track, quote: hide || !p.quote ? null : JSON.parse(p.quote), reacts, mine };
  }
  tooFast(u, n, ms) { return this.one('SELECT count(*) n FROM posts WHERE u = ? AND created > ?', u, Date.now() - ms).n >= n; }
  addPost(t, a, body, track, quote) {
    const now = Date.now(), page = a.as?.id || '';
    this.run('INSERT INTO posts(thread, u, page, body, track, quote, created) VALUES (?, ?, ?, ?, ?, ?, ?)', t, a.u, page, body, track ? JSON.stringify(track) : null, quote ? JSON.stringify(quote) : null, now);
    const id = this.one('SELECT last_insert_rowid() id').id;
    this.run('UPDATE members SET posts = posts + 1 WHERE u = ?', a.u);
    this.run('INSERT OR REPLACE INTO reads VALUES (?, ?, ?)', a.u, t, id);
    return id;
  }

  async fetch(request) {
    let b;
    try { b = await request.json(); } catch { return Response.json({ error: 'Bad request' }, { status: 400 }); }
    try { return Response.json(this.op(b.op, b.a || {}, b)); }
    catch (e) { return Response.json({ error: e.status ? e.message : 'The forum had a problem. Try again.', status: e.status || 500 }); }
  }
  op(op, a, b) {
    const no = (msg, status = 400) => { const e = new Error(msg); e.status = status; throw e; };
    // only the worker reaches this object, and only after checking who's asking
    if (op === 'post-key') { const p = this.postOf(b.post); if (!p?.track) return {}; return { key: JSON.parse(p.track).key, u: p.u, removed: !!p.removed || !!this.threadOf(p.thread)?.removed }; }
    if (op === 'flag-post') {
      const p = this.postOf(b.post), t = p && this.threadOf(p.thread);
      if (!p || !t) return {};
      return { u: p.u, thread: t.id, title: t.title, text: String(p.body || '').slice(0, 300) };
    }
    if (op === 'flag-remove') {
      const p = this.postOf(b.post); if (!p) return {};
      const first = this.one('SELECT id FROM posts WHERE thread = ? ORDER BY id LIMIT 1', p.thread);
      this.run('UPDATE posts SET removed = ?, removed_by = ? WHERE id = ?', b.restore ? 0 : 1, b.restore ? null : 'PromoCat', p.id);
      if (first?.id === p.id) this.run('UPDATE threads SET removed = ? WHERE id = ?', b.restore ? 0 : 1, p.thread);
      return { ok: true };
    }
    if (!a.u) no('Log in to use the forum', 401);
    const since = this.touch(a);

    if (op === 'home') {
      const cats = this.q('SELECT * FROM cats ORDER BY sort'), boards = this.q('SELECT * FROM boards ORDER BY sort');
      const stats = { members: this.one('SELECT count(*) n FROM members').n, threads: this.one('SELECT count(*) n FROM threads WHERE removed = 0').n,
        posts: this.one('SELECT count(*) n FROM posts p JOIN threads t ON t.id = p.thread WHERE p.removed = 0 AND t.removed = 0').n,
        newest: this.one('SELECT u, name FROM members ORDER BY joined DESC LIMIT 1') };
      const me = this.who(a.u);
      return { ok: true, cats: cats.map(c => ({ id: c.id, name: c.name, boards: boards.filter(x => x.cat === c.id).map(x => this.boardRow(x, a, since)) })),
        online: this.online(), stats, me: { ...me, admin: !!a.admin, modOf: this.q('SELECT board FROM mods WHERE u = ?', a.u).map(r => r.board), banned: this.banned(a.u, '*') } };
    }
    if (op === 'new') {
      const rows = this.q('SELECT * FROM threads t WHERE ' + this.unreadWhere() + ' ORDER BY t.last_at DESC LIMIT 60', since, a.u);
      const names = Object.fromEntries(this.q('SELECT id, name FROM boards').map(r => [r.id, r.name]));
      return { ok: true, threads: rows.map(t => ({ ...this.threadRow(t, a, since, false), boardName: names[t.board] || '' })) };
    }
    if (op === 'markread') { this.run('UPDATE members SET since = ? WHERE u = ?', Date.now(), a.u); this.run('DELETE FROM reads WHERE u = ?', a.u); return { ok: true }; }
    if (op === 'board') {
      const bd = this.boardOf(b.board); if (!bd) no('Board not found', 404);
      const mod = this.isMod(a, bd.id), where = 'board = ?' + (mod ? '' : ' AND removed = 0');
      const total = this.one('SELECT count(*) n FROM threads WHERE ' + where, bd.id).n, pages = Math.max(1, Math.ceil(total / FORUM_THREADS_PER_PAGE));
      const pg = Math.min(pages, Math.max(1, Number(b.page) || 1));
      const rows = this.q('SELECT * FROM threads WHERE ' + where + ' ORDER BY pinned DESC, last_at DESC LIMIT ? OFFSET ?', bd.id, FORUM_THREADS_PER_PAGE, (pg - 1) * FORUM_THREADS_PER_PAGE);
      const ban = this.banned(a.u, bd.id);
      return { ok: true, board: { ...this.boardRow(bd, a, since), cat: this.one('SELECT id, name FROM cats WHERE id = ?', bd.cat) }, threads: rows.map(t => this.threadRow(t, a, since, mod)),
        page: pg, pages, mod, banned: ban, canStart: !ban && (!bd.mods_only || mod) };
    }
    if (op === 'thread') {
      const t = this.threadOf(b.thread), bd = t && this.boardOf(t.board), mod = !!bd && this.isMod(a, bd.id);
      if (!t || !bd || (t.removed && !mod)) no('That thread isn’t here any more', 404);
      const total = this.one('SELECT count(*) n FROM posts WHERE thread = ?', t.id).n, pages = Math.max(1, Math.ceil(total / FORUM_POSTS_PER_PAGE));
      let pg = b.page === 'last' ? pages : Math.min(pages, Math.max(1, Number(b.page) || 1));
      if (b.post) { const n = this.one('SELECT count(*) n FROM posts WHERE thread = ? AND id < ?', t.id, Number(b.post) || 0).n; pg = Math.floor(n / FORUM_POSTS_PER_PAGE) + 1; }
      if (b.page === 'new') {   // the first post they haven't read
        const r0 = this.one('SELECT last FROM reads WHERE u = ? AND thread = ?', a.u, t.id)?.last || 0;
        const fn = this.one('SELECT id FROM posts WHERE thread = ? AND id > ? AND created >= ? ORDER BY id LIMIT 1', t.id, r0, since);
        pg = fn ? Math.floor(this.one('SELECT count(*) n FROM posts WHERE thread = ? AND id < ?', t.id, fn.id).n / FORUM_POSTS_PER_PAGE) + 1 : pages;
      }
      const rows = this.q('SELECT * FROM posts WHERE thread = ? ORDER BY id LIMIT ? OFFSET ?', t.id, FORUM_POSTS_PER_PAGE, (pg - 1) * FORUM_POSTS_PER_PAGE);
      const read = this.one('SELECT last FROM reads WHERE u = ? AND thread = ?', a.u, t.id)?.last || 0;
      const firstNew = rows.find(p => p.id > read && p.created >= since)?.id;
      const top = rows.length ? rows[rows.length - 1].id : 0;
      if (top > read) this.run('INSERT OR REPLACE INTO reads VALUES (?, ?, ?)', a.u, t.id, top);
      if (!read || top > read) this.run('UPDATE threads SET views = views + 1 WHERE id = ?', t.id);
      const ban = this.banned(a.u, bd.id);
      return { ok: true, thread: { ...this.threadRow(t, a, since, mod), unread: false }, board: { id: bd.id, name: bd.name, cat: this.one('SELECT id, name FROM cats WHERE id = ?', bd.cat) },
        posts: rows.map(p => this.post(p, a, mod)), page: pg, pages, mod, firstNew: firstNew || 0, banned: ban, canReply: !ban && (!t.locked || mod) };
    }
    if (op === 'start') {
      const bd = this.boardOf(b.board); if (!bd) no('Board not found', 404);
      const mod = this.isMod(a, bd.id), ban = this.banned(a.u, bd.id);
      if (ban) no('You can’t post here right now' + (ban.reason ? ': ' + ban.reason : ''), 403);
      if (bd.mods_only && !mod) no('Only moderators start threads on this board', 403);
      if (!mod && this.one('SELECT count(*) n FROM threads WHERE u = ? AND created > ?', a.u, Date.now() - 600000).n >= 5) no('That’s a lot of new threads. Try again in a few minutes.', 429);
      if (!mod && this.tooFast(a.u, 20, 600000)) no('You’re posting very fast. Try again in a few minutes.', 429);
      const now = Date.now(), page = a.as?.id || '';
      this.run('INSERT INTO threads(board, title, u, page, created, last_at, last_u, last_page) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', bd.id, b.title, a.u, page, now, now, a.u, page);
      const t = this.one('SELECT last_insert_rowid() id').id, pid = this.addPost(t, a, b.body, b.track, null);
      this.run('UPDATE threads SET last_post = ? WHERE id = ?', pid, t);
      return { ok: true, thread: t, post: pid };
    }
    if (op === 'reply') {
      const t = this.threadOf(b.thread), bd = t && this.boardOf(t.board); if (!t || !bd || t.removed) no('That thread isn’t here any more', 404);
      const mod = this.isMod(a, bd.id), ban = this.banned(a.u, bd.id);
      if (ban) no('You can’t post here right now' + (ban.reason ? ': ' + ban.reason : ''), 403);
      if (t.locked && !mod) no('This thread is locked', 403);
      if (!mod && this.tooFast(a.u, 20, 600000)) no('You’re posting very fast. Try again in a few minutes.', 429);
      let quote = null;
      if (b.quote) {
        const q = this.postOf(b.quote);
        if (q && q.thread === t.id && !q.removed) quote = { id: q.id, name: this.byline(q.u, q.page).name, text: String(q.body || '').slice(0, 800) };
      }
      const pid = this.addPost(t.id, a, b.body, b.track, quote), now = Date.now();
      this.run('UPDATE threads SET last_at = ?, last_post = ?, last_u = ?, last_page = ?, replies = replies + 1 WHERE id = ?', now, pid, a.u, a.as?.id || '', t.id);
      const tell = new Set();
      if (t.u !== a.u) tell.add(t.u);
      const qp = quote && this.postOf(quote.id); if (qp && qp.u !== a.u) tell.add(qp.u);
      const n = this.one('SELECT count(*) n FROM posts WHERE thread = ? AND id < ?', t.id, pid).n;
      return { ok: true, post: pid, page: Math.floor(n / FORUM_POSTS_PER_PAGE) + 1, tell: [...tell], title: t.title, quoted: qp && qp.u !== a.u ? qp.u : '' };
    }
    if (op === 'edit') {
      const p = this.postOf(b.post), t = p && this.threadOf(p.thread); if (!p || !t || p.removed) no('Post not found', 404);
      if (p.u !== a.u && !this.isMod(a, t.board)) no('You can only edit your own posts', 403);
      this.run('UPDATE posts SET body = ?, edited = ? WHERE id = ?', b.body, Date.now(), p.id);
      const first = this.one('SELECT id FROM posts WHERE thread = ? ORDER BY id LIMIT 1', t.id);
      if (b.title && first.id === p.id) this.run('UPDATE threads SET title = ? WHERE id = ?', b.title, t.id);
      return { ok: true };
    }
    if (op === 'remove') {
      const p = this.postOf(b.post), t = p && this.threadOf(p.thread); if (!p || !t) no('Post not found', 404);
      const mod = this.isMod(a, t.board);
      if (p.u !== a.u && !mod) no('You can only remove your own posts', 403);
      if (b.restore && !mod) no('Only moderators can put a post back', 403);
      if (p.removed_by && p.removed_by !== a.u && !b.restore && !mod) no('Post not found', 404);
      this.run('UPDATE posts SET removed = ?, removed_by = ? WHERE id = ?', b.restore ? 0 : 1, b.restore ? null : a.u, p.id);
      this.run('UPDATE members SET posts = max(0, posts + ?) WHERE u = ?', b.restore ? 1 : -1, p.u);
      return { ok: true };
    }
    if (op === 'react') {
      const p = this.postOf(b.post); if (!p || p.removed) no('Post not found', 404);
      if (!FORUM_REACTS.includes(b.kind)) no('Unknown reaction');
      if (b.on) this.run('INSERT OR IGNORE INTO reacts VALUES (?, ?, ?)', p.id, a.u, b.kind); else this.run('DELETE FROM reacts WHERE post = ? AND u = ? AND kind = ?', p.id, a.u, b.kind);
      return { ok: true, ...this.post(p, a, false) };
    }
    if (op === 'mod') {
      const t = this.threadOf(b.thread); if (!t) no('Thread not found', 404);
      if (!this.isMod(a, t.board)) no('Only moderators can do that', 403);
      const set = { pin: ['pinned', 1], unpin: ['pinned', 0], lock: ['locked', 1], unlock: ['locked', 0], remove: ['removed', 1], restore: ['removed', 0] }[b.action];
      if (set) this.run(`UPDATE threads SET ${set[0]} = ? WHERE id = ?`, set[1], t.id);
      else if (b.action === 'move') {
        const to = this.boardOf(b.board); if (!to) no('Board not found', 404);
        if (!this.isMod(a, to.id)) no('You can only move threads to boards you moderate', 403);
        this.run('UPDATE threads SET board = ? WHERE id = ?', to.id, t.id);
      } else no('Unknown action');
      return { ok: true, tell: b.action === 'remove' && t.u !== a.u ? t.u : '', title: t.title };
    }
    if (op === 'ban') {
      const board = b.board === '*' ? '*' : this.boardOf(b.board)?.id;
      if (!board) no('Board not found', 404);
      if (board === '*' ? !a.admin : !this.isMod(a, board)) no('Only moderators can do that', 403);
      const who = String(b.user || '').toLowerCase();
      if (!this.one('SELECT 1 x FROM members WHERE u = ?', who)) no('That member hasn’t used the forum', 404);
      if (who === a.u) no('That’s you');
      if (this.isMod({ u: who }, board === '*' ? '' : board) && !a.admin) no('Only PromoCat can ban a moderator', 403);
      if (b.lift) { this.run('DELETE FROM bans WHERE board = ? AND u = ?', board, who); return { ok: true }; }
      const days = Math.max(0, Math.min(3650, Number(b.days) || 0));
      this.run('INSERT OR REPLACE INTO bans VALUES (?, ?, ?, ?, ?)', board, who, days ? Date.now() + days * 864e5 : 9e15, b.reason || '', a.u);
      return { ok: true };
    }
    if (op === 'bans') {
      const rows = this.q('SELECT b.*, COALESCE(m.name, b.u) name FROM bans b LEFT JOIN members m ON m.u = b.u WHERE b.until > ? ORDER BY b.until DESC', Date.now());
      return { ok: true, bans: rows.filter(r => r.board === '*' ? a.admin : this.isMod(a, r.board)).map(r => ({ board: r.board, u: r.u, name: r.name, until: r.until, reason: r.reason, by: r.by })) };
    }
    if (op === 'sig') { this.run('UPDATE members SET sig = ? WHERE u = ?', b.sig, a.u); return { ok: true }; }
    if (op === 'member') {
      const m = this.one('SELECT u FROM members WHERE u = ?', String(b.user || '').toLowerCase()); if (!m) no('That member hasn’t used the forum', 404);
      const recent = this.q('SELECT t.id, t.title, p.id post, p.created FROM posts p JOIN threads t ON t.id = p.thread WHERE p.u = ? AND p.removed = 0 AND t.removed = 0 ORDER BY p.id DESC LIMIT 10', m.u);
      return { ok: true, member: { ...this.who(m.u), online: !!this.one('SELECT 1 x FROM members WHERE u = ? AND seen > ?', m.u, Date.now() - FORUM_ONLINE_MS) }, recent };
    }
    // PromoCat's own tools: boards and moderators
    if (op === 'board-save' || op === 'board-delete' || op === 'set-mod' || op === 'cat-save') {
      if (!a.admin) no('Only PromoCat can do that', 403);
      if (op === 'cat-save') {
        const id = b.id || 'c' + Date.now().toString(36);
        this.run('INSERT INTO cats VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET name = excluded.name, sort = excluded.sort', id, b.name, Number(b.sort) || 0);
        return { ok: true, id };
      }
      if (op === 'board-save') {
        if (!this.one('SELECT 1 x FROM cats WHERE id = ?', b.cat)) no('Pick a section for the board');
        const id = b.id && this.boardOf(b.id) ? b.id : (b.id || '').replace(/[^a-z0-9-]/g, '') || 'b' + Date.now().toString(36);
        if (!this.boardOf(id) && b.id && b.id !== id) no('Board ids are lowercase letters, numbers and dashes');
        this.run(`INSERT INTO boards VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET cat = excluded.cat, name = excluded.name, descr = excluded.descr,
          sort = excluded.sort, mods_only = excluded.mods_only`, id, b.cat, b.name, b.descr || '', Number(b.sort) || 0, b.modsOnly ? 1 : 0);
        return { ok: true, id };
      }
      if (op === 'board-delete') {
        const bd = this.boardOf(b.board); if (!bd) no('Board not found', 404);
        if (this.one('SELECT count(*) n FROM threads WHERE board = ?', bd.id).n) no('Move or remove this board’s threads first');
        this.run('DELETE FROM boards WHERE id = ?', bd.id); this.run('DELETE FROM mods WHERE board = ?', bd.id);
        return { ok: true };
      }
      const board = b.board === '*' ? '*' : this.boardOf(b.board)?.id; if (!board) no('Board not found', 404);
      const who = String(b.user || '').toLowerCase();
      if (b.on) this.run('INSERT OR IGNORE INTO mods VALUES (?, ?)', board, who); else this.run('DELETE FROM mods WHERE board = ? AND u = ?', board, who);
      return { ok: true };
    }
    no('Not found', 404);
  }
}

async function forum(env, body) {
  if (!env.FORUM) return { error: 'The forum isn’t set up', status: 503 };
  const r = await env.FORUM.get(env.FORUM.idFromName('all')).fetch('https://forum/', { method: 'POST', body: JSON.stringify(body) });
  return r.json();
}
const forumPhoto = v => typeof v === 'string' && (/^https:\/\//.test(v) ? v.length < 600 : /^data:image\/(jpeg|png|webp);base64,/.test(v) && v.length < 40000) ? v : '';
const forumText = (v, max) => String(v ?? '').replace(/\r\n?/g, '\n').replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '').replace(/\n{4,}/g, '\n\n\n').trim().slice(0, max);

// /forum/... — members only
async function handleForum(path, request, env, url, CORS) {
  const fail = (error, status = 400) => json({ error }, status, CORS);
  const parts = path.split('/').filter(Boolean).slice(1), method = request.method;
  // GET /forum/a/<post>?e&t — a track preview in a post (the address is signed, as audio elements can't send a login)
  if (parts[0] === 'a' && method === 'GET') {
    const id = parts[1] || '', e = Number(url.searchParams.get('e'));
    if (!/^\d{1,12}$/.test(id) || !(e > Date.now()) || !sameText(url.searchParams.get('t') || '', await audioHmac(env, 'fa|' + id + '|' + e))) return fail('This address has expired. Open the thread again.', 403);
    const p = await forum(env, { op: 'post-key', post: id });
    if (!p.key || p.removed || (await blockedSet(env)).k[p.key]) return fail('Not available', 410);
    const owner = await loadUser(env, p.u).catch(() => null);
    if (!owner || !await canHear(env, { username: owner.username, role: roleOf(owner) }, p.key, undefined, { page: {} })) return fail('Not available', 410);
    return serveR2(env, clipKey(p.key), request, CORS);
  }
  const user = await getUser(request, env);
  if (!user) return fail('Log in to use the forum', 401);
  const me = user.username.toLowerCase(), u = await loadUser(env, me);
  const body = method === 'GET' ? {} : await request.json().catch(() => null) || {};
  const a = { u: me, name: clipText(u?.preferences?.displayName, 80) || u?.username || me, photo: forumPhoto(u?.preferences?.userProfile?.photo || u?.preferences?.profilePhoto),
    plan: roleOf(u || user), joined: u?.createdAt || 0, admin: await isAdminUser(user, env) };
  const call = async (op, more = {}) => {
    const r = await forum(env, { op, a, ...more });
    return r.error ? fail(r.error, r.status || 400) : r;
  };
  const out = r => r instanceof Response ? r : json(r, 200, CORS);
  // posting as one of your pages: you need to run it (manager or owner)
  const asPage = async () => {
    if (!body.as) return null;
    const page = upgradePage(await loadPage(env, String(body.as)) || {});
    if (!page.id || pageRank(page, me) < PAGE_RANK.manager) return { error: 'You can only post as a page you run' };
    if ((await blockedSet(env)).p[page.id]) return { error: 'That page is taken down' };
    return { id: page.id, name: clipText(page.name, 80), handle: handleOf(page), type: page.type, verified: !!page.verified, photo: forumPhoto(page.photo) };
  };
  // a 30-second preview of one of your own tracks
  const attach = async () => {
    const t = body.track;
    if (!t) return null;
    const key = audioKeyOf(String(t.url || ''));
    if (!key || key.split('/')[0] !== me || !await env.PROMOCAT_KV.get('file:' + key)) return { error: 'You can only post previews of your own tracks' };
    const c = await env.PROMOCAT_R2.head(clipKey(key)).catch(() => null);
    if (!c) return { error: 'That track has no preview yet. Try again in a moment.' };
    if ((await blockedSet(env)).k[key]) return { error: 'That track is taken down' };
    const art = cleanUrl(t.artUrl);
    return { key, title: clipText(t.title, 120) || 'Untitled', artist: clipText(t.artist, 120), genre: clipText(t.genre, 60), bpm: Number(t.bpm) > 0 ? Math.round(Number(t.bpm) * 10) / 10 : 0,
      camelot: clipText(t.camelot, 8), art: /^https:\/\//.test(art) && art.length < 600 ? art : '', start: Number(c.customMetadata?.start) || 0, len: Number(c.customMetadata?.len) || 30 };
  };
  // signed addresses for the previews in a page of posts
  const signPosts = async r => {
    const exp = passExp();
    for (const p of r.posts || []) if (p.track) p.track.src = API_ORIGIN + '/forum/a/' + p.id + '?e=' + exp + '&t=' + await audioHmac(env, 'fa|' + p.id + '|' + exp);
    return r;
  };
  const tell = async (who, n) => { for (const w of who) await addNotification(env, w, n).catch(() => {}); };

  if (method === 'GET') {
    if (!parts.length) return out(await call('home'));
    if (parts[0] === 'new') return out(await call('new'));
    if (parts[0] === 'bans') return out(await call('bans'));
    if (parts[0] === 'b' && parts[1]) return out(await call('board', { board: parts[1], page: url.searchParams.get('page') }));
    if (parts[0] === 't' && parts[1]) {
      const r = await call('thread', { thread: parts[1], page: url.searchParams.get('page'), post: url.searchParams.get('post') });
      return out(r instanceof Response ? r : await signPosts(r));
    }
    if (parts[0] === 'u' && parts[1]) return out(await call('member', { user: parts[1] }));
    return fail('Not found', 404);
  }
  if (method !== 'POST') return fail('Not found', 404);
  if (tooMany(request, 'forum', 60, 60000)) return fail('Slow down a little and try again.', 429);
  const text = forumText(body.body, 10000);
  if (parts[0] === 'b' && parts[2] === 'threads') {          // POST /forum/b/<board>/threads { title, body, as?, track? }
    const title = forumText(body.title, 120).replace(/\n/g, ' ');
    if (title.length < 3) return fail('Give the thread a title');
    if (!text && !body.track) return fail('Write something first');
    const as = await asPage(); if (as?.error) return fail(as.error, 403);
    const track = await attach(); if (track?.error) return fail(track.error, 403);
    const r = await forum(env, { op: 'start', a: { ...a, as }, board: parts[1], title, body: text, track });
    if (r.error) return fail(r.error, r.status);
    if (as) { const pg = await loadPage(env, as.id); if (pg) await tellFollowers(env, pg, { type: 'forum_follow', from: me, url: '/#forum=t' + r.thread + '-' + r.post,
      message: as.name + ' started a thread: “' + clipText(title, 80) + '”' }); }
    return out(r);
  }
  if (parts[0] === 't' && parts[2] === 'posts') {            // POST /forum/t/<id>/posts { body, as?, track?, quote? }
    if (!text && !body.track) return fail('Write something first');
    const as = await asPage(); if (as?.error) return fail(as.error, 403);
    const track = await attach(); if (track?.error) return fail(track.error, 403);
    const r = await forum(env, { op: 'reply', a: { ...a, as }, thread: parts[1], body: text, track, quote: Number(body.quote) || 0 });
    if (r.error) return fail(r.error, r.status);
    const who = as ? as.name : a.name, link = '/#forum=t' + parts[1] + '-' + r.post;
    await tell(r.tell.filter(x => x !== r.quoted), { type: 'forum_reply', from: me, title: 'New reply', url: link, message: who + ' replied to “' + clipText(r.title, 80) + '”' });
    if (r.quoted) await tell([r.quoted], { type: 'forum_reply', from: me, title: 'You were quoted', url: link, message: who + ' quoted you in “' + clipText(r.title, 80) + '”' });
    const { tell: _t, quoted: _q, ...rest } = r;
    return out(rest);
  }
  if (parts[0] === 'p' && parts[1]) {
    const post = parts[1];
    if (parts[2] === 'edit') {
      if (!text) return fail('Write something first');
      return out(await call('edit', { post, body: text, title: forumText(body.title, 120).replace(/\n/g, ' ') }));
    }
    if (parts[2] === 'remove') return out(await call('remove', { post, restore: !!body.restore }));
    if (parts[2] === 'react') return out(await call('react', { post, kind: String(body.kind || ''), on: !!body.on }));
  }
  if (parts[0] === 't' && parts[2] === 'mod') {
    const r = await call('mod', { thread: parts[1], action: String(body.action || ''), board: String(body.board || '') });
    if (r instanceof Response) return r;
    if (r.tell) await tell([r.tell], { type: 'forum_mod', title: 'Thread removed', message: 'A moderator removed your thread “' + clipText(r.title, 80) + '”.' });
    return out({ ok: true });
  }
  if (parts[0] === 'ban') return out(await call('ban', { board: String(body.board || ''), user: String(body.user || '').replace(/^@/, ''), days: body.days, reason: clipText(body.reason, 200), lift: !!body.lift }));
  if (parts[0] === 'sig') return out(await call('sig', { sig: forumText(body.sig, 300) }));
  if (parts[0] === 'markread') return out(await call('markread'));
  if (parts[0] === 'admin') {
    const act = parts[1];
    if (act === 'board') return out(await call('board-save', { id: String(body.id || '').toLowerCase().slice(0, 40), cat: String(body.cat || ''), name: forumText(body.name, 60), descr: forumText(body.descr, 200), sort: body.sort, modsOnly: !!body.modsOnly }));
    if (act === 'board-delete') return out(await call('board-delete', { board: String(body.board || '') }));
    if (act === 'cat') return out(await call('cat-save', { id: String(body.id || '').slice(0, 40), name: forumText(body.name, 60), sort: body.sort }));
    if (act === 'mod') {
      const who = String(body.user || '').replace(/^@/, '').toLowerCase();
      if (!await loadUser(env, who)) return fail('There’s no PromoCat member called @' + clipText(who, 60), 404);
      const r = await call('set-mod', { board: String(body.board || ''), user: who, on: !!body.on });
      if (!(r instanceof Response) && body.on) await tell([who], { type: 'forum_mod', title: 'You’re a moderator', url: '/#forum=b' + String(body.board || ''), message: 'You’re now a moderator on the PromoCat forum.' });
      return out(r);
    }
  }
  return fail('Not found', 404);
}
