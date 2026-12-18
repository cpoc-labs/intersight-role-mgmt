// Supabase Edge Function: intersight-proxy
//
// The ONLY place that ever sees an Intersight private key. The website (GitHub Pages) never holds one: it asks this function to do things.
//
// Actions (all need a signed-in user that has an ACTIVE row in public.profiles):
//   add_account   admin/operator  validates the key against Intersight, encrypts the private key, stores account + secret
//   refresh_info  any role        re-reads account name / key owner / key status / license / expiry and stores it
//   call          any role (GET) / admin+operator (writes)   signs ONE request and sends it to Intersight, returns the answer
//   reveal_key    admin only      returns the decrypted private key (every use is written to the activity log)
//
// Safety rules enforced here:
//   * private keys are encrypted with AES-GCM (bound to the account id); the encryption key is the function secret KEY_ENC_SECRET,
//     which is never stored in the database or sent to a browser
//   * a request can never name a host or an account the caller cannot use: host and key come from the database row
//   * only hosts listed in INTERSIGHT_HOSTS (default: intersight.com + the regional endpoints) are contacted, over https
//   * reads are limited to /iam/* and /license/*; writes are limited to the exact calls the app needs
//     (create/update Permissions, create/update/delete Users); viewers can only read
//   * every write and every key reveal is logged by the server (who, from which address, what), the browser cannot skip it
//   * the CORS origin can be restricted to your GitHub Pages site with ALLOWED_ORIGINS
//
// Deploy: see README. Turn OFF "Verify JWT" for this function (the site uses a publishable key; the user's token is verified here).

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.45.4';

const db: any = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!, { auth: { persistSession: false } });
const KEY_SECRET: string = Deno.env.get('KEY_ENC_SECRET') || '';
const ORIGINS: string[] = (Deno.env.get('ALLOWED_ORIGINS') || '').split(',').map((s) => s.trim().replace(/\/$/, '')).filter(Boolean);
const HOSTS: string[] = (Deno.env.get('INTERSIGHT_HOSTS') || 'intersight.com,us-east-1.intersight.com,eu-central-1.intersight.com')
  .split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);

// ---------- http helpers ----------
function corsFor(req: Request): Record<string, string> {
  const h: Record<string, string> = {
    'Access-Control-Allow-Headers': 'authorization, apikey, content-type, x-client-info',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Vary': 'Origin',
  };
  const o = req.headers.get('origin') || '';
  if (!ORIGINS.length) h['Access-Control-Allow-Origin'] = '*';
  else if (ORIGINS.includes(o)) h['Access-Control-Allow-Origin'] = o;
  return h;
}
const reply = (req: Request, obj: unknown, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { ...corsFor(req), 'content-type': 'application/json', 'cache-control': 'no-store' } });

// ---------- tiny per-user rate limit (per function instance) ----------
const hits = new Map<string, number[]>();
function limited(uid: string, max = 400, windowMs = 60_000): boolean {
  const now = Date.now();
  const arr = (hits.get(uid) || []).filter((t) => now - t < windowMs);
  arr.push(now);
  hits.set(uid, arr);
  return arr.length > max;
}

// ---------- encryption of stored private keys ----------
const toB64 = (u8: Uint8Array) => { let s = ''; u8.forEach((b) => { s += String.fromCharCode(b); }); return btoa(s); };
const fromB64 = (b64: string) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
async function aesKey(): Promise<CryptoKey> {
  if (KEY_SECRET.length < 32) throw new Error('The function secret KEY_ENC_SECRET is missing or too short (use at least 32 random characters).');
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(KEY_SECRET));
  return crypto.subtle.importKey('raw', hash, 'AES-GCM', false, ['encrypt', 'decrypt']);
}
async function encrypt(plain: string, accountId: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(accountId) }, await aesKey(), new TextEncoder().encode(plain)));
  const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12);
  return toB64(out);
}
async function decrypt(b64: string, accountId: string): Promise<string> {
  const all = fromB64(b64);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: all.slice(0, 12), additionalData: new TextEncoder().encode(accountId) }, await aesKey(), all.slice(12));
  return new TextDecoder().decode(plain);
}

// ---------- Intersight request signing (HTTP Signature, draft-cavage) ----------
const dlen = (n: number) => (n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255]);
const der = (tag: number, ...parts: any[]) => { const c = parts.flat(); return [tag, ...dlen(c.length), ...c]; };
function wrapPkcs8(kind: 'rsa' | 'ec', raw: Uint8Array): Uint8Array {
  const rsa = [0x06, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1, 1, 5, 0];
  const ec = [0x06, 7, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 2, 1, 0x06, 8, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 3, 1, 7];
  return new Uint8Array(der(0x30, [2, 1, 0], der(0x30, kind === 'rsa' ? rsa : ec), der(4, [...raw])));
}
type Signer = { type: 'rsa' | 'ec'; key: CryptoKey };
async function importSigner(pem: string): Promise<Signer> {
  const m = pem.match(/-----BEGIN ([A-Z ]+)-----([\s\S]+?)-----END/);
  if (!m) throw new Error('Secret key is not valid PEM');
  const raw = fromB64(m[2].replace(/\s+/g, ''));
  const RSA = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, EC = { name: 'ECDSA', namedCurve: 'P-256' };
  // PKCS#8 first (whatever the PEM label says), then raw SEC1 / PKCS#1 wrapped into PKCS#8
  const tries: Array<() => { type: 'rsa' | 'ec'; alg: any; der: Uint8Array }> = [
    () => ({ type: 'ec', alg: EC, der: raw }), () => ({ type: 'rsa', alg: RSA, der: raw }),
    () => ({ type: 'ec', alg: EC, der: wrapPkcs8('ec', raw) }), () => ({ type: 'rsa', alg: RSA, der: wrapPkcs8('rsa', raw) }),
  ];
  for (const t of tries) {
    const c = t();
    try { return { type: c.type, key: await crypto.subtle.importKey('pkcs8', c.der, c.alg, false, ['sign']) }; } catch { /* next */ }
  }
  throw new Error('Could not import the secret key (expected an RSA or P-256 EC key)');
}
function rawToDer(sig: Uint8Array): Uint8Array {
  const h = sig.length / 2;
  const int = (b: Uint8Array) => { let i = 0; while (i < b.length - 1 && b[i] === 0) i++; const a = [...b.slice(i)]; if (a[0] & 128) a.unshift(0); return der(2, a); };
  return new Uint8Array(der(0x30, int(sig.slice(0, h)), int(sig.slice(h))));
}
async function intersight(host: string, keyId: string, s: Signer, method: string, path: string, bodyStr: string): Promise<{ status: number; body: any }> {
  const enc = new TextEncoder();
  const date = new Date().toUTCString();
  const digest = 'SHA-256=' + toB64(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(bodyStr))));
  const ct = 'application/json';
  const full = '/api/v1' + path;
  const str = `(request-target): ${method.toLowerCase()} ${full}\nhost: ${host}\ndate: ${date}\ndigest: ${digest}\ncontent-type: ${ct}`;
  const sig = s.type === 'rsa'
    ? new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', s.key, enc.encode(str)))
    : rawToDer(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, s.key, enc.encode(str))));
  const auth = `Signature keyId="${keyId}",algorithm="${s.type === 'rsa' ? 'rsa-sha256' : 'hs2019'}",headers="(request-target) host date digest content-type",signature="${toB64(sig)}"`;
  const r = await fetch(`https://${host}${full}`, {
    method, body: bodyStr || undefined, redirect: 'error',
    headers: { Authorization: auth, Date: date, Digest: digest, 'Content-Type': ct, Accept: 'application/json' },
  });
  const txt = await r.text();
  let body: any; try { body = JSON.parse(txt); } catch { body = txt.slice(0, 2000); }
  return { status: r.status, body };
}

// ---------- what the app may ask Intersight ----------
const READ_OK = /^\/(iam|license)\/[A-Za-z0-9_.\/-]*(\?[A-Za-z0-9_\-.~%$=&,'()*+:@!\/]*)?$/;
const WRITE_OK: Array<[string, RegExp]> = [
  ['POST', /^\/iam\/Permissions$/], ['PATCH', /^\/iam\/Permissions\/[0-9a-f]{24}$/],
  ['POST', /^\/iam\/Users$/], ['PATCH', /^\/iam\/Users\/[0-9a-f]{24}$/], ['DELETE', /^\/iam\/Users\/[0-9a-f]{24}$/],
];
const pathSafe = (p: string) => typeof p === 'string' && p.length < 2000 && !p.includes('..') && !p.includes('//') && !p.includes('\\') && !/[\x00-\x1f\s]/.test(p);

// ---------- account helpers ----------
const keyCache = new Map<string, { enc: string; signer: Signer }>();
async function loadAccount(accountId: string): Promise<{ acc: any; signer: Signer; pem?: string }> {
  const { data: acc } = await db.from('accounts').select('id,name,host,key_id,auto_name,info').eq('id', accountId).maybeSingle();
  if (!acc) throw new HttpError(404, 'Account not found');
  const { data: sec } = await db.from('account_secrets').select('private_key_enc').eq('account_id', accountId).maybeSingle();
  if (!sec) throw new HttpError(404, 'This account has no stored key');
  if (!HOSTS.includes(String(acc.host).toLowerCase())) throw new HttpError(400, 'This Intersight host is not allowed (INTERSIGHT_HOSTS).');
  const c = keyCache.get(accountId);
  if (c && c.enc === sec.private_key_enc) return { acc, signer: c.signer };
  const pem = await decrypt(sec.private_key_enc, accountId);
  const signer = await importSigner(pem);
  keyCache.set(accountId, { enc: sec.private_key_enc, signer });
  return { acc, signer, pem };
}
class HttpError extends Error { constructor(public status: number, msg: string) { super(msg); } }

// reads account name / owner / key / license (same lookups the desktop version made)
async function gatherInfo(host: string, keyId: string, s: Signer): Promise<{ info: any; apiExpiry: string | null; accountName: string }> {
  const [, userMoid, keyMoid] = keyId.split('/');
  const [ac, us, ky, lic] = await Promise.allSettled([
    intersight(host, keyId, s, 'GET', '/iam/Accounts?$top=1', ''),
    intersight(host, keyId, s, 'GET', '/iam/Users/' + userMoid, ''),
    intersight(host, keyId, s, 'GET', '/iam/ApiKeys/' + keyMoid, ''),
    intersight(host, keyId, s, 'GET', '/license/LicenseInfos?$top=1', ''),
  ]);
  if (ac.status === 'rejected') throw ac.reason;
  if (ac.value.status >= 400) throw new HttpError(400, `Intersight rejected the key (${ac.value.status}): ${(ac.value.body && ac.value.body.message) || 'login failed'}`);
  const acct = ac.value.body?.Results?.[0] || {};
  const info: any = { accountName: acct.Name, accountMoid: acct.Moid };
  let apiExpiry: string | null = null;
  const ok = (x: any) => x.status === 'fulfilled' && x.value.status < 400 ? x.value.body : null;
  const u = ok(us); if (u) { info.userEmail = u.Email; info.userName = u.Name || [u.FirstName, u.LastName].filter(Boolean).join(' '); }
  const k = ok(ky);
  if (k) {
    info.keyPurpose = k.Purpose; info.keyName = k.Name; info.keyStatus = k.AdminStatus;
    for (const [n, v] of Object.entries(k)) {
      if (/expir/i.test(n) && typeof v === 'string' && !isNaN(Date.parse(v)) && !v.startsWith('0001')) { apiExpiry = new Date(v).toISOString(); break; }
    }
  }
  const l = ok(lic)?.Results?.[0]; if (l) info.license = [l.LicenseType, l.LicenseState].filter(Boolean).join(' / ');
  return { info, apiExpiry, accountName: acct.Name || '' };
}

const ACC_COLS = 'id,name,auto_name,host,key_id,never_expires,manual_expiry,api_expiry,info,last_connected_at,created_at';

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsFor(req) });
  if (req.method !== 'POST') return reply(req, { error: 'POST only' }, 405);
  let body: any;
  try { body = await req.json(); } catch { return reply(req, { error: 'Bad request' }, 400); }
  const action = String(body.action || '');

  // ----- who is calling: a signed-in user with an active profile, nobody else -----
  const authHeader = req.headers.get('authorization') || '';
  const jwt = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
  if (!jwt || jwt.startsWith('sb_')) return reply(req, { error: 'Sign in first.' }, 401);
  const { data: u } = await db.auth.getUser(jwt);
  const uid: string | null = (u && u.user && u.user.id) || null;
  if (!uid) return reply(req, { error: 'Sign in first.' }, 401);
  const { data: prof, error: profErr } = await db.from('profiles').select('role,active').eq('id', uid).maybeSingle();
  if (profErr) return reply(req, { error: 'The function could not read the profiles table: ' + profErr.message + ' (check that the SQL setup ran, and that SUPABASE_SERVICE_ROLE_KEY is available to the function).' }, 500);
  if (!prof) return reply(req, { error: 'This user has no profile (no access). Create it with the admin commands in the README.' }, 403);
  if (!prof.active) return reply(req, { error: 'This user is disabled.' }, 403);
  const role: string = prof.role;
  if (limited(uid)) return reply(req, { error: 'Too many requests. Wait a minute.' }, 429);
  const ip = req.headers.get('cf-connecting-ip') || (req.headers.get('x-forwarded-for') || '').split(',')[0].trim() || null;
  const agent = req.headers.get('user-agent');
  const audit = (a: string, target: string, details: string) =>
    db.rpc('service_log', { p_uid: uid, p_action: a, p_target: target, p_details: details, p_ip: ip, p_agent: agent });
  const canWrite = role === 'admin' || role === 'operator';

  try {
    // ================= add_account =================
    if (action === 'add_account') {
      if (!canWrite) return reply(req, { error: 'Your role cannot add accounts.' }, 403);
      const host = String(body.host || 'intersight.com').trim().toLowerCase();
      const keyId = String(body.key_id || '').trim();
      const pem = String(body.pem || '').trim();
      if (!HOSTS.includes(host)) return reply(req, { error: `Host "${host}" is not allowed. Allowed: ${HOSTS.join(', ')}` }, 400);
      if (!/^[0-9a-f]{24}\/[0-9a-f]{24}\/[0-9a-f]{24}$/.test(keyId)) return reply(req, { error: 'The API Key ID must look like accountMoid/userMoid/keyMoid.' }, 400);
      if (pem.length < 100 || pem.length > 8000 || !pem.includes('-----BEGIN')) return reply(req, { error: 'The secret key must be the PEM text.' }, 400);
      const { data: dup } = await db.from('accounts').select('id').eq('key_id', keyId).maybeSingle();
      if (dup) return reply(req, { error: 'This API key is already added.' }, 409);
      const signer = await importSigner(pem);
      const g = await gatherInfo(host, keyId, signer);          // proves the key works before anything is stored
      const id = crypto.randomUUID();
      const given = String(body.name || '').trim().slice(0, 120);
      const manual = /^\d{4}-\d{2}-\d{2}$/.test(String(body.manual_expiry || '')) ? body.manual_expiry : null;
      const ins = await db.from('accounts').insert({
        id, name: given || g.accountName || 'Intersight account', auto_name: !given, host, key_id: keyId,
        never_expires: body.never_expires === true, manual_expiry: manual, api_expiry: g.apiExpiry, info: g.info,
        last_connected_at: new Date().toISOString(), created_by: uid,
      }).select(ACC_COLS).single();
      if (ins.error) return reply(req, { error: 'Could not save the account: ' + ins.error.message }, 500);
      const sec = await db.from('account_secrets').insert({ account_id: id, private_key_enc: await encrypt(pem, id), saved_by: uid });
      if (sec.error) { await db.from('accounts').delete().eq('id', id); return reply(req, { error: 'Could not store the key: ' + sec.error.message }, 500); }
      await db.from('usage_tracking').insert({ account_id: id, updated_by: uid });
      await audit('account.add', ins.data.name, `host ${host}, key owner ${g.info.userEmail || '?'}`);
      return reply(req, { ok: true, account: ins.data });
    }

    // ================= refresh_info =================
    if (action === 'refresh_info') {
      const { acc, signer } = await loadAccount(String(body.account_id || ''));
      const g = await gatherInfo(acc.host, acc.key_id, signer);
      const patch: any = { info: g.info, api_expiry: g.apiExpiry, last_connected_at: new Date().toISOString() };
      if (acc.auto_name && g.accountName && g.accountName !== acc.name) patch.name = g.accountName;
      const upd = await db.from('accounts').update(patch).eq('id', acc.id).select(ACC_COLS).single();
      if (upd.error) return reply(req, { error: upd.error.message }, 500);
      return reply(req, { ok: true, account: upd.data });
    }

    // ================= call =================
    if (action === 'call') {
      const method = String(body.method || 'GET').toUpperCase();
      const path = String(body.path || '');
      if (!pathSafe(path)) return reply(req, { error: 'Bad path.' }, 400);
      const isRead = method === 'GET';
      if (isRead) { if (!READ_OK.test(path)) return reply(req, { error: 'This path is not allowed.' }, 403); }
      else {
        if (!canWrite) return reply(req, { error: 'Your role is read-only.' }, 403);
        const bare = path.split('?')[0];
        if (path.includes('?') || !WRITE_OK.some(([m, re]) => m === method && re.test(bare))) return reply(req, { error: 'This change is not allowed.' }, 403);
      }
      let bodyStr = '';
      if (!isRead && method !== 'DELETE') {
        bodyStr = JSON.stringify(body.body ?? {});
        if (bodyStr.length > 100_000) return reply(req, { error: 'Body too large.' }, 413);
      }
      const { acc, signer } = await loadAccount(String(body.account_id || ''));
      const res = await intersight(acc.host, acc.key_id, signer, method, path, bodyStr);
      if (!isRead) {
        const who = body.body && typeof body.body.Email === 'string' ? ' ' + String(body.body.Email).slice(0, 120) : '';
        await audit('intersight.' + method.toLowerCase(), acc.name, `${path}${who} -> ${res.status}`);
      }
      return reply(req, { ok: true, status: res.status, body: res.body });
    }

    // ================= reveal_key (admin only) =================
    if (action === 'reveal_key') {
      if (role !== 'admin') return reply(req, { error: 'Only an admin can view an API key.' }, 403);
      const { acc } = await loadAccount(String(body.account_id || ''));
      const { data: sec } = await db.from('account_secrets').select('private_key_enc').eq('account_id', acc.id).maybeSingle();
      const pem = await decrypt(sec.private_key_enc, acc.id);
      await audit('account.key_reveal', acc.name, 'private key shown to the admin');
      return reply(req, { ok: true, key_id: acc.key_id, host: acc.host, pem });
    }

    return reply(req, { error: 'Unknown action' }, 400);
  } catch (e: any) {
    if (e instanceof HttpError) return reply(req, { error: e.message }, e.status);
    return reply(req, { error: String((e && e.message) || e) }, 500);
  }
});
