const enc = new TextEncoder();
const dec = new TextDecoder();
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Uint8Array.from(
  atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const hmacKey = (secret) => crypto.subtle.importKey(
  'raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' },
  false, ['sign', 'verify']);
const part = (obj) => b64u(enc.encode(JSON.stringify(obj)));

// Tạo JWT ký HS256
export async function signJwt(payload, secret) {
  const data = `${part({ alg: 'HS256', typ: 'JWT' })}.${part(payload)}`;
  const sig = await crypto.subtle.sign('HMAC', await hmacKey(secret), enc.encode(data));
  return `${data}.${b64u(sig)}`;
}

// Kiểm tra chữ ký và hạn dùng, sai thì trả null
export async function verifyJwt(token, secret) {
  try {
    const [h, p, s, extra] = token.split('.');
    if (!s || extra !== undefined) return null;
    if (JSON.parse(dec.decode(unb64u(h))).alg !== 'HS256') return null;
    const ok = await crypto.subtle.verify(
      'HMAC', await hmacKey(secret), unb64u(s), enc.encode(`${h}.${p}`));
    if (!ok) return null;
    const data = JSON.parse(dec.decode(unb64u(p)));
    const now = Math.floor(Date.now() / 1000);
    if (typeof data.exp !== 'number' || data.exp <= now) return null;
    return typeof data.username === 'string' ? data : null;
  } catch {
    return null;
  }
}

export function getCookie(request, name) {
  const all = request.headers.get('Cookie') || '';
  const hit = all.split(';').map((c) => c.trim()).find((c) => c.startsWith(name + '='));
  return hit ? hit.slice(name.length + 1) : null;
}

export const parseList = (v) =>
  (v || '').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean);
