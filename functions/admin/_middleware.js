import { verifyJwt, getCookie, parseList } from '../_lib/auth.js';

// _headers không áp dụng cho phản hồi do Function tự tạo (302, 403)
const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'none'; style-src 'self' https://fonts.googleapis.com https://cdnjs.cloudflare.com; font-src https://fonts.gstatic.com; img-src 'self' https://placehold.co; connect-src https://cdnjs.cloudflare.com; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cache-Control': 'no-store',
};

function secure(res) {
  const out = new Response(res.body, res); // bản sao để sửa được header
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) out.headers.set(k, v);
  return out;
}

const escapeHtml = (s) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function forbidden(username, reason = `Tài khoản ${escapeHtml(username)} không được phép.`) {
  const html = `<!doctype html><html lang="vi"><head><meta charset="utf-8">
<title>403 - Không có quyền</title><link rel="stylesheet" href="/style.css"></head>
<body><h1>403 - Không có quyền truy cập</h1>
<p>${reason}</p>
<p><a href="/api/logout">Đăng xuất</a></p>
<footer>PHAN TRÍ NGUYÊN - 23004309</footer></body></html>`;
  return new Response(html, {
    status: 403,
    headers: { 'Content-Type': 'text/html; charset=utf-8' },
  });
}

async function guard({ request, env, next, data }) {
  const toLogin = (reason) => Response.redirect(
    new URL(`/login.html?reason=${reason}`, request.url).toString(), 302);

  const token = getCookie(request, 'cf_lab_session');
  if (!token) return toLogin('unauthenticated');
  if (!env.SESSION_SECRET) return toLogin('invalid_token'); // thiếu khóa thì chặn
  const user = await verifyJwt(token, env.SESSION_SECRET);  // xác thực (AuthN)
  if (!user) return toLogin('invalid_token');
  const allowed = parseList(env.ALLOWED_USERS);             // phân quyền (AuthZ)
  if (!allowed.includes(user.username.toLowerCase())) return forbidden(user.username);
      const country = request.cf?.country; // không xác định được thì từ chối
  if (!country || !parseList(env.ALLOWED_COUNTRY).includes(country.toLowerCase())) {
    return forbidden(user.username, 'Không được truy cập từ khu vực này.');
  }
    const path = data.path;
  if (path === '/admin/quan-tri' || path.startsWith('/admin/quan-tri/')) {
    const admins = parseList(env.ADMIN_USERS);
    if (!admins.includes(user.username.toLowerCase())) return forbidden(user.username);
  }
  return next();
}
export async function onRequest(context) {
  return secure(await guard(context));
}
