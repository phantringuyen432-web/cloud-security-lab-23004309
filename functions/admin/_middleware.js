import { verifyJwt, getCookie, parseList } from '../_lib/auth.js';

const escapeHtml = (s) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function forbidden(username) {
  const html = `<!doctype html><html lang="vi"><head><meta charset="utf-8">
<title>403 - Không có quyền</title><link rel="stylesheet" href="/style.css"></head>
<body><h1>403 - Không có quyền truy cập</h1>
<p>Tài khoản ${escapeHtml(username)} không được phép.</p>
<p><a href="/api/logout">Đăng xuất</a></p>
<footer>PHAN TRÍ NGUYÊN - 23004309</footer></body></html>`;
  return new Response(html, {
    status: 403,
    headers: { 'Content-Type': 'text/html; charset=utf-8' },
  });
}

export async function onRequest({ request, env, next }) {
  const toLogin = (reason) => Response.redirect(
    new URL(`/login.html?reason=${reason}`, request.url).toString(), 302);

  const token = getCookie(request, 'cf_lab_session');
  if (!token) return toLogin('unauthenticated');
  if (!env.SESSION_SECRET) return toLogin('invalid_token'); // thiếu khóa thì chặn
  const user = await verifyJwt(token, env.SESSION_SECRET);  // xác thực (AuthN)
  if (!user) return toLogin('invalid_token');
  const allowed = parseList(env.ALLOWED_USERS);             // phân quyền (AuthZ)
  if (!allowed.includes(user.username.toLowerCase())) return forbidden(user.username);
  return next();
}
