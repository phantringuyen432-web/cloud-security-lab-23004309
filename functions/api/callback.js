import { signJwt, getCookie } from '../_lib/auth.js';

export async function onRequestGet({ request, env }) {
  const url = new URL(request.url);
    // state chỉ dùng một lần: callback xóa cookie oauth_state khi trả về
  const clearState = 'oauth_state=; Path=/api/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=0';
  const fail = (reason) => new Response(null, {
    status: 302,
    headers: {
      Location: new URL(`/login.html?reason=${reason}`, url).toString(),
      'Set-Cookie': clearState,
      'Cache-Control': 'no-store',
    },
  });

  const code = url.searchParams.get('code');
  if (!code) return fail('oauth_cancelled');

  // Từ chối nếu state trên URL không khớp state trong cookie
  const state = url.searchParams.get('state');
  const saved = getCookie(request, 'oauth_state');
  if (!state || !saved || state !== saved) return fail('invalid_state');

  if (!env.SESSION_SECRET) return fail('token_failed');

  let login;
  try {
    // Đổi code lấy access token
    const tokenRes = await fetch('https://github.com/login/oauth/access_token', {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_id: env.GITHUB_CLIENT_ID,
        client_secret: env.GITHUB_CLIENT_SECRET,
        code,
        redirect_uri: new URL('/api/callback', url).toString(),
      }),
    });
    const { access_token } = await tokenRes.json();
    if (!access_token) return fail('token_failed');

    // Hỏi GitHub để biết username
    const userRes = await fetch('https://api.github.com/user', {
      headers: {
        Authorization: `Bearer ${access_token}`,
        Accept: 'application/vnd.github+json',
        'User-Agent': 'cloud-security-lab2', // GitHub API bắt buộc
      },
    });
    if (!userRes.ok) return fail('token_failed');
    ({ login } = await userRes.json());
  } catch {
    return fail('token_failed');
  }

  // Tạo phiên đăng nhập, hạn 1 giờ
  const now = Math.floor(Date.now() / 1000);
  const jwt = await signJwt(
    { username: login, provider: 'github', iat: now, exp: now + 3600 },
    env.SESSION_SECRET);

    const headers = new Headers({ Location: '/admin/', 'Cache-Control': 'no-store' });
  headers.append('Set-Cookie',
    `cf_lab_session=${jwt}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=3600`);
  headers.append('Set-Cookie', clearState);
  return new Response(null, { status: 302, headers });
}
