// Chuyển người dùng sang trang Authorize của GitHub
export function onRequestGet({ request, env }) {
  const url = new URL('https://github.com/login/oauth/authorize');
  url.searchParams.set('client_id', env.GITHUB_CLIENT_ID);
  url.searchParams.set('redirect_uri', new URL('/api/callback', request.url).toString());
  url.searchParams.set('scope', 'read:user');
  return Response.redirect(url.toString(), 302);
}
