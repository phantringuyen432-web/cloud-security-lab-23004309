import { onRequest as guardAdmin } from './admin/_middleware.js';

function normalizePath(pathname) {
  let p = pathname;
  for (let i = 0; i < 5; i++) {
    const d = decodeURIComponent(p);
    if (d === p) break;
    p = d;
  }
  const out = [];
  for (const seg of p.replace(/\\/g, '/').split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') out.pop();
    else out.push(seg);
  }
  return '/' + out.join('/').toLowerCase();
}

export function onRequest(context) {
  let path;
  try {
    path = normalizePath(new URL(context.request.url).pathname);
  } catch {
    return new Response('Bad Request', { status: 400 });
  }
  context.data.path = path; // đường dẫn đã chuẩn hóa
  if (path === '/admin' || path.startsWith('/admin/')) return guardAdmin(context);
  return context.next();
}
