// Chỉ hiển thị câu có sẵn trong danh sách, không bao giờ in giá trị reason ra trang
const MESSAGES = {
  unauthenticated: 'Bạn cần đăng nhập để vào khu vực nội bộ.',
  invalid_token: 'Phiên đăng nhập không hợp lệ hoặc đã hết hạn, vui lòng đăng nhập lại.',
  oauth_cancelled: 'Bạn đã hủy đăng nhập bằng GitHub.',
  token_failed: 'Không đăng nhập được với GitHub, vui lòng thử lại.',
  invalid_state: 'Yêu cầu đăng nhập đã hết hạn hoặc không hợp lệ, vui lòng bấm đăng nhập lại.',
};

export async function onRequestGet({ request, next }) {
  const reason = new URL(request.url).searchParams.get('reason');
  const res = await next();
  if (!Object.hasOwn(MESSAGES, reason ?? '')) return res;
  return new HTMLRewriter()
    .on('#message', { element(el) { el.setInnerContent(MESSAGES[reason]); } })
    .transform(res);
}
