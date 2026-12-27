const REVIEW_KEY = 'tt_admin_access_review';

export function clearAccessReview() {
  try {
    sessionStorage.removeItem(REVIEW_KEY);
  } catch (_) {
    // Storage may be disabled.
  }
}

export function readAccessReview(accountId) {
  if (!accountId) return [];
  try {
    const review = JSON.parse(sessionStorage.getItem(REVIEW_KEY));
    if (review?.accountId !== accountId || !Array.isArray(review.notices))
      return [];
    return review.notices.filter(
      item =>
        item?.id &&
        typeof item.name === 'string' &&
        (item.count == null ||
          (Number.isInteger(item.count) && typeof item.shown === 'string'))
    );
  } catch (_) {
    return [];
  }
}

export function saveAccessReview(accountId, notices) {
  if (!accountId) return;
  try {
    if (!notices.length) {
      clearAccessReview();
      return;
    }
    sessionStorage.setItem(REVIEW_KEY, JSON.stringify({ accountId, notices }));
  } catch (_) {
    // Keep showing the in-memory notice when storage is unavailable.
  }
}
