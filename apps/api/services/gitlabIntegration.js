"use strict";

const { assertOutboundUrl } = require("@tokentimer/config/network");
const axios = require("axios");
const {
  tryParseDate,
  formatDateYmd,
  CREDENTIALED_AXIOS_REDIRECTS,
  joinIntegrationApiUrl,
} = require("./integrationUtils");
const { logger } = require("../utils/logger");

function isGitLabDotComHost(hostname) {
  const host = String(hostname || "").toLowerCase();
  return host === "gitlab.com" || host === "www.gitlab.com";
}

async function gitlabRequest({
  baseUrl,
  token,
  method = "GET",
  path,
  params = {},
  timeout = 120000, // Default 120s for regular requests (after initial connection)
  includeResponse = false,
}) {
  const url = joinIntegrationApiUrl(
    baseUrl,
    path.startsWith("/") ? path : `/${path}`,
  );
  const headers = {
    "PRIVATE-TOKEN": token,
    "Content-Type": "application/json",
    Accept: "application/json",
  };

  const config = {
    method,
    url,
    headers,
    params: method === "GET" ? params : undefined,
    data: method !== "GET" ? params : undefined,
    timeout, // Use provided timeout (allows shorter timeout for initial connection check)
    ...CREDENTIALED_AXIOS_REDIRECTS,
  };

  try {
    assertOutboundUrl(url, { proxyMode: "axios" });
    const response = await axios(config);
    return includeResponse ? response : response.data;
  } catch (error) {
    if (error.response) {
      const status = error.response.status;
      const responseData = error.response.data;

      // Build a user-friendly error message based on status code
      let userMessage;
      if (status >= 300 && status < 400) {
        userMessage =
          `GitLab API redirected the request (HTTP ${status}). Use the canonical HTTPS GitLab instance URL, including any installation path. Redirects are not followed when sending credentials.`;
      } else if (status === 401) {
        userMessage =
          responseData?.message ||
          'Authentication failed. Token is invalid or expired. Generate a new Personal Access Token with "read_api" scope.';
      } else if (status === 403) {
        userMessage =
          responseData?.message ||
          'Permission denied. Ensure your token has "read_api" scope and you have access to the requested resources.';
      } else if (status === 404) {
        userMessage =
          responseData?.message ||
          "Not a valid GitLab instance. Ensure the URL points to a GitLab server (e.g., https://gitlab.com or your self-hosted GitLab URL).";
      } else if (status === 429) {
        userMessage =
          responseData?.message ||
          "Rate limit exceeded. Please wait a moment and try again.";
      } else if (status >= 500) {
        userMessage =
          responseData?.message ||
          "GitLab server error. Please try again later or contact your GitLab administrator.";
      } else {
        userMessage =
          responseData?.message ||
          responseData?.error ||
          `Request failed with status ${status}`;
      }

      const err = new Error(userMessage);
      err.status = status >= 300 && status < 400 ? 502 : status;
      err.body = responseData;

      // Use debug level for expected permission errors (401/403/404), warn for unexpected errors
      if ([401, 403, 404].includes(status)) {
        logger.debug("GitLab API request permission denied (expected)", {
          method,
          path,
          status,
          baseUrl: baseUrl.replace(/\/\/[^@]+@/, "//***@"), // Mask credentials in URL
        });
      } else {
        logger.warn("GitLab API request failed", {
          method,
          path,
          status,
          baseUrl: baseUrl.replace(/\/\/[^@]+@/, "//***@"), // Mask credentials in URL
        });
      }
      throw err;
    }
    // Network/connection errors - provide more context
    logger.error("GitLab API request error", {
      method,
      path,
      error: error.message,
      code: error.code,
      baseUrl: baseUrl.replace(/\/\/[^@]+@/, "//***@"),
    });

    // Enhance error with better user-facing message
    if (error.code === "ECONNREFUSED") {
      const err = new Error(
        "Connection refused: GitLab instance actively rejected the connection. This typically means:\n• Wrong URL or port\n• GitLab service is not running\n• Firewall blocking the specific port\n\nPlease verify the URL (including protocol and port) and ensure GitLab is running.",
      );
      err.code = "ECONNREFUSED";
      throw err;
    }
    if (error.code === "ENOTFOUND") {
      const err = new Error(
        "DNS resolution failed: Cannot find the GitLab instance. This could mean:\n• Invalid hostname or domain\n• DNS server issues\n• Network connectivity problems\n\nPlease verify the URL is correct and that DNS is properly configured.",
      );
      err.code = "ENOTFOUND";
      throw err;
    }
    if (error.code === "ETIMEDOUT" || error.code === "ECONNABORTED") {
      const err = new Error(
        "Connection timeout: GitLab instance is not responding. This usually indicates:\n• Firewall blocking the connection\n• GitLab instance is unreachable or down\n• Network routing issues\n\nPlease verify the URL, check firewall rules, and ensure the instance is accessible from this server.",
      );
      err.code = error.code;
      throw err;
    }
    if (error.code === "ECONNRESET" || error.code === "EPIPE") {
      const err = new Error(
        "Connection reset: The network connection was interrupted. This may indicate:\n• Firewall dropping connections\n• Network instability\n• Proxy or load balancer issues\n\nPlease check network stability and firewall configuration.",
      );
      err.code = error.code;
      throw err;
    }
    if (error.code === "EAI_AGAIN") {
      const err = new Error(
        "DNS resolution failed: Temporary DNS lookup failure. This could mean:\n• DNS server temporarily unavailable\n• Network connectivity issues\n• DNS resolver overloaded\n\nPlease retry in a moment or check your DNS configuration.",
      );
      err.code = "EAI_AGAIN";
      throw err;
    }

    throw error;
  }
}

// Helper function to detect if a username looks like a service account
// Returns true if the username appears to be a service/bot account
function isServiceAccount(username) {
  if (!username || typeof username !== "string") return false;

  const lowerUsername = username.toLowerCase();
  const serviceKeywords = [
    "bot",
    "service",
    "deploy",
    "ci",
    "cd",
    "automation",
    "pipeline",
    "runner",
    "gitlab-",
    "system",
    "admin-token",
    "api-",
    "token-",
    "app-",
    "svc-",
    "sa-",
  ];

  return serviceKeywords.some((keyword) => lowerUsername.includes(keyword));
}

function readListHeader(headers, name) {
  return headers?.get?.(name) ?? Object.entries(headers || {})
    .find(([key]) => key.toLowerCase() === name)?.[1];
}

function paginationNumber(value) {
  if (value == null) return undefined;
  if (!/^\d+$/.test(String(value)) || !Number.isSafeInteger(Number(value))) {
    throw new Error("GitLab returned invalid pagination headers");
  }
  return Number(value);
}

function linkNextPage(link) {
  if (typeof link !== "string") return undefined;
  let page;
  for (const [, target, attributes] of link.matchAll(/<([^>]+)>([^<]*)/g)) {
    if (!/;\s*rel\s*=\s*(?:"next"|next)(?:\s|,|;|$)/i.test(attributes)) continue;
    // Only consume the page number. The next request still uses the original
    // validated host, endpoint and filters, never a URL supplied by the server.
    const nextPage = new URL(target, "https://gitlab.invalid").searchParams.get("page");
    if (nextPage == null) throw new Error("GitLab returned an invalid next-page link");
    const advertisedPage = paginationNumber(nextPage);
    if (page != null && page !== advertisedPage) throw new Error("GitLab returned conflicting next-page links");
    page = advertisedPage;
  }
  return page;
}

// Retain already seen items when a list fails partway through. `truncated`
// reports a scan limit; `error` reports a page that could not be trusted.
async function collectGitLabList({ baseUrl, token, path, params = {}, maxItems = 2000 }) {
  const items = [];
  const seen = new Set();
  const perPage = Math.min(100, maxItems);
  let expectedPages;
  let expectedTotal;
  let promisedThrough = 0;
  try {
    for (let page = 1; page <= 100; page++) {
      const { data, headers } = await gitlabRequest({ baseUrl, token, path,
        params: { ...params, page, per_page: perPage }, includeResponse: true });
      if (!Array.isArray(data)) throw new Error("GitLab listing returned an invalid page");
      let invalidItems = false;
      for (const item of data.slice(0, perPage)) {
        const id = item?.id;
        if ((typeof id !== "number" && typeof id !== "string") ||
          !/^[1-9]\d*$/.test(String(id)) || seen.has(String(id))) {
          invalidItems = true;
          continue;
        }
        seen.add(String(id));
        if (items.length < maxItems) items.push(item);
      }

      const pageHeader = paginationNumber(readListHeader(headers, "x-page"));
      const pageSize = paginationNumber(readListHeader(headers, "x-per-page")) ?? perPage;
      const nextHeader = readListHeader(headers, "x-next-page");
      const nextPage = nextHeader === "" ? undefined : paginationNumber(nextHeader);
      const nextLink = linkNextPage(readListHeader(headers, "link"));
      const totalPages = paginationNumber(readListHeader(headers, "x-total-pages"));
      const total = paginationNumber(readListHeader(headers, "x-total"));
      const inconsistentTotals =
        (expectedPages != null && totalPages != null && expectedPages !== totalPages) ||
        (expectedTotal != null && total != null && expectedTotal !== total);
      expectedPages ??= totalPages;
      expectedTotal ??= total;
      const hasNext = nextPage != null || nextLink != null || page < expectedPages || seen.size < expectedTotal;
      const confirmsEnd = nextHeader === "" || page >= expectedPages || seen.size === expectedTotal;
      if (
        invalidItems || inconsistentTotals || pageSize < 1 || pageSize > perPage || data.length > pageSize ||
        (pageHeader != null && pageHeader !== page) ||
        (nextPage != null && nextPage !== page + 1) || (nextLink != null && nextLink !== page + 1) ||
        (hasNext && confirmsEnd) || (!data.length && (hasNext || page <= promisedThrough)) || seen.size > expectedTotal ||
        (data.length && expectedPages != null && page > expectedPages)
      ) {
        throw new Error("GitLab pagination did not advance reliably");
      }
      if (!hasNext && (confirmsEnd || !data.length)) {
        return { items, truncated: seen.size > items.length };
      }
      if (hasNext) promisedThrough = page + 1;
      // A short headerless page leaves coverage unknown. Keep scanning while
      // the raw-item and page budgets allow an exhaustion check.
      if (items.length === maxItems && (hasNext || seen.size > items.length)) return { items, truncated: true };
    }
    return { items, truncated: true };
  } catch (error) {
    return { items, truncated: false, error };
  }
}

async function listProjects({ baseUrl, token, maxItems = 2000 }) {
  const { items: projects, ...coverage } = await collectGitLabList({ baseUrl, token,
    path: "/api/v4/projects", maxItems, params: {
      simple: true,
      // `owned:true` overrides membership filtering and omits group projects
      // where the user is a Maintainer rather than the owner.
      membership: true,
      min_access_level: 40,
    } });
  return { projects, ...coverage };
}

async function listGroups({ baseUrl, token, maxItems = 2000 }) {
  const { items: groups, ...coverage } = await collectGitLabList({ baseUrl, token,
    path: "/api/v4/groups", maxItems, params: { min_access_level: 40 } });
  return { groups, ...coverage };
}

async function* listPersonalAccessTokens({
  baseUrl,
  token,
  userId = null,
  state,
}) {
  const path = userId
    ? `/api/v4/users/${userId}/personal_access_tokens`
    : "/api/v4/personal_access_tokens";
  const seen = new Set();
  const perPage = 100;
  let expectedLastPage = 0;
  let expectedTotal;
  for (let page = 1; page <= 100; page++) {
    const { data, headers = {} } = await gitlabRequest({
      baseUrl,
      token,
      path,
      params: { page, per_page: perPage, ...(state ? { state } : {}) },
      includeResponse: true,
    });
    if (!Array.isArray(data)) {
      throw new Error("GitLab PAT listing returned an invalid page");
    }
    const fresh = data.filter((pat) => {
      if (pat?.id == null || seen.has(String(pat.id))) return false;
      seen.add(String(pat.id));
      return true;
    });
    if (fresh.length) yield fresh;

    const reportedPage = headers["x-page"];
    const reportedSize = headers["x-per-page"];
    const nextPage = headers["x-next-page"];
    const totalPages = headers["x-total-pages"];
    const total = headers["x-total"];
    const linkHasNext = /;\s*rel="?next"?/i.test(headers.link || "");
    if (
      fresh.length !== data.length ||
      data.length > perPage ||
      (reportedPage != null && Number(reportedPage) !== page) ||
      (reportedSize != null && Number(reportedSize) !== perPage) ||
      (nextPage != null && nextPage !== "" && Number(nextPage) !== page + 1) ||
      (totalPages != null && !/^\d+$/.test(String(totalPages))) ||
      (total != null && (!/^\d+$/.test(String(total)) ||
        (expectedTotal != null && Number(total) !== expectedTotal))) ||
      (!data.length && (
        (nextPage != null && nextPage !== "") ||
        linkHasNext ||
        page <= expectedLastPage ||
        (totalPages != null && Number(totalPages) >= page) ||
        (expectedTotal != null && seen.size !== expectedTotal)
      ))
    ) {
      throw new Error("GitLab PAT pagination did not advance reliably");
    }
    if (total != null) expectedTotal = Number(total);
    if (totalPages != null) expectedLastPage = Math.max(expectedLastPage, Number(totalPages));
    if ((nextPage != null && nextPage !== "") || linkHasNext) {
      expectedLastPage = Math.max(expectedLastPage, page + 1);
    }
    if (!data.length && expectedTotal != null && seen.size !== expectedTotal) {
      throw new Error("GitLab PAT listing did not match its reported total");
    }
    // A short page or missing continuation header alone cannot prove exhaustion.
    if (!data.length) return;
  }
  throw new Error("GitLab PAT pagination safety limit reached");
}

async function listUsers({ baseUrl, token, maxItems = 500, onError }) {
  const { items, error } = await collectGitLabList({ baseUrl, token,
    path: "/api/v4/users", maxItems, params: { active: true } });
  if (error) onError?.(error);
  return items;
}

function listProjectAccessTokens({ baseUrl, token, projectId, state, maxItems }) {
  return collectGitLabList({ baseUrl, token, maxItems,
    path: `/api/v4/projects/${projectId}/access_tokens`, params: state ? { state } : {} });
}

function listGroupAccessTokens({ baseUrl, token, groupId, state, maxItems }) {
  return collectGitLabList({ baseUrl, token, maxItems,
    path: `/api/v4/groups/${groupId}/access_tokens`, params: state ? { state } : {} });
}

function listDeployTokens({ baseUrl, token, projectId, maxItems }) {
  return collectGitLabList({ baseUrl, token, maxItems, path: `/api/v4/projects/${projectId}/deploy_tokens` });
}

function listPipelineTriggers({ baseUrl, token, projectId, maxItems = 1000 }) {
  return collectGitLabList({ baseUrl, token, maxItems, path: `/api/v4/projects/${projectId}/triggers` });
}

function listSSHKeys({ baseUrl, token, userId = null, maxItems }) {
  const path = userId ? `/api/v4/users/${userId}/keys` : "/api/v4/user/keys";
  return collectGitLabList({ baseUrl, token, maxItems, path });
}

function listWarning(error) {
  if (!error) return {};
  if ([401, 403, 404].includes(error.status)) {
    return { note: `A GitLab list was unavailable or access was denied (HTTP ${error.status}).`, status: error.status };
  }
  return { error: error.message, status: error.status };
}

async function scanGitLab({
  baseUrl,
  token,
  include = { tokens: true, keys: true },
  maxItems = 500,
  filters = {
    includePATs: true,
    includeProjectTokens: true,
    includeGroupTokens: true,
    includeDeployTokens: true,
    includeTriggerTokens: false,
    includeSSHKeys: true,
    excludeUserPATs: false,
    includeExpired: false,
    includeRevoked: false,
  },
}) {
  if (!baseUrl || !token) throw new Error("baseUrl and token are required");

  // Validate inputs
  if (typeof baseUrl !== "string" || baseUrl.length > 500) {
    throw new Error("Invalid baseUrl format");
  }
  if (typeof token !== "string" || token.length > 500) {
    throw new Error("Invalid token format");
  }
  if (!Number.isInteger(maxItems) || maxItems < 1 || maxItems > 2000) {
    throw new Error("maxItems must be between 1 and 2000");
  }

  // Normalize baseUrl
  const normalizedUrl = baseUrl.endsWith("/") ? baseUrl.slice(0, -1) : baseUrl;
  let parsedGitlab;
  try {
    parsedGitlab = new URL(normalizedUrl);
  } catch {
    throw new Error("Invalid baseUrl format");
  }
  const gitlabHost = parsedGitlab.hostname.toLowerCase();
  const isGitLabCloud = isGitLabDotComHost(gitlabHost);

  // The host anchors every GitLab token's provenance (see
  // sourceIdentity.js) so that two self-hosted GitLab instances with
  // colliding numeric user/project/group ids can never cross-delete each
  // other's tokens.
  const host = parsedGitlab.host;

  logger.info("Starting GitLab scan", {
    baseUrl: baseUrl.replace(/\/\/[^@]+@/, "//***@"),
    maxItems,
    isCloud: isGitLabCloud,
  });

  const items = [];
  const summary = [];
  const cleanupParentIds = {};
  let gitLabPatCoverage;
  const BATCH_SIZE = 10; // Concurrency limit for parallel API calls
  let currentUser = null;

  // Establish a usable identity before scanning any inventory scope. A failed
  // connection/auth check cannot be treated as a partial scan or a zero-item
  // PAT result, even when filters would skip the current user's PATs.
  try {
    currentUser = await gitlabRequest({
      baseUrl: normalizedUrl,
      token,
      method: "GET",
      path: "/api/v4/user",
      timeout: 15000,
    });
    if (!Number.isInteger(currentUser?.id) || currentUser.id <= 0) {
      const error = new Error(
        "Not a valid GitLab API response. Check the instance URL, including any installation path, and use a Personal Access Token with read_api scope.",
      );
      error.status = 502;
      throw error;
    }
    logger.info("GitLab user authenticated", {
      userId: currentUser.id,
      username: currentUser.username,
      isAdmin: currentUser.is_admin || false,
    });
  } catch (error) {
    logger.error("Failed to fetch GitLab user info", { error: error.message });
    throw error;
  }

  try {
    // NOTE: Personal Access Tokens scanning moved to after group/project tokens
    // to enable deduplication of bot user PATs

    // Scan Project Access Tokens first, then Group Access Tokens, then PATs
    // This order ensures we can identify bot users before scanning PATs

    // Scan Project Access Tokens
    // Note: Requires Maintainer/Owner role on projects. Feature introduced in GitLab 13.9.
    // read_api scope is sufficient - admin accounts will see all projects they have access to
    // Cloud: Always available | Self-hosted: May not be available on older versions or free tier
    // We only scan projects where user has min_access_level=40 (Maintainer) to reduce 401/403 errors
    if (include.tokens && filters.includeProjectTokens) {
      try {
        const { projects, truncated: projectsListTruncated, error: projectsListError } =
          await listProjects({
            baseUrl: normalizedUrl,
            token,
            maxItems: 1000,
          });
        let projectTokensCount = 0;
        let projectsScanned = 0;
        let projectsWithTokens = 0;
        let projectsFailed = 0;
        let projectsSkippedByCap = 0;
        let tokenListsTruncated = false;
        let listError = projectsListError;
        let skippedRevoked = 0;
        let skippedExpired = 0;

        logger.info("Scanning GitLab project access tokens", {
          totalProjects: projects.length,
        });

        for (let i = 0; i < projects.length; i += BATCH_SIZE) {
          if (items.length >= maxItems) {
            projectsSkippedByCap += projects.length - i;
            break;
          }
          const batch = projects.slice(i, i + BATCH_SIZE);

          await Promise.all(
            batch.map(async (project) => {
              if (items.length >= maxItems) {
                projectsSkippedByCap++;
                return;
              }
              projectsScanned++;
              try {
                const { items: projectTokens, truncated, error } = await listProjectAccessTokens({
                  baseUrl: normalizedUrl,
                  token,
                  projectId: project.id,
                  state: filters.includeRevoked ? undefined : "active",
                  maxItems,
                });
                if (error) {
                  projectsFailed++;
                  listError ??= error;
                }
                tokenListsTruncated ||= truncated;

                if (projectTokens.length > 0) projectsWithTokens++;

                for (const pt of projectTokens) {
                  if (items.length >= maxItems) {
                    tokenListsTruncated = true;
                    break;
                  }

                  // Skip revoked/inactive tokens unless includeRevoked filter is enabled
                  if (
                    !filters.includeRevoked &&
                    (pt.revoked === true || pt.active === false)
                  ) {
                    skippedRevoked++;
                    continue;
                  }

                  const expiresAt = pt.expires_at
                    ? tryParseDate(pt.expires_at)
                    : null;

                  // Skip expired tokens unless includeExpired filter is enabled
                  if (
                    expiresAt &&
                    expiresAt < new Date() &&
                    !filters.includeExpired
                  ) {
                    skippedExpired++;
                    continue;
                  }

                  items.push({
                    source: "gitlab-project-token",
                    sourceKind: "gitlab-project-token",
                    sourceObjectId: `${project.id}:${pt.id}`,
                    name: pt.name || `Project Access Token (${pt.id})`,
                    category: "key_secret",
                    type: "api_key",
                    description: pt.description || null,
                    expiration: expiresAt ? formatDateYmd(expiresAt) : null,
                    metric_expiration: pt.expires_at,
                    location: `gitlab:projects/${project.id}/access_tokens/${pt.id}`,
                    project_id: project.id,
                    project_name: project.name || project.path_with_namespace,
                    project_path: project.path_with_namespace || project.name || String(project.id),
                    scopes: pt.scopes || [],
                    created_at: pt.created_at || null,
                    last_used_at: pt.last_used_at || null,
                    // Add username if available in the response
                    token_username: pt.username || null,
                    // Store user_id to help identify bot users in PAT deduplication
                    token_user_id: pt.user_id || null,
                  });
                  projectTokensCount++;
                }
              } catch (error) {
                // A project we could see but couldn't read tokens for
                // (401/403/404) means this sub-scope did not actually see
                // every project's tokens -- count it so "complete" reflects
                // that, instead of silently treating it as "no tokens".
                projectsFailed++;
                listError ??= error;
              }
            }),
          );
        }
        logger.info("GitLab project tokens scan completed", {
          projectsScanned,
          projectsWithTokens,
          projectsFailed,
          tokensFound: projectTokensCount,
          skippedRevoked,
          skippedExpired,
        });
        const truncated =
          projectsListTruncated ||
          tokenListsTruncated ||
          projectsSkippedByCap > 0;
        cleanupParentIds["gitlab-project-token"] = projects.map(project => String(project.id));
        summary.push({
          type: "project_access_tokens",
          sourceKind: "gitlab-project-token",
          found: projectTokensCount,
          skippedRevoked,
          skippedExpired,
          projectsFailed,
          truncated,
          ...listWarning(listError),
          complete: !listError && !truncated,
        });
      } catch (e) {
        // Feature may not be available on older self-hosted instances
        if (e.status === 404 && !isGitLabCloud) {
          logger.info(
            "Project access tokens endpoint not available (older GitLab version or feature not enabled)",
          );
          summary.push({
            type: "project_access_tokens",
            sourceKind: "gitlab-project-token",
            note: "Not available (GitLab 13.9+ required)",
            complete: false,
          });
        } else {
          logger.warn("Project access tokens scan failed", {
            error: e.message,
            status: e.status,
          });
          summary.push({ type: "project_access_tokens", sourceKind: "gitlab-project-token", error: e.message, complete: false });
        }
      }
    }

    // Scan Group Access Tokens
    // Note: Requires Maintainer/Owner role on groups. Feature introduced in GitLab 14.7.
    // read_api scope is sufficient
    // Cloud: Always available | Self-hosted: May not be available on older versions or free tier
    if (include.tokens && filters.includeGroupTokens) {
      try {
        const { groups, truncated: groupsListTruncated, error: groupsListError } = await listGroups({
          baseUrl: normalizedUrl,
          token,
          maxItems: 1000,
        });
        let groupTokensCount = 0;
        let groupsScanned = 0;
        let groupsWithTokens = 0;
        let groupsFailed = 0;
        let groupsSkippedByCap = 0;
        let tokenListsTruncated = false;
        let listError = groupsListError;
        let skippedRevoked = 0;
        let skippedExpired = 0;

        logger.info("Scanning GitLab group access tokens", {
          totalGroups: groups.length,
        });

        for (let i = 0; i < groups.length; i += BATCH_SIZE) {
          if (items.length >= maxItems) {
            groupsSkippedByCap += groups.length - i;
            break;
          }
          const batch = groups.slice(i, i + BATCH_SIZE);

          await Promise.all(
            batch.map(async (group) => {
              if (items.length >= maxItems) {
                groupsSkippedByCap++;
                return;
              }
              groupsScanned++;
              try {
                const { items: groupTokens, truncated, error } = await listGroupAccessTokens({
                  baseUrl: normalizedUrl,
                  token,
                  groupId: group.id,
                  state: filters.includeRevoked ? undefined : "active",
                  maxItems,
                });
                if (error) {
                  groupsFailed++;
                  listError ??= error;
                }
                tokenListsTruncated ||= truncated;

                if (groupTokens.length > 0) groupsWithTokens++;

                for (const gt of groupTokens) {
                  if (items.length >= maxItems) {
                    tokenListsTruncated = true;
                    break;
                  }

                  // Skip revoked/inactive tokens unless includeRevoked filter is enabled
                  if (
                    !filters.includeRevoked &&
                    (gt.revoked === true || gt.active === false)
                  ) {
                    skippedRevoked++;
                    continue;
                  }

                  const expiresAt = gt.expires_at
                    ? tryParseDate(gt.expires_at)
                    : null;

                  // Skip expired tokens unless includeExpired filter is enabled
                  if (
                    expiresAt &&
                    expiresAt < new Date() &&
                    !filters.includeExpired
                  ) {
                    skippedExpired++;
                    continue;
                  }

                  items.push({
                    source: "gitlab-group-token",
                    sourceKind: "gitlab-group-token",
                    sourceObjectId: `${group.id}:${gt.id}`,
                    name: gt.name || `Group Access Token (${gt.id})`,
                    category: "key_secret",
                    type: "api_key",
                    description: gt.description || null,
                    expiration: expiresAt ? formatDateYmd(expiresAt) : null,
                    metric_expiration: gt.expires_at,
                    location: `gitlab:groups/${group.id}/access_tokens/${gt.id}`,
                    group_id: group.id,
                    group_name: group.name || group.full_path,
                    group_path: group.full_path || group.name || String(group.id),
                    scopes: gt.scopes || [],
                    created_at: gt.created_at || null,
                    last_used_at: gt.last_used_at || null,
                    token_username: gt.username || null,
                    // Store user_id to help identify bot users in PAT deduplication
                    token_user_id: gt.user_id || null,
                  });
                  groupTokensCount++;
                }
              } catch (error) {
                // A group we could see but couldn't read tokens for
                // (401/403/404) means this sub-scope did not actually see
                // every group's tokens -- count it so "complete" reflects
                // that, instead of silently treating it as "no tokens".
                groupsFailed++;
                listError ??= error;
              }
            }),
          );
        }
        logger.info("GitLab group tokens scan completed", {
          groupsScanned,
          groupsWithTokens,
          groupsFailed,
          tokensFound: groupTokensCount,
          skippedRevoked,
          skippedExpired,
        });
        const truncated =
          groupsListTruncated ||
          tokenListsTruncated ||
          groupsSkippedByCap > 0;
        cleanupParentIds["gitlab-group-token"] = groups.map(group => String(group.id));
        summary.push({
          type: "group_access_tokens",
          sourceKind: "gitlab-group-token",
          found: groupTokensCount,
          skippedRevoked,
          skippedExpired,
          groupsFailed,
          truncated,
          ...listWarning(listError),
          complete: !listError && !truncated,
        });
      } catch (e) {
        // Feature may not be available on older self-hosted instances
        if (e.status === 404 && !isGitLabCloud) {
          logger.info(
            "Group access tokens endpoint not available (older GitLab version or feature not enabled)",
          );
          summary.push({
            type: "group_access_tokens",
            sourceKind: "gitlab-group-token",
            note: "Not available (GitLab 14.7+ required)",
            complete: false,
          });
        } else {
          logger.warn("Group access tokens scan failed", {
            error: e.message,
            status: e.status,
          });
          summary.push({ type: "group_access_tokens", sourceKind: "gitlab-group-token", error: e.message, complete: false });
        }
      }
    }

    // Scan Personal Access Tokens
    // Note: This endpoint requires GitLab 13.3+ and read_api scope
    // Admin users: Scan ALL users' PATs across the instance
    // Regular users: Only see their own PATs
    // Cloud: Always available | Self-hosted: May not be available on older versions
    // IMPORTANT: This scan runs AFTER project/group tokens to enable deduplication of bot user PATs
    if (include.tokens && filters.includePATs) {
      try {
        let patsFound = 0;
        const isAdmin = currentUser?.is_admin === true;
        gitLabPatCoverage = "own";

        let skippedRevoked = 0; // Declare at function scope for admin scanning
        let skippedExpired = 0; // Track expired tokens that are skipped
        let skippedUserPATs = 0; // Track user PATs excluded when excludeUserPATs is enabled
        let skippedBotUserPATs = 0; // Track bot user PATs that are duplicates of group/project tokens
        let adminScanFailed = false; // Admin PAT pagination raised mid-scan (not just 404/403 at start)
        let patsTruncated = false; // maxItems cap hit before pagination was exhausted
        let unclassifiedUserPATs = 0; // Unknown owners cannot satisfy the user-exclusion filter.
        let ownerClassificationIncomplete = false;
        let patsExcludedByUserFilter = false;
        let ownScanError;
        let observedOtherOwner = false;

        // Build a set of bot user IDs from group and project tokens to avoid duplicates
        // Group/project access tokens create bot users whose PATs would be counted separately
        const botUserIds = new Set();
        for (const item of items) {
          if (
            (item.source === "gitlab-group-token" ||
              item.source === "gitlab-project-token") &&
            item.token_user_id
          ) {
            botUserIds.add(item.token_user_id);
          }
        }

        if (botUserIds.size > 0) {
          logger.info(
            `Found ${botUserIds.size} bot user IDs from group/project tokens to deduplicate`,
          );
        }

        if (isAdmin) {
          // Admin mode: Get all PATs via admin endpoint
          // Build a user cache first to avoid 500+ individual API calls
          logger.info(
            "Admin user detected - building user cache for PAT scanning",
          );

          try {
            // Build user cache (fetch all users once)
            const userCache = new Map();
            let ownerLookupsStopped = false;
            const stopOwnerLookups = (error) => {
              if ([401, 403, 405, 429, 501].includes(error.status)) {
                ownerLookupsStopped = true;
              }
            };
            let users = [];
            try {
              users = await listUsers({
                baseUrl: normalizedUrl,
                token,
                maxItems: 10000, // Cache up to 10000 users
                onError: (error) => {
                  stopOwnerLookups(error);
                  if (error.status === 404) ownerLookupsStopped = true;
                },
              });
            } catch (_error) {
              // Owner enrichment must not prevent PAT inventory enumeration.
            }

            for (const user of users) {
              userCache.set(user.id, {
                username: user.username,
                is_admin: typeof user.is_admin === "boolean" ? user.is_admin : null,
              });
            }

            logger.info(`Built user cache with ${userCache.size} users`);

            let ownerLookups = 0;
            let ownerLookupBudgetMs = 10000;
            const resolveOwner = async (userId) => {
              if (!Number.isInteger(userId) || userId <= 0) return null;
              if (userCache.has(userId)) return userCache.get(userId);
              if (ownerLookupsStopped || ownerLookups >= 20 || ownerLookupBudgetMs <= 0) return null;

              ownerLookups++;
              userCache.set(userId, null);
              const lookupStarted = Date.now();
              try {
                // Inactive users and users beyond the bulk cap still own PATs.
                const user = await gitlabRequest({
                  baseUrl: normalizedUrl,
                  token,
                  path: `/api/v4/users/${userId}`,
                  timeout: Math.min(5000, ownerLookupBudgetMs),
                });
                if (user?.id === userId && typeof user.username === "string") {
                  userCache.set(userId, {
                    username: user.username,
                    is_admin: typeof user.is_admin === "boolean" ? user.is_admin : null,
                  });
                }
              } catch (error) {
                stopOwnerLookups(error);
              } finally {
                ownerLookupBudgetMs -= Math.max(1, Date.now() - lookupStarted);
              }
              return userCache.get(userId);
            };

            // Use the same fail-closed pagination checks as the user-scoped scan.
            adminPatPages: for await (const pats of listPersonalAccessTokens({
              baseUrl: normalizedUrl,
              token,
              state: filters.includeRevoked ? undefined : "active",
            })) {
              logger.info(`Fetched ${pats.length} PATs`, {
                samplePat: pats[0]
                  ? {
                      id: pats[0].id,
                      name: pats[0].name,
                      user_id: pats[0].user_id,
                      active: pats[0].active,
                      revoked: pats[0].revoked,
                    }
                  : null,
              });

              // Process PATs using cached user info
              for (const pat of pats) {
                if (items.length >= maxItems) {
                  patsTruncated = true;
                  break adminPatPages;
                }
                if (Number.isSafeInteger(pat.user_id) && pat.user_id > 0 && pat.user_id !== currentUser.id) {
                  observedOtherOwner = true;
                }

                // Skip PATs that belong to bot users (group/project token bot accounts)
                // This prevents double counting the same token as both group/project token and PAT
                if (pat.user_id && botUserIds.has(pat.user_id)) {
                  skippedBotUserPATs++;
                  continue;
                }

                // Skip revoked/inactive PATs unless includeRevoked filter is enabled
                // GitLab marks rotated tokens as active:false; revoked tokens as revoked:true
                if (
                  !filters.includeRevoked &&
                  (pat.revoked === true || pat.active === false)
                ) {
                  skippedRevoked++;
                  continue;
                }

                const expiresAt = pat.expires_at
                  ? tryParseDate(pat.expires_at)
                  : null;

                // Skip expired tokens unless includeExpired filter is enabled
                if (
                  expiresAt &&
                  expiresAt < new Date() &&
                  !filters.includeExpired
                ) {
                  skippedExpired++;
                  continue;
                }

                // Lookup user from cache
                const user = await resolveOwner(pat.user_id);
                const username = typeof user?.username === "string" && user.username.trim()
                  ? user.username : null;
                const isUserAdmin = user?.is_admin === true;
                const isServiceOwner = username && isServiceAccount(username);

                // Skip user PATs if excludeUserPATs filter is enabled
                // (keep administrator and service-account PATs)
                if (filters.excludeUserPATs && !isUserAdmin && !isServiceOwner &&
                    (!username || user?.is_admin !== false)) {
                  unclassifiedUserPATs++;
                  ownerClassificationIncomplete = true;
                  continue;
                }
                if (
                  filters.excludeUserPATs &&
                  username &&
                  !isUserAdmin &&
                  !isServiceOwner
                ) {
                  skippedUserPATs++;
                  continue;
                }

                items.push({
                  source: "gitlab-pat",
                  sourceKind: "gitlab-pat",
                  sourceObjectId: String(pat.id),
                  name: pat.name || `Personal Access Token (${pat.id})`,
                  category: "key_secret",
                  type: "api_key",
                  // GitLab's PAT API returns a free-text `description` set by
                  // whoever created the token (GitLab 13.3+); this is what
                  // filter rules match against for the "description" field.
                  description: pat.description || null,
                  expiration: expiresAt ? formatDateYmd(expiresAt) : null,
                  metric_expiration: pat.expires_at,
                  gitlab_pat_owned_by_principal: pat.user_id === currentUser.id,
                  location: username
                    ? `gitlab:users/${username}/personal_access_tokens/${pat.id}`
                    : `gitlab:personal_access_tokens/${pat.id}`,
                  scopes: pat.scopes || [],
                  created_at: pat.created_at || null,
                  last_used_at: pat.last_used_at || null,
                  // Include actual owner information
                  owner_username: username,
                  gitlab_owner: username,
                  gitlab_owner_is_admin: isUserAdmin,
                });
                patsFound++;
              }
            }
          } catch (e) {
            logger.warn("Admin PAT scanning failed", {
              error: e.message,
            });
            // A raised error here means the admin PAT listing did not
            // finish -- some PATs on the instance were never seen. Treat
            // this the same as a truncated/incomplete scan rather than
            // silently reporting complete: true with whatever partial
            // results we gathered before the failure.
            adminScanFailed = true;
          }
          if (skippedUserPATs > 0) {
            // A filtered listing cannot prove that any omitted PAT is obsolete.
            gitLabPatCoverage = undefined;
            patsExcludedByUserFilter = true;
          } else if (!adminScanFailed && !patsTruncated && !ownerClassificationIncomplete) {
            // The account's is_admin flag can remain true when this PAT lacks
            // Admin Mode privileges. Confirm effective access before using
            // absence to clean up another user's PAT.
            if (observedOtherOwner) {
              gitLabPatCoverage = "all";
            } else {
              try {
                const settings = await gitlabRequest({ baseUrl: normalizedUrl, token,
                  path: "/api/v4/application/settings", timeout: 5000 });
                if (typeof settings?.signup_enabled === "boolean" &&
                    Number.isSafeInteger(settings.default_projects_limit)) {
                  gitLabPatCoverage = "all";
                }
              } catch (_) {
                // Without effective admin proof, only this principal's PATs are covered.
              }
            }
          }
        } else {
          // Regular user mode: Only scan own PATs
          // If excludeUserPATs is enabled, check if current user is a service account
          const currentUsername = typeof currentUser?.username === "string" && currentUser.username.trim()
            ? currentUser.username : null;
          if (filters.excludeUserPATs && (!currentUsername ||
              currentUser?.is_admin !== false && !isServiceAccount(currentUsername)))
            ownerClassificationIncomplete = true;
          const shouldScanOwnPATs =
            !filters.excludeUserPATs ||
            (currentUsername && isServiceAccount(currentUsername));

          if (shouldScanOwnPATs) {
            try {
              ownPatPages: for await (const pats of listPersonalAccessTokens({
                baseUrl: normalizedUrl,
                token,
                userId: null,
                state: filters.includeRevoked ? undefined : "active",
              })) {
                for (const pat of pats) {
                  if (items.length >= maxItems) {
                    patsTruncated = true;
                    break ownPatPages;
                  }

                  if (
                    !filters.includeRevoked &&
                    (pat.revoked === true || pat.active === false)
                  ) {
                    skippedRevoked++;
                    continue;
                  }

                  const expiresAt = pat.expires_at
                    ? tryParseDate(pat.expires_at)
                    : null;

                  if (
                    expiresAt &&
                    expiresAt < new Date() &&
                    !filters.includeExpired
                  ) {
                    skippedExpired++;
                    continue;
                  }

                  items.push({
                    source: "gitlab-pat",
                    sourceKind: "gitlab-pat",
                    sourceObjectId: String(pat.id),
                    name: pat.name || `Personal Access Token (${pat.id})`,
                    category: "key_secret",
                    type: "api_key",
                    description: pat.description || null,
                    expiration: expiresAt ? formatDateYmd(expiresAt) : null,
                    metric_expiration: pat.expires_at,
                    gitlab_pat_owned_by_principal: pat.user_id === currentUser.id,
                    location: `gitlab:personal_access_tokens/${pat.id}`,
                    scopes: pat.scopes || [],
                    created_at: pat.created_at || null,
                    last_used_at: pat.last_used_at || null,
                    owner_username:
                      pat.user_id === currentUser.id &&
                      typeof currentUser.username === "string"
                        ? currentUser.username || null
                        : null,
                  });
                  patsFound++;
                }
              }
            } catch (error) {
              ownScanError = error;
            }
          } else {
            gitLabPatCoverage = undefined;
            patsExcludedByUserFilter = true;
            logger.info(
              "Skipping own PATs - excludeUserPATs filter enabled and user is not a service account",
            );
          }
        }

        logger.info("GitLab personal access tokens scan completed", {
          found: patsFound,
          isAdmin,
          usersScanned: isAdmin ? "all" : "self",
          skippedRevoked: isAdmin ? skippedRevoked : undefined,
          skippedExpired,
          skippedUserPATs: filters.excludeUserPATs
            ? skippedUserPATs
            : undefined,
          skippedBotUserPATs,
        });
        const truncated = adminScanFailed || patsTruncated || Boolean(ownScanError) || ownerClassificationIncomplete;
        summary.push({
          type: "personal_access_tokens",
          sourceKind: "gitlab-pat",
          found: patsFound,
          skippedExpired,
          skippedUserPATs: filters.excludeUserPATs
            ? skippedUserPATs
            : undefined,
          skippedBotUserPATs,
          unclassifiedUserPATs,
          ...(ownScanError ? { error: ownScanError.message, status: ownScanError.status } : {}),
          truncated,
          complete: !truncated,
          ...(!truncated && patsExcludedByUserFilter ? { cleanupExcludedByUserPatFilter: true } : {}),
        });
      } catch (e) {
        // On self-hosted instances with older versions, this endpoint may not exist
        if (e.status === 404 && !isGitLabCloud) {
          logger.info(
            "Personal access tokens endpoint not available (older GitLab version)",
          );
          summary.push({
            type: "personal_access_tokens",
            sourceKind: "gitlab-pat",
            note: "Not available (GitLab 13.3+ required)",
            complete: false,
          });
        } else {
          logger.warn("Personal access tokens scan failed", {
            error: e.message,
            status: e.status,
          });
          summary.push({
            type: "personal_access_tokens",
            sourceKind: "gitlab-pat",
            error: e.message,
            complete: false,
          });
        }
      }
    }

    // Scan Deploy Tokens
    // Note: Requires Maintainer/Owner role. Available on both cloud and self-hosted (GitLab 10.7+)
    // We only scan projects where user has min_access_level=40 to reduce permission errors
    if (include.tokens && filters.includeDeployTokens) {
      try {
        const { projects, truncated: projectsListTruncated, error: projectsListError } =
          await listProjects({
            baseUrl: normalizedUrl,
            token,
            maxItems: 1000,
          });
        let deployTokensCount = 0;
        let projectsScanned = 0;
        let projectsWithTokens = 0;
        let projectsFailed = 0;
        let projectsSkippedByCap = 0;
        let tokenListsTruncated = false;
        let listError = projectsListError;

        logger.info("Scanning GitLab deploy tokens", {
          totalProjects: projects.length,
        });

        for (let i = 0; i < projects.length; i += BATCH_SIZE) {
          if (items.length >= maxItems) {
            projectsSkippedByCap += projects.length - i;
            break;
          }
          const batch = projects.slice(i, i + BATCH_SIZE);

          await Promise.all(
            batch.map(async (project) => {
              if (items.length >= maxItems) {
                projectsSkippedByCap++;
                return;
              }
              projectsScanned++;
              try {
                const { items: deployTokens, truncated, error } = await listDeployTokens({
                  baseUrl: normalizedUrl,
                  token,
                  projectId: project.id,
                  maxItems,
                });
                if (error) {
                  projectsFailed++;
                  listError ??= error;
                }
                tokenListsTruncated ||= truncated;

                if (deployTokens.length > 0) projectsWithTokens++;

                for (const dt of deployTokens) {
                  if (items.length >= maxItems) {
                    tokenListsTruncated = true;
                    break;
                  }

                  // GitLab hides revoked/deleted deploy tokens in its UI but
                  // the API still returns them with revoked: true (their
                  // expires_at can still be in the future). Skip them unless
                  // the includeRevoked filter is enabled, matching PAT and
                  // project/group token behaviour.
                  if (dt.revoked === true && !filters.includeRevoked) {
                    continue;
                  }

                  const expiresAt = dt.expires_at
                    ? tryParseDate(dt.expires_at)
                    : null;

                  // Skip expired tokens unless includeExpired filter is enabled
                  if (
                    expiresAt &&
                    expiresAt < new Date() &&
                    !filters.includeExpired
                  ) {
                    continue;
                  }

                  items.push({
                    source: "gitlab-deploy-token",
                    sourceKind: "gitlab-deploy-token",
                    sourceObjectId: `${project.id}:${dt.id}`,
                    name: dt.name || `Deploy Token (${dt.id})`,
                    category: "key_secret",
                    type: "api_key",
                    expiration: expiresAt ? formatDateYmd(expiresAt) : null,
                    metric_expiration: dt.expires_at,
                    location: `gitlab:projects/${project.id}/deploy_tokens/${dt.id}`,
                    project_id: project.id,
                    project_name: project.name || project.path_with_namespace,
                    project_path: project.path_with_namespace || project.name || String(project.id),
                    scopes: dt.scopes || [],
                    created_at: dt.created_at || null,
                    last_used_at: dt.last_used_at || null,
                  });
                  deployTokensCount++;
                }
              } catch (error) {
                // A project we could see but couldn't read tokens for
                // (401/403/404) means this sub-scope did not actually see
                // every project's tokens -- count it so "complete" reflects
                // that, instead of silently treating it as "no tokens".
                projectsFailed++;
                listError ??= error;
              }
            }),
          );
        }
        logger.info("GitLab deploy tokens scan completed", {
          projectsScanned,
          projectsWithTokens,
          projectsFailed,
          tokensFound: deployTokensCount,
        });
        const truncated =
          projectsListTruncated ||
          tokenListsTruncated ||
          projectsSkippedByCap > 0;
        cleanupParentIds["gitlab-deploy-token"] = projects.map(project => String(project.id));
        summary.push({
          type: "deploy_tokens",
          sourceKind: "gitlab-deploy-token",
          found: deployTokensCount,
          projectsFailed,
          truncated,
          ...listWarning(listError),
          complete: !listError && !truncated,
        });
      } catch (e) {
        logger.warn("Deploy tokens scan failed", {
          error: e.message,
          status: e.status,
        });
        summary.push({
          type: "deploy_tokens",
          sourceKind: "gitlab-deploy-token",
          error: e.message,
          complete: false,
        });
      }
    }

    // Scan Pipeline Trigger Tokens
    // Note: Requires Maintainer/Owner role on the project (GitLab returns
    // 403/404 otherwise, which we count as skipped below). Trigger tokens
    // never expire.
    if (include.tokens && filters.includeTriggerTokens) {
      try {
        const { projects, truncated: projectsListTruncated, error: projectsListError } =
          await listProjects({
            baseUrl: normalizedUrl,
            token,
            maxItems: 1000,
          });
        let triggerTokensCount = 0;
        let projectsScanned = 0;
        let projectsWithTriggers = 0;
        let projectsSkipped = 0;
        let projectsSkippedByCap = 0;
        let tokenListsTruncated = false;
        let listError = projectsListError;

        logger.info("Scanning GitLab pipeline trigger tokens", {
          totalProjects: projects.length,
        });

        for (let i = 0; i < projects.length; i += BATCH_SIZE) {
          if (items.length >= maxItems) {
            projectsSkippedByCap += projects.length - i;
            break;
          }
          const batch = projects.slice(i, i + BATCH_SIZE);

          await Promise.all(
            batch.map(async (project) => {
              if (items.length >= maxItems) {
                projectsSkippedByCap++;
                return;
              }
              projectsScanned++;
              try {
                const { items: triggers, truncated, error } = await listPipelineTriggers({
                  baseUrl: normalizedUrl,
                  token,
                  projectId: project.id,
                  maxItems: Math.min(maxItems, 1000),
                });
                if (error) {
                  projectsSkipped++;
                  listError ??= error;
                }
                tokenListsTruncated ||= truncated;

                if (triggers.length > 0) projectsWithTriggers++;

                for (const trigger of triggers) {
                  if (items.length >= maxItems) {
                    tokenListsTruncated = true;
                    break;
                  }

                  items.push({
                    source: "gitlab-trigger-token",
                    sourceKind: "gitlab-trigger-token",
                    sourceObjectId: `${project.id}:${trigger.id}`,
                    name:
                      trigger.description ||
                      `Pipeline Trigger Token (${trigger.id})`,
                    category: "key_secret",
                    type: "api_key",
                    // Trigger tokens have no separate name in GitLab, only a
                    // description, which we use as both `name` and
                    // `description` above so filter rules on either field
                    // behave the same way.
                    description: trigger.description || null,
                    // Pipeline trigger tokens have no expiry in GitLab
                    expiration: null,
                    location: `gitlab:projects/${project.id}/triggers/${trigger.id}`,
                    project_id: project.id,
                    project_name: project.name || project.path_with_namespace,
                    project_path: project.path_with_namespace || project.name || String(project.id),
                    created_at: trigger.created_at || null,
                    last_used_at: trigger.last_used || null,
                    gitlab_owner: trigger.owner?.username || null,
                  });
                  triggerTokensCount++;
                }
              } catch (error) {
                projectsSkipped++;
                listError ??= error;
              }
            }),
          );
        }
        logger.info("GitLab pipeline trigger tokens scan completed", {
          projectsScanned,
          projectsWithTriggers,
          projectsSkipped,
          tokensFound: triggerTokensCount,
        });
        const truncated = projectsListTruncated || tokenListsTruncated ||
          projectsSkippedByCap > 0;
        cleanupParentIds["gitlab-trigger-token"] = projects.map(project => String(project.id));
        summary.push({
          type: "pipeline_trigger_tokens",
          sourceKind: "gitlab-trigger-token",
          found: triggerTokensCount,
          projectsScanned,
          projectsSkipped,
          projectsSkippedByCap,
          truncated,
          ...listWarning(listError),
          complete: !listError && !truncated,
        });
      } catch (e) {
        logger.warn("Pipeline trigger tokens scan failed", {
          error: e.message,
          status: e.status,
        });
        summary.push({
          type: "pipeline_trigger_tokens",
          sourceKind: "gitlab-trigger-token",
          error: e.message,
          complete: false,
        });
      }
    }

    // Scan SSH Keys (user's own keys only)
    if (include.keys && filters.includeSSHKeys) {
      try {
        // Always use the user endpoint (no userId) - admin endpoint requires elevated privileges
        const { items: sshKeys, truncated: listTruncated, error } = await listSSHKeys({
          baseUrl: normalizedUrl,
          token,
          maxItems,
        });
        let keysFound = 0;
        let keysListTruncated = listTruncated;
        for (const key of sshKeys) {
          if (items.length >= maxItems) {
            keysListTruncated = true;
            break;
          }
          const expiresAt = key.expires_at
            ? tryParseDate(key.expires_at)
            : null;

          // Skip expired SSH keys unless includeExpired filter is enabled
          if (expiresAt && expiresAt < new Date() && !filters.includeExpired) {
            continue;
          }

          items.push({
            source: "gitlab-ssh-key",
            sourceKind: "gitlab-ssh-key",
            sourceObjectId: String(key.id),
            name: key.title || `SSH Key (${key.id})`,
            category: "key_secret",
            type: "ssh_key",
            expiration: expiresAt ? formatDateYmd(expiresAt) : null,
            metric_expiration: key.expires_at,
            location: `gitlab:user/keys/${key.id}`,
            created_at: key.created_at || null,
            last_used_at: key.last_used_at || null,
          });
          keysFound++;
        }
        const truncated = keysListTruncated;
        summary.push({
          type: "ssh_keys",
          sourceKind: "gitlab-ssh-key",
          found: keysFound,
          truncated,
          ...listWarning(error),
          complete: !error && !truncated,
        });
      } catch (e) {
        summary.push({
          type: "ssh_keys",
          sourceKind: "gitlab-ssh-key",
          error: e.message,
          complete: false,
        });
      }
    }
  } catch (e) {
    logger.error("GitLab scan failed", {
      error: e.message,
      baseUrl: baseUrl.replace(/\/\/[^@]+@/, "//***@"),
    });
    summary.push({ type: "scan", error: e.message });
  }

  // If all scan types failed, throw instead of returning partial results
  const allFailed = summary.every((s) => s.error || s.note);
  const hasAuthError = summary.some(
    (s) =>
      s.error &&
      (s.error.includes("401") ||
        s.error.includes("403") ||
        s.error.includes("Unauthorized") ||
        s.error.includes("Forbidden")),
  );
  const hasNetworkError = summary.some(
    (s) =>
      s.error &&
      (s.error.includes("timeout") ||
        s.error.includes("Connection") ||
        s.error.includes("ECONNREFUSED") ||
        s.error.includes("ENOTFOUND") ||
        s.error.includes("ECONNRESET") ||
        s.error.includes("GETADDRINFO") ||
        s.error.includes("EAI_AGAIN") ||
        s.error.includes("network")),
  );

  if (allFailed && hasAuthError && items.length === 0) {
    const err = new Error(
      'Authentication failed. Ensure your Personal Access Token has "read_api" scope and is not expired. Admin accounts: read_api is sufficient to scan projects, tokens, and keys you have access to.',
    );
    err.status = 401;
    throw err;
  }

  // Throw network errors with user-friendly messages
  if (allFailed && hasNetworkError && items.length === 0) {
    // Find the first network error to provide context
    const networkErrorSummary = summary.find(
      (s) =>
        s.error &&
        (s.error.includes("timeout") ||
          s.error.includes("Connection") ||
          s.error.includes("ECONNREFUSED") ||
          s.error.includes("ENOTFOUND") ||
          s.error.includes("ECONNRESET") ||
          s.error.includes("GETADDRINFO") ||
          s.error.includes("EAI_AGAIN")),
    );

    const originalError = networkErrorSummary?.error || "";
    let userMessage = "";
    let errorCode = null;

    // Provide specific, actionable error messages based on the error type
    if (
      originalError.includes("timeout") ||
      originalError.includes("ETIMEDOUT") ||
      originalError.includes("ECONNABORTED")
    ) {
      userMessage =
        "Connection timeout: GitLab instance is not responding. This usually indicates:\n• Firewall blocking the connection\n• GitLab instance is unreachable or down\n• Network routing issues\n\nPlease verify the URL, check firewall rules, and ensure the instance is accessible from this server.";
      errorCode = "ECONNABORTED";
    } else if (
      originalError.includes("refused") ||
      originalError.includes("ECONNREFUSED")
    ) {
      userMessage =
        "Connection refused: GitLab instance actively rejected the connection. This typically means:\n• Wrong URL or port\n• GitLab service is not running\n• Firewall blocking the specific port\n\nPlease verify the URL (including protocol and port) and ensure GitLab is running.";
      errorCode = "ECONNREFUSED";
    } else if (
      originalError.includes("GETADDRINFO") ||
      originalError.includes("EAI_AGAIN") ||
      originalError.includes("ENOTFOUND")
    ) {
      userMessage =
        "DNS resolution failed: Cannot find the GitLab instance. This could mean:\n• Invalid hostname or domain\n• DNS server issues\n• Network connectivity problems\n\nPlease verify the URL is correct and that DNS is properly configured.";
      errorCode = "ENOTFOUND";
    } else if (
      originalError.includes("reset") ||
      originalError.includes("ECONNRESET")
    ) {
      userMessage =
        "Connection reset: The network connection was interrupted. This may indicate:\n• Firewall dropping connections\n• Network instability\n• Proxy or load balancer issues\n\nPlease check network stability and firewall configuration.";
      errorCode = "ECONNRESET";
    } else {
      userMessage = `Network error: ${originalError}\n\nPlease check your network connection, firewall rules, and verify the GitLab URL is correct and accessible.`;
    }

    const err = new Error(userMessage);
    if (errorCode) err.code = errorCode;
    throw err;
  }

  // If all scans failed with no items found, throw the first error
  // This prevents returning successful responses with error-filled summaries
  if (allFailed && items.length === 0) {
    const firstError = summary.find((s) => s.error);
    if (firstError) {
      const err = new Error(firstError.error);
      if (firstError.status) err.status = firstError.status;
      throw err;
    }
  }

  // Count results by type for better logging
  const resultsByType = {
    personalTokens: items.filter((i) => i.source === "gitlab-pat").length,
    projectTokens: items.filter((i) => i.source === "gitlab-project-token")
      .length,
    groupTokens: items.filter((i) => i.source === "gitlab-group-token").length,
    deployTokens: items.filter((i) => i.source === "gitlab-deploy-token")
      .length,
    triggerTokens: items.filter((i) => i.source === "gitlab-trigger-token")
      .length,
    sshKeys: items.filter((i) => i.source === "gitlab-ssh-key").length,
  };

  logger.info("GitLab scan completed", {
    itemsFound: items.length,
    isCloud: isGitLabCloud,
    instanceType: isGitLabCloud ? "GitLab.com" : "Self-hosted",
    baseUrl: baseUrl.replace(/\/\/[^@]+@/, "//***@"),
    ...resultsByType,
  });

  return { items, summary, cleanupParentIds, gitLabPatCoverage, host,
    ownerKey: currentUser?.id ? String(currentUser.id) : null };
}

module.exports = {
  scanGitLab,
  isGitLabDotComHost,
};

// Test-only exports for unit coverage of helpers
if (process.env.NODE_ENV === "test") {
  module.exports._test = {
    gitlabRequest,
    listProjects,
    listGroups,
    listPersonalAccessTokens,
    listProjectAccessTokens,
    listGroupAccessTokens,
    listDeployTokens,
    listPipelineTriggers,
    listSSHKeys,
  };
}
