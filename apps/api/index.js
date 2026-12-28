try {
  require("dotenv").config();
} catch (_err) {
  logger.debug("Non-critical operation failed", { error: _err.message });
}
const express = require("express");
const session = require("express-session");
const pgSession = require("connect-pg-simple")(session);
const passport = require("passport");
const cors = require("cors");
const cookieParser = require("cookie-parser");
const helmet = require("helmet");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const { pool } = require("./db/database");
const { setPool: setEmailPool } = require("./services/emailService");
const { setPool: setTwilioPool } = require("./services/twilioWhatsApp");

// Pass pool to services that need DB-based settings resolution
setEmailPool(pool);
setTwilioPool(pool);
const swaggerJsdoc = require("swagger-jsdoc");
const swaggerUi = require("swagger-ui-express");
const client = require("prom-client");
const { logger, resolveClientIp } = require("./utils/logger.js");
const { isNodeUseEnvProxySupported } = require("@tokentimer/node-compat");

if (
  process.env.NODE_USE_ENV_PROXY === "1" &&
  !isNodeUseEnvProxySupported()
) {
  logger.warn(
    `NODE_USE_ENV_PROXY=1 is set but Node.js ${process.version} does not support it (requires 22.21.0+ or 24.0.0+); proxy environment variables will be ignored.`,
  );
}
const { writeAudit } = require("./services/audit");
const recipientVerification = require("../../packages/recipient-verification");
const { resolveRequeuedNotifications } = require("./services/alertQueue");
const {
  loadWorkspace,
  requireWorkspaceMembership,
  currentWorkspaceAccessSql,
} = require("./services/rbac");
const { hideWorkspaceExistence } = require("./middleware/workspace-access-policy");
const { generateCsrfToken, csrfExempt } = require("./middleware/csrf");
const { guardOperatorCredentials } = require("./middleware/operator-connection-auth");
const {
  createCertOpsMachineWritePreParserBoundary,
} = require("./middleware/certops-executor-body-parser");
const { envCertOpsEnabled } = require("./services/certops/settings");

const swaggerOptions = {
  definition: {
    openapi: "3.0.0",
    info: {
      title: "TokenTimer API",
      version: "1.0.0",
      description: "Secure token management API",
    },
    servers: [
      {
        url: "http://localhost:4000",
        description: "Development server",
      },
    ],
  },
  apis: ["./index.js"],
};

swaggerJsdoc(swaggerOptions);
const OPENAPI_RELATIVE_PATH = "packages/contracts/openapi/openapi.yaml";
const resolveOpenApiSpecPath = () => {
  const configuredPath = process.env.OPENAPI_SPEC_PATH;
  const candidates = [
    configuredPath,
    path.resolve(__dirname, "../../", OPENAPI_RELATIVE_PATH),
    path.resolve(__dirname, "../", OPENAPI_RELATIVE_PATH),
    path.resolve(process.cwd(), OPENAPI_RELATIVE_PATH),
    path.resolve(process.cwd(), "../", OPENAPI_RELATIVE_PATH),
    path.resolve(process.cwd(), "../../", OPENAPI_RELATIVE_PATH),
    path.resolve("/app", OPENAPI_RELATIVE_PATH),
  ];

  return candidates.find(
    (candidatePath) =>
      typeof candidatePath === "string" && fs.existsSync(candidatePath),
  );
};
const app = express();
const {
  requestCorrelation,
  requestCompletionLogger,
} = require("./utils/request-context");
app.use(requestCorrelation);
app.use(requestCompletionLogger(logger));

// Prometheus metrics (shared module ensures counters are registered once)
const {
  httpRequestDuration,
  httpRequestsTotal,
  loginAttempts,
  login2faVerifications,
  rateLimitHits,
} = require("./utils/metrics");
const metricsEnabled = process.env.ENABLE_METRICS === "true";

// Metrics endpoint (Prometheus scrape)
if (metricsEnabled) {
  require("./services/autoSyncMetrics").registerAutoSyncMetrics(client.register);
  app.get("/metrics", async (_req, res) => {
    try {
      res.set("Content-Type", client.register.contentType);
      const body = await client.register.metrics();
      res.status(200).send(body);
    } catch (e) {
      logger.error("Metrics endpoint failed", { error: e.message });
      res.status(500).send("metrics error");
    }
  });
}

// Metrics middleware
if (metricsEnabled) {
  app.use((req, res, next) => {
    const start = process.hrtime.bigint();
    res.on("finish", () => {
      // Bound metric label cardinality: only emit the matched Express route
      // pattern (e.g. /api/v1/workspaces/:id), never the raw req.path, which
      // would let arbitrary/404 URLs explode the label set.
      const route = req.route?.path
        ? (req.baseUrl || "") + req.route.path
        : "unmatched";
      const { method } = req;
      const status = String(res.statusCode);
      try {
        httpRequestsTotal.labels(method, route, status).inc();
      } catch (_) {
        logger.debug("Metrics recording failed", { error: _.message });
      }
      try {
        const end = process.hrtime.bigint();
        const seconds = Number(end - start) / 1e9;
        httpRequestDuration.labels(method, route, status).observe(seconds);
      } catch (_) {
        logger.debug("Metrics recording failed", { error: _.message });
      }
      // High-level auth/business event counters by route
      const success = res.statusCode >= 200 && res.statusCode < 300;
      try {
        if (route === "/auth/login") {
          loginAttempts.labels(success ? "success" : "failure").inc();
        } else if (route === "/auth/verify-2fa") {
          login2faVerifications.labels(success ? "success" : "failure").inc();
        }
      } catch (_) {
        logger.debug("Metrics recording failed", { error: _.message });
      }
      // Rate limit hits
      try {
        if (res.statusCode === 429) rateLimitHits.inc();
      } catch (_) {
        logger.debug("Metrics recording failed", { error: _.message });
      }
    });
    next();
  });
}

// Default to direct access. Trust forwarding headers only after an operator
// configures the actual proxy chain and restricts direct backend access.
const { resolveTrustedProxyHops } = require("./config/trustProxy");
app.set("trust proxy", resolveTrustedProxyHops(process.env.TRUST_PROXY_HOPS));

// API docs are enabled in non-production by default.
// In production, opt-in explicitly with ENABLE_API_DOCS=true.
const apiDocsEnabled =
  process.env.ENABLE_API_DOCS === "true" || process.env.NODE_ENV !== "production";

// --- CONFIG ---
const APP_URL = process.env.APP_URL || "http://localhost:5173";
const isProductionEnvironment =
  (process.env.NODE_ENV || "").trim().toLowerCase() === "production";
const {
  resolveSessionCookieOptions,
  buildCorsOrigins,
  resolveProductionSecure,
} = require("./session-cookie-options.js");
const allowInsecureLocalProdCookie =
  isProductionEnvironment && !resolveProductionSecure(process.env);
const sessionCookieOptions = resolveSessionCookieOptions(process.env);

const { requireAuth, enforceEmailVerification } = require("./middleware/auth");

// 1. Helmet - Enhanced Security headers
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        scriptSrc: ["'self'"],
        imgSrc: ["'self'", "data:", "https:"],
        connectSrc: ["'self'", APP_URL],
        fontSrc: ["'self'"],
        objectSrc: ["'none'"],
        mediaSrc: ["'self'"],
        frameSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"], // Prevent clickjacking
      },
    },
    // Enhanced security headers
    hsts: {
      maxAge: 31536000, // 1 year
      includeSubDomains: true,
      preload: true,
    },
    noSniff: true, // X-Content-Type-Options: nosniff
    frameguard: { action: "deny" }, // X-Frame-Options: DENY
    xssFilter: true, // X-XSS-Protection: 1; mode=block
    referrerPolicy: { policy: "strict-origin-when-cross-origin" },
    crossOriginEmbedderPolicy: false, // Allow external resources
    crossOriginResourcePolicy: { policy: "cross-origin" },
  }),
);

// 2. CORS with strict configuration (include API_URL for split-host dashboard → API)
const corsOptions = {
  exposedHeaders: ["X-Request-Id"],
  origin: buildCorsOrigins(process.env),
  credentials: true,
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  allowedHeaders: [
    "Content-Type",
    "Authorization",
    "X-Requested-With",
    "X-CSRF-Token",
    "Idempotency-Key",
    "Cache-Control",
    "Pragma",
  ],
  maxAge: 86400, // 24 hours
};
const { remoteCors, remoteBodyParser, createMcpRemoteRouter } = require("./routes/mcpRemote");
require("./services/operator/remoteConfig").remoteConfig();
app.use(remoteCors);
const ordinaryCors = cors(corsOptions);
app.use((req, res, next) => req.mcpRemoteConfig ? next() : ordinaryCors(req, res, next));
app.options(/.*/, ordinaryCors);

// 3. Request size limits. The exact CertOps machine-write boundary runs its
// prefix/IP limiter before parsing, then applies the smaller dedicated parser.
// It marks accepted requests so the machine router does not count them twice.
app.use(createCertOpsMachineWritePreParserBoundary());
app.use(remoteBodyParser);
// Parser, not a route. Global and per-route limiters apply to handlers.
// codeql[js/missing-rate-limiting]
app.use(express.json({ limit: "10mb" })); // Limit JSON payload size (10mb for large integration scans)

// Initialize session and Passport BEFORE any routes that require authentication
// This ensures req.isAuthenticated and req.user are available in downstream handlers
// Production session cookies use a literal Secure flag; local HTTP cannot.
// Session setup is middleware, not an HTTP route; limiters wrap the routes below.
const sessionStore = new pgSession({
  pool,
  tableName: "session",
  createTableIfMissing: true,
});
const sessionCommon = {
  store: sessionStore,
  name: "sessionId",
  secret: process.env.SESSION_SECRET,
  // Let the PostgreSQL store renew expiry without rewriting unchanged sessions.
  // A full resave can restore a session destroyed by a concurrent logout.
  resave: false,
  saveUninitialized: false,
  rolling: true,
  genid: () => crypto.randomBytes(32).toString("hex"),
};
if (sessionCookieOptions.secure) {
  app.use(
    session({
      ...sessionCommon,
      cookie: {
        ...sessionCookieOptions,
        httpOnly: true,
        secure: true,
      },
    }),
  );
} else {
  app.use(
    session({
      ...sessionCommon,
      cookie: {
        ...sessionCookieOptions,
        httpOnly: true,
        secure: false,
      },
    }),
  );
}

// Ensure Passport is only initialized once
if (!app._passportInitialized) {
  app.use(passport.initialize());
  app.use(passport.session());
  app._passportInitialized = true;
}
app.use(express.urlencoded({ extended: true, limit: "10mb" }));
app.use(cookieParser());

// Double-submit CSRF immediately after the cookie parser so later mutating
// /api and /auth routes are guarded. Tests skip enforcement; development
// does not. Login, 2FA verify, and resend-verification also list this
// middleware on the route so it sits in the same setup as those handlers.
app.use("/api", csrfExempt);
app.use("/auth", csrfExempt);

app.use(require("./middleware/automation-token-boundary").guardAutomationTokenRoutes);

// Operator connection credentials are only valid on the operator namespace.
// Reject them everywhere else before any other authentication runs.
app.use("/api", guardOperatorCredentials);
app.use("/auth", guardOperatorCredentials);

const {
  speedLimiter,
  csrfTokenLimiter,
  globalLimiter,
  getApiLimiter,
} = require("./middleware/rateLimit");

// Always rotate (overwrite) so stale cookies after secret rotation or
// cookie-name changes cannot 403 this route (csrf-csrf validateOnReuse).
// Registered before globalLimiter / speedLimiter; those layers skip
// or never see this path, so csrfTokenLimiter is the app-level cap.
app.get("/api/csrf-token", csrfTokenLimiter, (req, res) => {
  const csrfToken = generateCsrfToken(req, res, true, false);
  res.json({ csrfToken });
});

app.use((error, req, res, next) => {
  if (error instanceof SyntaxError && error.status === 400 && "body" in error) {
    // Accept empty bodies for endpoints that don't require a JSON payload
    if (
      !req.body ||
      (typeof req.body === "object" && Object.keys(req.body).length === 0)
    ) {
      return next();
    }
    return res.status(400).json({ error: "Invalid JSON format" });
  }
  next(error);
});

// Contacts and WhatsApp already attach getApiLimiter on each route. Keep them
// ahead of the global limiter so unauthenticated Twilio callbacks are not
// delayed by speedLimiter or double-counted against GLOBAL_RATE_LIMIT_MAX.
app.use(require("./routes/contacts"));
app.use(require("./routes/contactGroupImpact"));
app.use(require("./routes/whatsapp"));
app.use(require("./routes/recipientVerification"));

// Apply global rate limiting (excluding auth routes)
app.use(globalLimiter);
// Apply speed limiter only in production
if (process.env.NODE_ENV !== "development" && process.env.NODE_ENV !== "test") {
  app.use(speedLimiter);
}

if (apiDocsEnabled) {
  // Register the spec GET before the /api-docs UI middleware so that
  // path is limited once, not once per layer.
  app.get("/api-docs/openapi.yaml", getApiLimiter(), (_req, res) => {
    const openApiSpecFilePath = resolveOpenApiSpecPath();
    if (!openApiSpecFilePath) {
      return res.status(500).json({
        error: "OpenAPI spec file not found",
        code: "OPENAPI_SPEC_NOT_FOUND",
      });
    }
    return res.sendFile(openApiSpecFilePath);
  });
  app.use(
    "/api-docs",
    getApiLimiter(),
    swaggerUi.serve,
    swaggerUi.setup(null, {
      swaggerOptions: {
        url: "/api-docs/openapi.yaml",
      },
    }),
  );
  logger.info("Swagger documentation available at /api-docs");
} else {
  logger.info("Swagger documentation disabled");
}

// Remove duplicate later session initialization: session was already set up earlier

// Bearer renewals authenticate independently of the workspace session gate.
app.use(require("./routes/automation-renewals"));

// Enforce workspace membership and write restrictions for all workspace routes
app.use(
  "/api/v1/workspaces/:id/certops/settings",
  hideWorkspaceExistence,
);
app.use(
  "/api/v1/workspaces/:id",
  requireAuth,
  loadWorkspace,
  requireWorkspaceMembership,
  // Do not enforce a blanket admin-only write gate here; individual routes
  // apply fine-grained authorization (e.g., membership.invite, workspace.update,
  // alert-settings update allowing managers). This avoids blocking legitimate
  // manager actions like editing contact groups or inviting members.
  (req, res, next) => next(),
);

// GET is skipped by CSRF middleware; keep the session probe here so it
// still runs after cookieParser and session.
app.get("/api/session", (req, res) => {
  try {
    const authenticated =
      typeof req.isAuthenticated === "function" ? req.isAuthenticated() : false;

    logger.info("Session check", {
      authenticated,
      hasUser: !!req.user,
      userId: req.user?.id ?? null,
      sessionId: req.sessionID ?? null,
      cookies: req.headers.cookie ? "present" : "missing",
      ip: resolveClientIp(req),
    });

    if (!authenticated) {
      return res.json({ loggedIn: false });
    }

    if (!req.user) {
      return res.json({ loggedIn: false });
    }

    if (!req.user.id) {
      logger.warn("Session user missing id", { sessionId: req.sessionID ?? null });
      return res.json({ loggedIn: false });
    }

    const displayEmail = req.user.email_original || req.user.email;
    const authMethod = req.session?.sso?.providerSlug ? "sso" : req.user.auth_method || "local";
    const loginMethod =
      authMethod === "local"
        ? "email"
        : ["sso", "saml", "oidc"].includes(authMethod)
          ? "sso"
          : authMethod;

    res.json({
      loggedIn: true,
      user: {
        id: req.user.id,
        email: displayEmail,
        displayName: req.user.display_name,
        plan: "oss",
        authMethod,
        loginMethod,
        ssoProviderSlug: req.session?.sso?.providerSlug || null,
        ssoProtocol: req.session?.sso?.protocol || null,
        emailVerified: !!req.user.email_verified,
        needsVerification: !req.user.email_verified,
        twoFactorEnabled: !!req.user.two_factor_enabled,
        isAdmin: req.user.is_admin === true,
      },
    });
  } catch (error) {
    logger.error("Session endpoint error:", {
      error: error.message,
      stack: error.stack,
    });
    res.status(500).json({ error: "Failed to get session" });
  }
});

// Manual retry of a failed alert channel
app.post(
  "/api/alert-queue/:id/retry",
  getApiLimiter(),
  requireAuth,
  async (req, res) => {
    const alertId = parseInt(req.params.id, 10);
    let { channel } = req.body || {};
    if (!Number.isFinite(alertId))
      return res.status(400).json({
        error: "We couldn't identify the alert to retry.",
        code: "INVALID_ALERT_ID",
      });
    try {
      const r = await pool.query(
        `SELECT aq.*, COALESCE(t.workspace_id, ca.workspace_id) AS workspace_id,
                (aq.delivery_claim_id IS NOT NULL AND aq.next_attempt_at > NOW()) AS claim_active,
                (aq.delivery_claim_id IS NULL AND aq.next_attempt_at > NOW()) AS cooldown_active
           FROM alert_queue aq
           LEFT JOIN tokens t ON t.id = aq.token_id
           LEFT JOIN certops_agents ca ON ca.id = aq.certops_agent_id
          WHERE aq.id = $1 AND aq.user_id = $2
            AND (${currentWorkspaceAccessSql("COALESCE(t.workspace_id, ca.workspace_id)", "$2")}
                 OR (aq.token_id IS NULL AND aq.certops_agent_id IS NULL))`,
        [alertId, req.user.id],
      );
      if (r.rows.length === 0)
        return res.status(404).json({
          error:
            "We couldn't find this alert. It may have been processed or deleted.",
          code: "ALERT_NOT_FOUND",
        });
      const alert = r.rows[0];

      const alertStatus = String(alert.status || "").toLowerCase();
      if (alertStatus === "blocked") {
        const now = new Date();
        const reset = new Date(now.getFullYear(), now.getMonth() + 1, 1);
        const failureText = alert.error_message || "";
        if (failureText.includes("PLAN_LIMIT")) {
          return res.status(400).json({
            error: `Maximum monthly usage reached, please wait until ${reset
              .toISOString()
              .slice(0, 10)} to process or consider upgrading to higher plan`,
            code: "PLAN_ALERT_LIMIT",
            resetDate: reset.toISOString().slice(0, 10),
          });
        }
        if (failureText.includes("MAX_ATTEMPTS")) {
          return res.status(400).json({
            error:
              "This alert has been permanently blocked due to too many failed attempts.",
            code: "MAX_ATTEMPTS_BLOCKED",
          });
        }
      }
      if (alertStatus === "sent") {
        return res.status(400).json({
          error: "This alert was already delivered.",
          code: "ALREADY_DELIVERED",
        });
      }

      const retryPlan = recipientVerification.planManualRetry(alert.channels, channel);
      if (!retryPlan.ok) {
        if (retryPlan.code === "CHANNEL_REQUIRED") {
          return res.status(400).json({
            error:
              "Multiple channels are eligible for retry. Please specify a channel (e.g., 'email' or 'webhooks').",
            code: "CHANNEL_REQUIRED",
            eligible: retryPlan.eligible,
          });
        }
        if (retryPlan.code === "CHANNEL_PERMANENT") {
          return res.status(400).json({
            error:
              "This channel failed permanently. Choose it explicitly after the endpoint is fixed. Successful channels are not sent again.",
            code: "CHANNEL_PERMANENT",
            eligible: retryPlan.eligible,
          });
        }
        if (retryPlan.code === "ALREADY_DELIVERED") {
          return res.status(400).json({
            error: "That channel was already delivered.",
            code: "ALREADY_DELIVERED",
            eligible: retryPlan.eligible,
          });
        }
        if (retryPlan.code === "CHANNEL_NOT_ELIGIBLE") {
          return res.status(400).json({
            error: "Channel is not eligible for retry",
            code: "CHANNEL_NOT_ELIGIBLE",
            eligible: retryPlan.eligible,
          });
        }
        if (
          retryPlan.code === "NO_VERIFIED_RECIPIENTS"
          || retryPlan.code === "RECIPIENT_NOT_VERIFIED"
          || retryPlan.code === "RECIPIENT_OPTED_OUT"
          || retryPlan.code === "RECIPIENT_REVOKED"
          || retryPlan.code === "RECIPIENT_SUPPRESSED"
        ) {
          return res.status(400).json({
            error: retryPlan.code === "RECIPIENT_OPTED_OUT"
              ? "This channel is waiting because the recipient opted out."
              : "This channel is waiting for the recipient to confirm the destination.",
            code: retryPlan.code,
            eligible: retryPlan.eligible,
          });
        }
        let providerHint = null;
        try {
          const lastWh = await pool.query(
            `SELECT metadata->>'kind' AS kind
             FROM alert_delivery_log
             WHERE alert_queue_id = $1 AND channel = 'webhooks'
             ORDER BY sent_at DESC
             LIMIT 1`,
            [alert.id],
          );
          providerHint = (lastWh.rows?.[0]?.kind || "").toLowerCase() || null;
        } catch (_err) {
          logger.warn("DB operation failed", { error: _err.message });
        }
        const isWebhookIssue =
          (alert.error_message || "").toLowerCase().includes("webhooks") ||
          providerHint;
        const hint = isWebhookIssue
          ? `Please put a valid ${providerHint || "webhook"} before retrying (Preferences -> Webhooks).`
          : "No eligible channels to retry. Enable at least one channel in Preferences, then try again.";
        return res.status(400).json({
          error: hint,
          code: isWebhookIssue ? "WEBHOOK_REQUIRED" : "NO_ELIGIBLE_CHANNELS",
          ...(providerHint ? { provider: providerHint } : {}),
        });
      }
      channel = retryPlan.channel;

      if (alert.claim_active === true) {
        return res.status(409).json({
          error: "A delivery is already in progress for this alert.",
          code: "DELIVERY_IN_PROGRESS",
        });
      }

      // Respect cooldown window. A live claim uses the same future timestamp
      // and is reported above, so this is only a scheduled retry wait.
      if (alert.cooldown_active === true) {
        const eta = new Date(alert.next_attempt_at).toISOString();
        return res
          .status(429)
          .json({ error: "Cooldown active", nextAttemptAt: eta });
      }

      // Compare the snapshot the plan was built from. A worker that claims or
      // finishes the row between the read and this update changes one of these
      // fields, and the update matches nothing.
      const currentAnchor = `COALESCE(
        (SELECT t.workspace_id FROM tokens t WHERE t.id = aq.token_id),
        (SELECT ca.workspace_id FROM certops_agents ca WHERE ca.id = aq.certops_agent_id)
      )`;
      const updated = await pool.query(
        recipientVerification.manualRetryUpdateSql(
          `${currentWorkspaceAccessSql(currentAnchor, "$3")}
                 OR (aq.token_id IS NULL AND aq.certops_agent_id IS NULL)`,
          `aq.id, ${currentAnchor} AS workspace_id`,
        ),
        [
          JSON.stringify(retryPlan.channels),
          alertId,
          req.user.id,
          alert.status,
          JSON.stringify(alert.channels),
          alert.delivery_claim_id,
        ],
      );
      if (updated.rowCount === 0) {
        const latest = await pool.query(
          `SELECT aq.status, aq.next_attempt_at,
                  (aq.delivery_claim_id IS NOT NULL AND aq.next_attempt_at > NOW()) AS claim_active,
                  (aq.delivery_claim_id IS NULL AND aq.next_attempt_at > NOW()) AS cooldown_active
             FROM alert_queue aq
             LEFT JOIN tokens t ON t.id = aq.token_id
             LEFT JOIN certops_agents ca ON ca.id = aq.certops_agent_id
            WHERE aq.id = $1 AND aq.user_id = $2
              AND (${currentWorkspaceAccessSql("COALESCE(t.workspace_id, ca.workspace_id)", "$2")}
                   OR (aq.token_id IS NULL AND aq.certops_agent_id IS NULL))`,
          [alertId, req.user.id],
        );
        if (latest.rows.length === 0) {
          return res.status(404).json({
            error:
              "We couldn't find this alert. It may have been processed or deleted.",
            code: "ALERT_NOT_FOUND",
          });
        }
        const current = latest.rows[0];
        if (current.claim_active === true) {
          return res.status(409).json({
            error: "A delivery is already in progress for this alert.",
            code: "DELIVERY_IN_PROGRESS",
          });
        }
        if (String(current.status || "").toLowerCase() === "sent") {
          return res.status(400).json({
            error: "This alert was already delivered.",
            code: "ALREADY_DELIVERED",
          });
        }
        if (current.cooldown_active === true) {
          return res.status(429).json({
            error: "Cooldown active",
            nextAttemptAt: new Date(current.next_attempt_at).toISOString(),
          });
        }
        return res.status(409).json({
          error: "This alert changed before the retry could be saved.",
          code: "ALERT_STATE_CHANGED",
        });
      }
      const workspaceId = updated.rows[0].workspace_id;
      logger.info("Alert channel retry queued", { alertId, workspaceId, channel });
      await resolveRequeuedNotifications([
        { id: alertId, workspace_id: workspaceId },
      ]);
      await writeAudit({
        actorUserId: req.user?.id || null,
        subjectUserId: alert.user_id,
        action: "ALERT_MANUAL_RETRY",
        targetType: "alert",
        targetId: alertId,
        channel,
        workspaceId,
        metadata: {
          reason: "user_initiated",
          alert_id: alert.id,
          alert_key: alert.alert_key,
        },
      });
      return res.json({ success: true });
    } catch (err) {
      logger.error("Manual retry error", {
        error: err.message,
        userId: req.user.id,
        alertId,
      });
      return res.status(500).json({ error: "Failed to queue manual retry" });
    }
  },
);

// Apply email verification enforcement to all API routes
app.use("/api", enforceEmailVerification);
// --- WORKSPACES (extracted to routes/workspaces.js) ---
app.use(require("./routes/workspaces"));
// --- AUTH (extracted to routes/auth.js) ---
app.use(require("./routes/auth"));
const { mountSsoRoutes, startSso } = require("./sso/core-sso.js");
mountSsoRoutes(app, { passport, express, pool });
app.use(require("./routes/sso-providers"));
app.use(require("./routes/sso-mappings"));
// --- TOKENS (extracted to routes/tokens.js) ---
app.use(require("./routes/tokens"));
// --- HEALTH (extracted to routes/health.js) ---
app.use(require("./routes/health"));
// --- USAGE (extracted to routes/usage.js) ---
app.use(require("./routes/usage"));
// --- CONTROL CENTER (extracted to routes/controlCenter.js) ---
app.use(require("./routes/controlCenter"));
app.use(require("./routes/dashboardDiagnostics"));
// --- ALERTS (extracted to routes/alerts.js) ---
app.use(require("./routes/alerts"));
app.use(require("./routes/incidentActions"));
// --- ONBOARDING (extracted to routes/onboarding.js) ---
require("./sso/onboarding-edition").registerSsoOnboarding({
  capabilities: require("./services/onboarding/capabilities"),
  summary: require("./services/onboarding/summary"),
});
app.use(require("./routes/onboarding"));
// --- ACCOUNT (extracted to routes/account.js) ---
app.use(require("./routes/account"));
// --- INTEGRATIONS (extracted to routes/integrations.js) ---
app.use(require("./routes/integrations"));
app.use(require("./routes/automation-tokens"));
// --- CERTOPS (extracted to routes/certops.js) ---
app.use(require("./routes/certops"));
app.use(require("./routes/certops-enrollments"));
// --- CERTOPS EXECUTOR (machine-token routes) ---
app.use(require("./routes/certops-executor"));
// --- CERTOPS AGENT (agent-protocol machine routes) ---
app.use(require("./routes/certops-agent"));
// --- OPERATOR INTERFACE (connection management and the operator namespace) ---
app.use(createMcpRemoteRouter());
app.use(require("./routes/operator"));
// --- ADMIN (extracted to routes/admin.js) ---
app.use(require("./routes/admin"));

/**
 * Centralized error handling middleware
 */
const errorHandler = (err, req, res, next) => {
  // If headers are already sent, delegate to the default Express handler
  if (res.headersSent) {
    return next(err);
  }
  // Log the error
  logger.error("Unhandled error:", {
    error: err.message,
    stack: err.stack,
    url: req.url,
    method: req.method,
    ip: req.ip,
    userAgent: req.get("User-Agent"),
    userId: req.user?.id,
  });

  // Don't leak error details in production
  const isDevelopment = process.env.NODE_ENV !== "production";

  if (err.code === "EBADCSRFTOKEN") {
    return res.status(403).json({
      error: "Invalid CSRF token",
      code: "EBADCSRFTOKEN",
    });
  }

  if (err.code === "23505") {
    // PostgreSQL unique violation
    return res.status(409).json({
      error: "Resource already exists",
      code: "DUPLICATE_RESOURCE",
    });
  }

  if (err.code === "23503") {
    // PostgreSQL foreign key violation
    return res.status(400).json({
      error: "Invalid reference to related resource",
      code: "INVALID_REFERENCE",
    });
  }

  if (err.name === "ValidationError") {
    return res.status(400).json({
      error: "Validation failed",
      details: err.details || [],
    });
  }

  // Default error response
  res.status(err.status || 500).json({
    error: isDevelopment ? err.message : "Internal server error",
    code: err.code || "INTERNAL_ERROR",
    ...(isDevelopment && { stack: err.stack }),
  });
};

// Apply error handling middleware
app.use(errorHandler);

// 404 handler (must be last)
app.use((req, res) => {
  res.status(404).json({
    error: "Endpoint not found",
    code: "NOT_FOUND",
  });
});

// --- START SERVER ---
const PORT = process.env.PORT || 4000;
const HOST = process.env.HOST || "0.0.0.0"; // Bind to all interfaces for Docker

// Validate critical configs at startup
function validateStartupConfig() {
  // Validate Twilio WhatsApp config (warn only, not block startup)
  const twilioSid = process.env.TWILIO_ACCOUNT_SID;
  const twilioToken = process.env.TWILIO_AUTH_TOKEN;
  const twilioFrom = process.env.TWILIO_WHATSAPP_FROM;
  const anyTwilioEnvConfigured = [twilioSid, twilioToken, twilioFrom]
    .some((v) => typeof v === "string" && v.trim().length > 0);

  if (anyTwilioEnvConfigured && (!twilioSid || !twilioToken)) {
    logger.warn(
      "WhatsApp env vars are incomplete; service may still be configured via System Settings",
    );
  } else if (anyTwilioEnvConfigured && !twilioFrom) {
    logger.warn(
      "WhatsApp sender env vars are missing; sender may still be configured via System Settings",
    );
  } else if (anyTwilioEnvConfigured) {
    logger.info("WhatsApp configured", {
      provider: "twilio",
      sender: "phone",
    });
  } else {
    logger.info(
      "WhatsApp env vars not configured; this is expected unless Twilio is enabled via env or System Settings",
    );
  }

  try {
    const { describeEnforcement } = require("../../packages/recipient-verification");
    logger.info("recipient verification mode", describeEnforcement());
  } catch (error) {
    logger.error("recipient verification mode unavailable", { error: error.message });
  }

  // Validate PUBLIC_BASE_URL for webhook signatures
  const publicBaseUrl = process.env.PUBLIC_BASE_URL?.trim();
  const apiUrlFallback = process.env.API_URL?.trim();
  const usingApiFallbackForTwilio = anyTwilioEnvConfigured && !publicBaseUrl && !!apiUrlFallback;
  const twilioSignatureBaseUrlMissing =
    anyTwilioEnvConfigured && !publicBaseUrl && !apiUrlFallback;

  if (usingApiFallbackForTwilio) {
    logger.warn(
      "PUBLIC_BASE_URL not set; falling back to API_URL for Twilio signature verification",
    );
  } else if (twilioSignatureBaseUrlMissing) {
    logger.warn(
      "PUBLIC_BASE_URL not set; Twilio webhook signature verification may fail behind proxies",
    );
  }

  const nodeEnv = (process.env.NODE_ENV || "").trim().toLowerCase();
  const apiUrl = process.env.API_URL?.trim();
  const appUrl = process.env.APP_URL?.trim();
  const publicUrl = process.env.PUBLIC_BASE_URL?.trim();
  const configuredUrls = [apiUrl, appUrl, publicUrl].filter(Boolean);
  const hasLocalUrl = configuredUrls.some((url) =>
    /^https?:\/\/(localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0)(:\d+)?(\/|$)/i.test(url),
  );
  const hasNonHttpsUrlFromStartup = configuredUrls.some((url) => /^http:\/\//i.test(url));

  if (allowInsecureLocalProdCookie) {
    logger.info(
      "SESSION_COOKIE_SECURE_LOCALHOST_OVERRIDE=true: session and CSRF cookies use Secure=false (local HTTP testing only).",
    );
  } else if (
    nodeEnv === "production" &&
    !allowInsecureLocalProdCookie &&
    (hasLocalUrl || hasNonHttpsUrlFromStartup)
  ) {
    logger.warn(
      "In local http://localhost with NODE_ENV=production, browser does not persist/send the secure session cookie correctly for auth flow. You need HTTPS in front of API/dashboard (reverse proxy with TLS), otherwise secure cookies are expected to fail in local HTTP.",
    );
  }

  // Compose/env path: invalid retention falls back with a boot warning;
  // invalid CERTOPS_AGENT_LOG_DAILY_BYTES fails closed (no silent unlimited).
  // Helm rejects both at template time.
  try {
    const { warnInvalidAgentLogEnv } = require("./services/certops/agentJobLogs");
    warnInvalidAgentLogEnv(process.env, {
      warn: (message) => logger.warn(message),
    });
  } catch (err) {
    if (err && err.code === "CERTOPS_AGENT_LOG_DAILY_BYTES_INVALID") {
      logger.error(err.message);
      process.exit(1);
    }
    // Module load failures are handled elsewhere; do not block boot here.
  }

  // CertOps agent registration and job signing already fail closed per
  // request (jobSigning.js / registrationCredentialCrypto.js throw
  // CERTOPS_{SIGNING,REGISTRATION}_ENCRYPTION_KEY_MISSING) when these wrap
  // keys are unset or malformed. In production, with CertOps enabled,
  // catch that at boot instead of only once the first agent hits it.
  if (nodeEnv === "production" && envCertOpsEnabled(process.env) === true) {
    const certOpsFatal = [];
    const HEX64 = /^[0-9a-f]{64}$/i;
    for (const name of ["CERTOPS_SIGNING_ENCRYPTION_KEY", "CERTOPS_REGISTRATION_ENCRYPTION_KEY"]) {
      const value = process.env[name];
      if (!value) {
        certOpsFatal.push(`${name} is not set while CertOps is enabled (CERTOPS_ENABLED=true)`);
      } else if (!HEX64.test(value.trim())) {
        certOpsFatal.push(`${name} must be 64 hex characters (32 bytes); generate with 'openssl rand -hex 32'`);
      }
    }
    if (certOpsFatal.length > 0) {
      for (const problem of certOpsFatal) logger.error(`Startup configuration error: ${problem}`);
      process.exit(1);
    }
  }
}

validateStartupConfig();

let startupPhase = "database connection";
async function main() {
  const { waitForDatabase } = require("./db/database");
  const dbReady = await waitForDatabase();
  if (!dbReady) {
    logger.error("Database not reachable after retry loop, exiting");
    process.exit(1);
  }

  const { runMigrations } = require("./migrations/migrate");
  startupPhase = "database migrations";
  await runMigrations();

  if (process.env.DISABLE_ADMIN_BOOTSTRAP !== "true") {
    startupPhase = "local administrator bootstrap";
    const { bootstrapAdmin } = require("./auth/bootstrap");
    try {
      await bootstrapAdmin(pool);
    } catch (err) {
      if (err.message.includes("Admin credentials required")) {
        process.exit(1);
      }
      logger.error("Admin bootstrap failed:", err.message);
    }
  }

  startupPhase = "SSO initialization (provider manifest, keyring and database)";
  await startSso({ passport, pool });
  startupPhase = "HTTP listener";

  const server = app.listen(PORT, HOST, () => {
    const { createAutoSyncDispatcher } = require("./services/autoSyncDispatcher");
    app.locals.dispatchAutoSync = createAutoSyncDispatcher(server.address(), pool);
    logger.info(`Backend server running on http://${HOST}:${PORT}`);
    logger.info(`Health check: http://${HOST}:${PORT}/`);
    logger.info(`Environment: ${process.env.NODE_ENV}`);
    logger.info(
      `Database: ${process.env.DB_HOST}:${process.env.DB_PORT}/${process.env.DB_NAME}`,
    );
  });
}

main().catch(() => {
  logger.error("Startup failed", { phase: startupPhase });
  process.exit(1);
});
