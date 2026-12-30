"use strict";

/**
 * SAML browser protocol: the start, callback and SP metadata routes, the cookie
 * that ties a request to its browser, and the passport strategy behind them.
 *
 * Which connection applies, who a verified profile is, sessions, audit and
 * redirects belong to the caller's hooks. Keep provider storage, secrets and
 * group mapping out of this module, so that any account model can use it.
 */

const { createHash, randomBytes } = require("node:crypto");
const { resolveSessionCookieOptions } = require("../session-cookie-options");
const { bindSamlCacheToBrowser } = require("./saml-cache-provider.js");
const { hasAcceptableSamlMessage } = require("./saml-message-limits.js");
const { samlMetadataCertificates } = require("./saml-certificates.js");

const sha256 = (value, encoding) =>
  createHash("sha256").update(value).digest(encoding);

// Match the pinned node-saml POST form's onload handler and fallback button script.
const postSubmitHash = sha256("document.forms[0].submit()", "base64");
const postHideFormHash = sha256('document.forms[0].style.display="none";', "base64");

// Connection options can hold private keys. Keep them off the request, which
// error handlers and loggers may print.
const connections = new WeakMap();

/**
 * Strategy used by the routes below. Register it on passport as "saml".
 *
 * @param {Function} MultiSamlStrategy
 * @param {(req, profile: object, done: Function) => unknown} verifyProfile
 *   Turns a verified profile into a user, as a passport verify callback.
 */
function createSamlStrategy(MultiSamlStrategy, verifyProfile) {
  return new MultiSamlStrategy(
    {
      passReqToCallback: true,
      getSamlOptions: (req, done) => {
        try {
          const options = connections.get(req)?.options;
          if (!options) {
            return done(new Error("unknown_or_disabled_saml_provider"));
          }
          if (!hasAcceptableSamlMessage(req)) {
            return done(Object.assign(new Error("SAML message refused"), { code: "message_refused", status: 400 }));
          }
          return done(null, {
            ...options,
            cacheProvider: req.samlBrowserCache || options.cacheProvider,
            ...(req.samlRelayState
              ? { additionalAuthorizeParams: { RelayState: req.samlRelayState } }
              : {}),
          });
        } catch (err) {
          return done(err);
        }
      },
    },
    // passport-saml does not await this callback, so a rejection must end in done().
    async (req, profile, done) => {
      try {
        if (!profile) return done(null, false);
        return await verifyProfile(req, profile, done);
      } catch (err) {
        return done(err);
      }
    },
    (req, profile, done) => done(null, profile),
  );
}

/**
 * Routes GET /auth/saml/:provider, POST /auth/saml/:provider/callback and
 * GET /auth/saml/:provider/metadata.
 *
 * cookie-parser has to run first: without it, no answer can be tied to the browser
 * that started the sign-in, and it is refused.
 *
 * Every hook may be async; a rejection reaches the Express error handler.
 * `context` is `{ slug, connection, browserDigest }`: the digest identifies the
 * browser without exposing its cookie, and is null when the connection has no cache.
 *
 * @param {object} passport
 * @param {object} express
 * @param {object} hooks
 * @param {(req, { slug, phase }) => object|null} hooks.loadConnection
 *   Called once per request. `phase` is "start", "callback" or "metadata"; a
 *   callback body is already parsed. Returns `{ options }` with node-saml options
 *   (see saml-options.js), or null when this connection cannot serve the phase.
 * @param {(req, context) => string|null} hooks.createRelayState
 *   Value for the IdP to send back. Without one, a RelayState parameter of the
 *   start URL is forwarded, so never trust what comes back.
 * @param {(req, res, { slug, phase }) => unknown} hooks.onUnavailable
 *   No connection for the "start" or "callback" phase.
 * @param {(req, res, context & { relayState, error }) => unknown} hooks.onRefused
 *   `relayState` is a string or null. `error` is null when verification ended
 *   without a user.
 * @param {(req, res, context & { relayState, user }) => unknown} hooks.onVerified
 *   The only outcome that may open a session, which is left to the hook.
 */
function createSamlRouter(passport, express, hooks) {
  const router = express.Router();

  async function loadConnection(req, phase) {
    const slug = String(req.params.provider || "").trim();
    const connection = await hooks.loadConnection(req, { slug, phase });
    connections.set(req, connection);
    return { slug, connection };
  }

  // The IdP POST can arrive without the ordinary SameSite=Lax session cookie.
  // Give only this short-lived, host-only correlation cookie cross-site scope.
  function bindBrowser(req, res, options, starting) {
    if (!options.cacheProvider) return null;
    const secure = resolveSessionCookieOptions().secure ||
      options.callbackUrl.startsWith("https://");
    const name = secure ? "__Host-tt-saml-browser" : "tt-saml-browser";
    const cookie = req.cookies?.[name];
    const browserId = typeof cookie === "string" && /^[a-f0-9]{64}$/.test(cookie)
      ? cookie : randomBytes(32).toString("hex");
    if (starting) {
      res.cookie(name, browserId, {
        secure, sameSite: secure ? "none" : "lax", httpOnly: true, path: "/",
        maxAge: options.cacheProvider.ttlMs,
      });
    }
    req.samlBrowserCache = bindSamlCacheToBrowser(options.cacheProvider, browserId);
    return sha256(browserId, "hex");
  }

  router.get("/auth/saml/:provider", async (req, res, next) => {
    const { slug, connection } = await loadConnection(req, "start");
    if (!connection) {
      return hooks.onUnavailable(req, res, { slug, phase: "start" });
    }
    const { options } = connection;
    const browserDigest = bindBrowser(req, res, options, true);
    if (options.authnRequestBinding === "HTTP-POST") {
      const idpOrigin = new URL(options.entryPoint).origin;
      res.setHeader("Content-Security-Policy",
        `default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action ${idpOrigin}; ` +
        `script-src 'unsafe-hashes' 'sha256-${postSubmitHash}'; script-src-elem 'sha256-${postHideFormHash}'`);
    }
    // Passport skips per-call parameters when it sends an AuthnRequest by POST.
    req.samlRelayState = await hooks.createRelayState(req, {
      slug, connection, browserDigest,
    });
    // A start only issues a request. Ignore a SAML answer sent in its body, and
    // give passport a callback so that it cannot open a session by itself.
    req.body = undefined;
    return passport.authenticate("saml", (err) => next(err))(req, res, next);
  });

  router.post(
    "/auth/saml/:provider/callback",
    express.urlencoded({ extended: false }),
    async (req, res, next) => {
      const { slug, connection } = await loadConnection(req, "callback");
      if (!connection) {
        return hooks.onUnavailable(req, res, { slug, phase: "callback" });
      }
      const relayState = req.body?.RelayState;
      const context = {
        slug,
        connection,
        browserDigest: bindBrowser(req, res, connection.options, false),
        relayState: typeof relayState === "string" ? relayState : null,
      };
      return passport.authenticate("saml", async (error, user) => {
        try {
          if (error || !user) {
            await hooks.onRefused(req, res, { ...context, error });
          } else {
            await hooks.onVerified(req, res, { ...context, user });
          }
        } catch (err) {
          next(err);
        }
      })(req, res, next);
    },
  );

  router.get("/auth/saml/:provider/metadata", async (req, res) => {
    const { connection } = await loadConnection(req, "metadata");
    if (!connection) {
      return res
        .status(501)
        .json({ error: "SAML metadata generation not available" });
    }
    try {
      const strategy = passport._strategy("saml");
      if (
        strategy &&
        typeof strategy.generateServiceProviderMetadata === "function"
      ) {
        const { options } = connection;
        const { signingCert, decryptionCert, error } = samlMetadataCertificates(options);
        if (error) return res.status(409).json({ error });
        if (options.decryptionPvk && !decryptionCert) {
          // Manual IdP setup. Omit encryption from this document only, without
          // changing the keys used by concurrent sign-ins.
          connections.set(req, { options: { ...options, decryptionPvk: undefined } });
        }
        return strategy.generateServiceProviderMetadata(
          req, decryptionCert, signingCert, (err, xml) => {
            if (err || !xml) {
              return res.status(500).json({ error: "Failed to generate SAML metadata" });
            }
            return res.type("application/xml").send(xml);
          },
        );
      }
      return res
        .status(501)
        .json({ error: "SAML metadata generation not available" });
    } catch (_err) {
      return res.status(500).json({ error: "Failed to generate SAML metadata" });
    }
  });

  return router;
}

module.exports = { createSamlStrategy, createSamlRouter };
