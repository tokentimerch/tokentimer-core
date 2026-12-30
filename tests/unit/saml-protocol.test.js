"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const { once } = require("node:events");
const http = require("node:http");
const path = require("node:path");
const { inspect } = require("node:util");
const { deflateRawSync, inflateRawSync } = require("node:zlib");
const apiRequire = require("node:module").createRequire(require.resolve("../../apps/api/package.json"));
const express = apiRequire("express");
const cookieParser = apiRequire("cookie-parser");
const { Passport } = apiRequire("passport");
const { MultiSamlStrategy } = apiRequire("@node-saml/passport-saml");
const { createSamlRouter, createSamlStrategy } = require("../../apps/api/sso/saml-protocol.js");
const { buildSamlOptions } = require("../../apps/api/sso/saml-options.js");
const { createSamlIdp } = require("../helpers/saml-idp-fixture.js");

const serviceProvider = "https://sp.example.test/saml";
const idp = createSamlIdp("https://idp.example.test/metadata");

function memoryCache() {
  const records = new Map();
  const take = async (key) => {
    const value = records.get(key) ?? null;
    records.delete(key);
    return value;
  };
  return {
    ttlMs: 60_000,
    saveAsync: async (key, value) => {
      records.set(key, value);
      return { value, createdAt: Date.now() };
    },
    getAsync: async (key) => records.get(key) ?? null,
    consumeAsync: take,
    removeAsync: take,
  };
}

const connectionFor = (slug, settings = {}) => ({
  options: buildSamlOptions({
    entryPoint: "https://idp.example.test/saml",
    issuer: serviceProvider,
    callbackUrl: `http://localhost/auth/saml/${slug}/callback`,
    idpCerts: [idp.publicKey],
    idpIssuer: idp.issuer,
    clockSkewSec: 0,
    cacheProvider: memoryCache(),
    ...settings,
  }),
});

/** Every hook answers with what it was asked to do; tests replace the ones they need. */
async function startCaller(t, overrides = {}) {
  const { Strategy, verifyProfile, ...hooks } = {
    Strategy: MultiSamlStrategy,
    verifyProfile: (_req, profile, done) => done(null, profile),
    loadConnection: async () => null,
    createRelayState: () => null,
    onUnavailable: (_req, res, { slug, phase }) => res.json({ unavailable: slug, phase }),
    onRefused: (_req, res, { error }) => res.json({ refused: error?.message ?? null }),
    onVerified: (_req, res, { user }) => res.json({ verified: user.nameID }),
    ...overrides,
  };
  const passport = new Passport();
  passport.use("saml", createSamlStrategy(Strategy, verifyProfile));
  const app = express();
  const sessions = [];
  app.use(express.urlencoded({ extended: true }), cookieParser(), (req, _res, next) => {
    req.logIn = (user) => sessions.push(user);
    next();
  });
  app.use(createSamlRouter(passport, express, hooks));
  app.use((err, _req, res, _next) => res.status(500).json({ handler: err.message }));
  const server = app.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise((resolve) => server.close(resolve)));
  return { hooks, sessions, browser: () => createBrowser(server.address().port) };
}

/** Keeps the correlation cookie between requests, as one browser does. */
function createBrowser(port) {
  let cookie = "";
  const send = (method, url, form) => new Promise((resolve, reject) => {
    const body = form ? new URLSearchParams(form).toString() : "";
    const request = http.request({
      host: "127.0.0.1", port, method, path: url, agent: false,
      signal: AbortSignal.timeout(10_000),
      headers: {
        ...(cookie && { cookie }),
        ...(form && {
          "content-type": "application/x-www-form-urlencoded",
          "content-length": Buffer.byteLength(body),
        }),
      },
    }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("error", reject);
      response.on("end", () => {
        const setCookie = response.headers["set-cookie"];
        if (setCookie) cookie = setCookie[0].split(";")[0];
        const text = Buffer.concat(chunks).toString();
        resolve({
          status: response.statusCode,
          headers: response.headers,
          text,
          json: /json/.test(response.headers["content-type"]) ? JSON.parse(text) : null,
        });
      });
    });
    request.on("error", reject);
    request.end(body);
  });
  return {
    get: (url, form) => send("GET", url, form),
    post: (url, form) => send("POST", url, form),
    cookie: () => cookie,
    /** Starts a sign-in and returns what the IdP receives. */
    async start(slug, query = "") {
      const response = await send("GET", `/auth/saml/${slug}${query}`);
      assert.equal(response.status, 302, response.text);
      const { searchParams } = new URL(response.headers.location);
      const request = inflateRawSync(Buffer.from(searchParams.get("SAMLRequest"), "base64")).toString();
      return { requestId: /\bID="([^"]+)"/.exec(request)[1], relayState: searchParams.get("RelayState") };
    },
    finish: (slug, form) => send("POST", `/auth/saml/${slug}/callback`, form),
  };
}

const answerTo = (slug, inResponseTo, changes = {}) => idp.answer({
  nameId: "alice",
  audience: serviceProvider,
  callbackUrl: `http://localhost/auth/saml/${slug}/callback`,
  inResponseTo,
  ...changes,
});

describe("SAML protocol layer", () => {
  it("loads no account, group, provider registry or secret module", () => {
    const api = path.resolve(__dirname, "../../apps/api");
    const script = `
      require("./sso/saml-protocol.js");
      require("./sso/saml-options.js");
      console.log(JSON.stringify(Object.keys(require.cache)));
    `;
    const loaded = JSON.parse(
      execFileSync(process.execPath, ["-e", script], { cwd: api, encoding: "utf8" }),
    );
    assert.deepEqual(
      loaded.map((file) => path.relative(api, file).replaceAll("\\", "/")).sort(),
      [
        "session-cookie-options.js",
        "sso/saml-cache-provider.js",
        "sso/saml-message-limits.js",
        "sso/saml-options.js",
        "sso/saml-protocol.js",
      ],
    );
  });

  it("allows only the POST form's submit handler and fallback button script", async (t) => {
    const connection = connectionFor("acme", { authnRequestBinding: "HTTP-POST" });
    const { browser } = await startCaller(t, { loadConnection: async () => connection });
    const response = await browser().get("/auth/saml/acme");
    assert.equal(response.status, 200);
    assert.match(response.headers["content-type"], /^text\/html/);
    const handler = response.text.match(/<body onload="([^"]+)">/);
    const scripts = [...response.text.matchAll(/<script>([\s\S]*?)<\/script>/g)];
    assert.ok(handler);
    assert.equal(scripts.length, 1);
    const hash = (code) => `'sha256-${createHash("sha256").update(code).digest("base64")}'`;
    assert.equal(response.headers["content-security-policy"], [
      "default-src 'none'", "base-uri 'none'", "frame-ancestors 'none'",
      "form-action https://idp.example.test",
      `script-src 'unsafe-hashes' ${hash(handler[1])}`,
      `script-src-elem ${hash(scripts[0][1])}`,
    ].join("; "));
  });

  it("runs a sign-in for a caller with its own connections, state and accounts", async (t) => {
    const connection = connectionFor("acme", {
      signAuthnRequests: true,
      signingKey: idp.privateKey,
      signatureAlgorithm: "sha256",
    });
    const loads = [];
    const started = [];
    const finished = [];
    const { sessions, browser } = await startCaller(t, {
      loadConnection: async (_req, request) => {
        loads.push(request);
        return connection;
      },
      createRelayState: async (_req, context) => {
        started.push(context);
        return "opaque-state";
      },
      onVerified: async (req, res, context) => {
        finished.push(context);
        // Loggers and error handlers may print the request.
        assert.equal(inspect(req, { depth: 5 }).includes("PRIVATE KEY"), false, "the request exposes a key");
        res.json({ account: context.user.nameID });
      },
    });
    const alice = browser();

    const { requestId, relayState } = await alice.start("acme", "?next=%2Faccount&RelayState=ignored");
    assert.equal(relayState, "opaque-state");
    const response = await alice.finish("acme", {
      SAMLResponse: answerTo("acme", requestId), RelayState: relayState,
    });

    assert.deepEqual(response.json, { account: "alice" });
    assert.equal(response.headers["set-cookie"], undefined);
    assert.deepEqual(sessions, []);
    // One lookup per request: every step uses the same version of the connection.
    assert.deepEqual(loads, [
      { slug: "acme", phase: "start" },
      { slug: "acme", phase: "callback" },
    ]);
    assert.equal(started[0].connection, connection);
    assert.equal(finished[0].connection, connection);
    assert.equal(finished[0].slug, "acme");
    assert.equal(finished[0].relayState, "opaque-state");
    assert.match(started[0].browserDigest, /^[a-f0-9]{64}$/);
    assert.equal(finished[0].browserDigest, started[0].browserDigest);
    assert.ok(!alice.cookie().includes(started[0].browserDigest));
  });

  it("refuses an answer meant for another request, browser, service, provider or connection", async (t) => {
    const connections = { acme: connectionFor("acme"), globex: connectionFor("globex") };
    const { browser } = await startCaller(t, { loadConnection: (_req, { slug }) => connections[slug] });
    const alice = browser();
    const other = createSamlIdp(idp.issuer);
    const refused = {
      "no request": () => answerTo("acme"),
      "unknown request": () => answerTo("acme", "_unknown"),
      "another service": (id) => answerTo("acme", id, { audience: "https://other.example.test" }),
      "another provider": (id) => answerTo("acme", id, { assertionIssuer: "https://other.example.test" }),
      "another key": (id) => other.answer({
        nameId: "alice", audience: serviceProvider, callbackUrl: "http://localhost", inResponseTo: id,
      }),
      "changed after signing": (id) => Buffer.from(
        Buffer.from(answerTo("acme", id), "base64").toString().replace(">alice<", ">admin<"),
      ).toString("base64"),
    };
    for (const [reason, answer] of Object.entries(refused)) {
      const { requestId } = await alice.start("acme");
      const response = await alice.finish("acme", { SAMLResponse: answer(requestId) });
      assert.ok(response.json?.refused, `${reason}: ${response.text}`);
    }

    const { requestId } = await alice.start("acme");
    const SAMLResponse = answerTo("acme", requestId);
    assert.ok((await browser().finish("acme", { SAMLResponse })).json.refused, "another browser");
    assert.ok((await alice.finish("globex", { SAMLResponse })).json.refused, "another connection");
    assert.deepEqual((await alice.finish("acme", { SAMLResponse })).json, { verified: "alice" });
    assert.ok((await alice.finish("acme", { SAMLResponse })).json.refused, "replay");
  });

  it("hands over RelayState only as text", async (t) => {
    const received = [];
    const { browser } = await startCaller(t, {
      loadConnection: () => connectionFor("acme"),
      onRefused: (_req, res, { relayState }) => {
        received.push(relayState);
        res.end();
      },
    });
    const SAMLResponse = answerTo("acme");
    for (const state of [[["RelayState", "one"]], [["RelayState", "one"], ["RelayState", "two"]], [["RelayState[next]", "one"]], []]) {
      await browser().finish("acme", [["SAMLResponse", SAMLResponse], ...state]);
    }
    assert.deepEqual(received, ["one", null, null, null]);
  });

  it("only issues a request when a sign-in starts", async (t) => {
    const connection = connectionFor("acme");
    const verified = [];
    const { browser } = await startCaller(t, {
      loadConnection: () => connection,
      verifyProfile: (_req, profile, done) => {
        verified.push(profile.nameID);
        done(null, profile);
      },
    });
    const alice = browser();
    const { requestId } = await alice.start("acme");
    const SAMLResponse = answerTo("acme", requestId);

    const response = await alice.get("/auth/saml/acme", { SAMLResponse });
    assert.equal(response.status, 302);
    assert.match(response.headers.location, /^https:\/\/idp\.example\.test\/saml\?SAMLRequest=/);
    const compressed = deflateRawSync(Buffer.from(SAMLResponse, "base64")).toString("base64");
    await alice.get(`/auth/saml/acme?${new URLSearchParams({ SAMLResponse: compressed })}`);
    assert.deepEqual(verified, []);
    // The answer is still good at the only place that accepts one.
    assert.deepEqual((await alice.finish("acme", { SAMLResponse })).json, { verified: "alice" });
  });

  it("refuses a verified message that has no profile without asking the caller", async () => {
    let verify;
    class CapturingStrategy {
      constructor(_options, onProfile) {
        verify = onProfile;
      }
    }
    createSamlStrategy(CapturingStrategy, () => assert.fail("no profile to verify"));
    const outcomes = [];
    await verify({}, null, (...outcome) => outcomes.push(outcome));
    assert.deepEqual(outcomes, [[null, false]]);
  });

  it("refuses when the profile check fails or finds no user", async (t) => {
    const connection = connectionFor("acme");
    const storageDown = async () => {
      throw new Error("account storage is down");
    };
    const noUser = (_req, _profile, done) => done(null, false);
    for (const [verifyProfile, refused] of [[storageDown, "account storage is down"], [noUser, null]]) {
      const { browser } = await startCaller(t, { loadConnection: () => connection, verifyProfile });
      const alice = browser();
      const { requestId } = await alice.start("acme");
      const response = await alice.finish("acme", { SAMLResponse: answerTo("acme", requestId) });
      assert.deepEqual(response.json, { refused });
    }
  });

  it("never lets passport open a session by itself", async (t) => {
    class AcceptingStrategy {
      authenticate() {
        this.success({ id: 1 });
      }
    }
    const { sessions, browser } = await startCaller(t, {
      Strategy: AcceptingStrategy,
      loadConnection: () => connectionFor("acme"),
      onVerified: (_req, res, { user }) => res.json({ verified: user.id }),
    });
    assert.equal((await browser().get("/auth/saml/acme")).status, 404);
    assert.deepEqual((await browser().finish("acme", {})).json, { verified: 1 });
    assert.deepEqual(sessions, []);
  });

  it("sends every hook failure to the Express error handler", async (t) => {
    const connection = connectionFor("acme");
    const { hooks, browser } = await startCaller(t, {
      loadConnection: async (_req, { slug }) => (slug === "acme" ? connection : null),
    });
    const alice = browser();
    const signIn = async () => {
      const { requestId } = await alice.start("acme");
      return () => alice.finish("acme", { SAMLResponse: answerTo("acme", requestId) });
    };
    const steps = [
      ["loadConnection", () => alice.get("/auth/saml/acme")],
      ["loadConnection", () => alice.post("/auth/saml/acme/callback", {})],
      ["loadConnection", () => alice.get("/auth/saml/acme/metadata")],
      ["createRelayState", () => alice.get("/auth/saml/acme")],
      ["onUnavailable", () => alice.get("/auth/saml/unknown")],
      ["onUnavailable", () => alice.post("/auth/saml/unknown/callback", {})],
      ["onRefused", () => alice.finish("acme", { SAMLResponse: answerTo("acme") })],
      ["onVerified", await signIn()],
    ];
    for (const [name, step] of steps) {
      const working = hooks[name];
      hooks[name] = async () => {
        throw new Error(`${name} failed`);
      };
      const response = await step();
      hooks[name] = working;
      assert.equal(response.status, 500, name);
      assert.deepEqual(response.json, { handler: `${name} failed` });
    }
  });

  it("publishes metadata of a connection that cannot sign in yet", async (t) => {
    const draft = connectionFor("draft");
    const { browser } = await startCaller(t, {
      loadConnection: (_req, { slug, phase }) =>
        (slug === "draft" && phase === "metadata" ? draft : null),
    });
    const admin = browser();
    const metadata = await admin.get("/auth/saml/draft/metadata");
    assert.equal(metadata.status, 200);
    assert.match(metadata.headers["content-type"], /^application\/xml/);
    assert.match(metadata.text, /entityID="https:\/\/sp\.example\.test\/saml"/);
    assert.match(metadata.text, /Location="http:\/\/localhost\/auth\/saml\/draft\/callback"/);
    assert.equal((await admin.get("/auth/saml/unknown/metadata")).status, 501);
    assert.deepEqual((await admin.get("/auth/saml/draft")).json, { unavailable: "draft", phase: "start" });
    assert.deepEqual(
      (await admin.post("/auth/saml/draft/callback", {})).json,
      { unavailable: "draft", phase: "callback" },
    );
  });
});
