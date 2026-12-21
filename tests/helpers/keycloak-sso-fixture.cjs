"use strict";

const http = require("node:http");
const { startLocalHttpsServer } = require("../integration/helpers/local-https-server.js");

// Chromium sees a real HTTPS relying party on localhost and a separate IdP site on
// 127.0.0.1. The two proxies share only their public hostname and test certificate.
function startTlsProxy(upstreamPort, observe) {
  return startLocalHttpsServer({
    advertisedHost: "localhost",
    handler(req, res) {
      observe?.(req);
      const upstream = http.request({
        host: "127.0.0.1", port: upstreamPort, path: req.url, method: req.method,
      agent: false, // The fixture pauses its event loop while managing IdP containers.
        headers: { ...req.headers, "x-forwarded-proto": "https" },
      }, (response) => {
        res.writeHead(response.statusCode, response.headers);
        response.pipe(res);
      });
      upstream.on("error", () => {
        if (res.headersSent) return res.destroy();
        res.writeHead(502);
        res.end();
      });
      req.pipe(upstream);
    },
  });
}

async function ready(url, child) {
  const deadline = Date.now() + 90000;
  while (Date.now() < deadline) {
    if (child && child.exitCode !== null)
      throw new Error("Service exited with code " + child.exitCode);
    try {
      if ((await fetch(url, { signal: AbortSignal.timeout(2000) })).ok) return;
    } catch {
      /* The service is starting. */
    }
    await new Promise((resolve) => setTimeout(resolve, 400));
  }
  throw new Error("Service did not become ready at " + url);
}

function realm(api, app, oidcSecret, userPassword) {
  return {
    realm: "tt-test",
    enabled: true,
    sslRequired: "external",
    groups: [{ name: "qa-viewers" }],
    clients: [
      {
        clientId: "core-oidc",
        protocol: "openid-connect",
        publicClient: false,
        secret: oidcSecret,
        standardFlowEnabled: true,
        directAccessGrantsEnabled: false,
        redirectUris: [api + "/auth/oidc/oidc/callback"],
        attributes: {
          "pkce.code.challenge.method": "S256",
          "post.logout.redirect.uris": app + "/login",
        },
        protocolMappers: [{
          name: "OIDC groups",
          protocol: "openid-connect",
          protocolMapper: "oidc-group-membership-mapper",
          config: {
            "full.path": "false",
            "claim.name": "groups",
            "id.token.claim": "true",
            "userinfo.token.claim": "true",
          },
        }],
      },
      {
        clientId: api + "/saml",
        protocol: "saml",
        enabled: true,
        redirectUris: [api + "/auth/saml/saml/callback"],
        attributes: {
          "saml.client.signature": "false",
          "saml.assertion.signature": "true",
          "saml.server.signature": "true",
          "saml.force.post.binding": "true",
          saml_name_id_format: "email",
          saml_force_name_id_format: "true",
          saml_assertion_consumer_url_post: api + "/auth/saml/saml/callback",
        },
        protocolMappers: [{
          name: "SAML groups",
          protocol: "saml",
          protocolMapper: "saml-group-membership-mapper",
          config: {
            "full.path": "false",
            "attribute.name": "groups",
            "attribute.nameformat": "Basic",
            "single": "true",
          },
        }],
      },
    ],
    users: ["oidc", "saml"].map((type) => ({
      username: type + "-user",
      email: type + "@example.test",
      emailVerified: true,
      firstName: "Test",
      lastName: type,
      enabled: true,
      groups: ["/qa-viewers"],
      credentials: [
        { type: "password", value: userPassword, temporary: false },
      ],
    })),
  };
}

module.exports = { startTlsProxy, ready, realm };
