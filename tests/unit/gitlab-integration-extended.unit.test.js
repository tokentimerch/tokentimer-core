const { describe, it } = require("node:test");
const { expect } = require("chai");
const Module = require("module");
const path = require("path");

function resolveGitlabModule() {
  const candidates = [
    path.join(
      __dirname,
      "..",
      "..",
      "apps",
      "api",
      "services",
      "gitlabIntegration",
    ),
    path.join(
      __dirname,
      "..",
      "..",
      "apps",
      "saas",
      "integrations",
      "gitlabIntegration",
    ),
  ];
  for (const candidate of candidates) {
    try {
      return require.resolve(candidate);
    } catch (_) {}
  }
  throw new Error("Unable to resolve gitlabIntegration module");
}

function requireWithMocks(modulePath, mocks) {
  const resolved = require.resolve(modulePath);
  delete require.cache[resolved];
  const originalLoad = Module._load;
  const originalNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = "test";
  Module._load = function patchedLoad(request, parent, isMain) {
    if (Object.prototype.hasOwnProperty.call(mocks, request)) {
      return mocks[request];
    }
    return originalLoad.call(this, request, parent, isMain);
  };
  try {
    return require(modulePath);
  } finally {
    Module._load = originalLoad;
    process.env.NODE_ENV = originalNodeEnv;
  }
}

async function expectReject(promiseFactory, pattern) {
  try {
    await promiseFactory();
    throw new Error("Expected promise to reject");
  } catch (err) {
    expect(String(err && err.message)).to.match(pattern);
  }
}

describe("GitLab integration helper coverage", () => {
  it("fails the connection check on redirects instead of returning zero-item scope summaries", async () => {
    const seen = [];
    const gitlab = requireWithMocks(resolveGitlabModule(), {
      axios: async (config) => {
        seen.push(new URL(config.url).pathname);
        const error = new Error("Request failed with status 301");
        error.response = { status: 301, data: {} };
        throw error;
      },
    });
    await expectReject(
      () =>
        gitlab.scanGitLab({
          baseUrl: "http://gitlab.example.test",
          token: "fixture-token",
          filters: {
            includePATs: true,
            includeProjectTokens: true,
            includeGroupTokens: true,
            includeDeployTokens: true,
            includeSSHKeys: false,
            excludeUserPATs: true,
          },
        }),
      /redirect.*301|301.*redirect/i,
    );
    expect(seen).to.deep.equal(["/api/v4/user"]);
  });

  for (const status of [401, 403, 404, 429, 503]) {
    it(`stops all scope scans when the initial identity check returns ${status}`, async () => {
      const seen = [];
      const gitlab = requireWithMocks(resolveGitlabModule(), {
        axios: async (config) => {
          seen.push(new URL(config.url).pathname);
          const error = new Error(`HTTP ${status}`);
          error.response = { status, data: {} };
          throw error;
        },
      });
      try {
        await gitlab.scanGitLab({
          baseUrl: "https://gitlab.example.test",
          token: "fixture-token",
        });
        throw new Error("Expected identity failure");
      } catch (error) {
        expect(error.status).to.equal(status);
      }
      expect(seen).to.deep.equal(["/api/v4/user"]);
    });
  }

  it("rejects a non-GitLab success page before requesting inventory", async () => {
    const seen = [];
    const gitlab = requireWithMocks(resolveGitlabModule(), {
      axios: async (config) => {
        seen.push(new URL(config.url).pathname);
        return { data: "<html>sign in</html>" };
      },
    });
    await expectReject(
      () =>
        gitlab.scanGitLab({
          baseUrl: "https://wrong.example.test",
          token: "fixture-token",
        }),
      /valid GitLab.*response/i,
    );
    expect(seen).to.deep.equal(["/api/v4/user"]);
  });

  it("maps status and network errors in gitlabRequest", async () => {
    const axios401 = async () => {
      const err = new Error("unauthorized");
      err.response = { status: 401, data: {} };
      throw err;
    };
    const gitlab401 = requireWithMocks(resolveGitlabModule(), {
      axios: axios401,
    });
    await expectReject(
      () =>
        gitlab401._test.gitlabRequest({
          baseUrl: "https://gitlab.example.com",
          token: "token",
          path: "/api/v4/projects",
        }),
      /(Authentication failed|GitLab|Unauthorized|401)/i,
    );

    const axiosConnRefused = async () => {
      const err = new Error("connect ECONNREFUSED");
      err.code = "ECONNREFUSED";
      throw err;
    };
    const gitlabConn = requireWithMocks(resolveGitlabModule(), {
      axios: axiosConnRefused,
    });
    await expectReject(
      () =>
        gitlabConn._test.gitlabRequest({
          baseUrl: "https://gitlab.example.com",
          token: "token",
          path: "/api/v4/projects",
        }),
      /ECONNREFUSED|connection/i,
    );
  });

  it("retains a limited project list without declaring it complete", async () => {
    let call = 0;
    const axiosMock = async () => {
      call += 1;
      if (call === 1) {
        return {
          data: [{ id: 1 }, { id: 2 }, { id: 3 }],
          headers: { "x-next-page": "2" },
        };
      }
      return {
        data: [{ id: 3 }, { id: 4 }],
        headers: {},
      };
    };
    const gitlab = requireWithMocks(resolveGitlabModule(), {
      axios: axiosMock,
    });
    const { projects, truncated } = await gitlab._test.listProjects({
      baseUrl: "https://gitlab.example.com",
      token: "token",
      maxItems: 3,
    });
    expect(projects.map((p) => p.id)).to.deep.equal([1, 2, 3]);
    expect(truncated).to.equal(true);
    expect(call).to.equal(1);
  });

  it("confirms headerless exhaustion when the terminal project page exactly fills the limit", async () => {
    const pages = [];
    const gitlab = requireWithMocks(resolveGitlabModule(), {
      axios: async ({ params }) => {
        pages.push(params.page);
        return { data: params.page === 1 ? [{ id: 1 }] : [], headers: {} };
      },
    });
    const { projects, truncated, error } = await gitlab._test.listProjects({
      baseUrl: "https://gitlab.example.com", token: "token", maxItems: 1,
    });
    expect(pages).to.deep.equal([1, 2]);
    expect(projects).to.deep.equal([{ id: 1 }]);
    expect(truncated).to.equal(false);
    expect(error).to.equal(undefined);
  });

  it("does not filter listProjects by owned, so group projects with Maintainer-only access are included", async () => {
    const seenParams = [];
    const axiosMock = async (config) => {
      seenParams.push(config.params);
      return { data: [], headers: {} };
    };
    const gitlab = requireWithMocks(resolveGitlabModule(), {
      axios: axiosMock,
    });
    await gitlab._test.listProjects({
      baseUrl: "https://gitlab.example.com",
      token: "token",
      maxItems: 100,
    });
    expect(seenParams).to.have.length(1);
    expect(seenParams[0]).to.not.have.property("owned");
    expect(seenParams[0].membership).to.equal(true);
    expect(seenParams[0].min_access_level).to.equal(40);
  });

  it("paginates listPipelineTriggers across multiple pages", async () => {
    let page = 0;
    const axiosMock = async () => {
      page += 1;
      if (page === 1) {
        return {
          data: Array.from({ length: 100 }, (_, idx) => ({ id: idx + 1 })),
          headers: {},
        };
      }
      if (page === 2) return { data: [{ id: 101 }], headers: { "x-next-page": "" } };
      return { data: [], headers: {} };
    };
    const gitlab = requireWithMocks(resolveGitlabModule(), {
      axios: axiosMock,
    });
    const { items: triggers, truncated, error } = await gitlab._test.listPipelineTriggers({
      baseUrl: "https://gitlab.example.com",
      token: "token",
      projectId: 7,
      maxItems: 101,
    });
    expect(triggers).to.have.length(101);
    expect(triggers[0].id).to.equal(1);
    expect(triggers[100].id).to.equal(101);
    expect(truncated).to.equal(false);
    expect(error).to.equal(undefined);
  });

  it("retains 403 status instead of treating a denied trigger list as empty", async () => {
    const axiosMock = async () => {
      const err = new Error("forbidden");
      err.response = { status: 403, data: {} };
      throw err;
    };
    const gitlab = requireWithMocks(resolveGitlabModule(), {
      axios: axiosMock,
    });
    const { items, error } = await gitlab._test.listPipelineTriggers({
      baseUrl: "https://gitlab.example.com", token: "token", projectId: 7,
    });
    expect(items).to.deep.equal([]);
    expect(error.status).to.equal(403);
  });

  it("retains 404 status for unavailable token lists", async () => {
    const axiosMock = async () => {
      const err = new Error("not found");
      err.response = { status: 404, data: {} };
      throw err;
    };
    const gitlab = requireWithMocks(resolveGitlabModule(), {
      axios: axiosMock,
    });

    const projectTokens = await gitlab._test.listProjectAccessTokens({
      baseUrl: "https://gitlab.example.com",
      token: "token",
      projectId: 123,
      state: "active",
    });
    const deployTokens = await gitlab._test.listDeployTokens({
      baseUrl: "https://gitlab.example.com",
      token: "token",
      projectId: 123,
    });

    for (const result of [projectTokens, deployTokens]) {
      expect(result.items).to.deep.equal([]);
      expect(result.error.status).to.equal(404);
    }
  });

  it("retains 403 status for an unavailable SSH key list", async () => {
    const axiosMock = async () => {
      const err = new Error("forbidden");
      err.response = { status: 403, data: {} };
      throw err;
    };
    const gitlab = requireWithMocks(resolveGitlabModule(), {
      axios: axiosMock,
    });
    const { items, error } = await gitlab._test.listSSHKeys({
      baseUrl: "https://gitlab.example.com",
      token: "token",
      userId: 42,
    });
    expect(items).to.deep.equal([]);
    expect(error.status).to.equal(403);
  });

  for (const [method, scope, field] of [
    ["listGroups", {}, "groups"],
    ["listGroupAccessTokens", { groupId: 20 }, "items"],
    ["listDeployTokens", { projectId: 10 }, "items"],
    ["listPipelineTriggers", { projectId: 10 }, "items"],
    ["listSSHKeys", {}, "items"],
  ]) {
    for (const laterPageFailed of [false, true]) {
      it(`${method} ${laterPageFailed ? "retains prior results on denial" : "follows a short page with a continuation"}`, async () => {
        const pages = [];
        const gitlab = requireWithMocks(resolveGitlabModule(), { axios: async ({ params }) => {
          pages.push(params.page);
          if (params.page === 1) return { data: [{ id: 5 }], headers: { "X-Next-Page": "2" } };
          if (!laterPageFailed) return { data: [{ id: 6 }], headers: { "X-Next-Page": "" } };
          const error = new Error("later page unavailable");
          error.response = { status: 404, data: {} };
          throw error;
        } });
        const result = await gitlab._test[method]({ baseUrl: "https://gitlab.example.com", token: "token", ...scope });
        expect(pages).to.deep.equal([1, 2]);
        expect(result[field].map(item => item.id)).to.deep.equal(laterPageFailed ? [5] : [5, 6]);
        expect(result.error?.status).to.equal(laterPageFailed ? 404 : undefined);
        expect(result.truncated).to.equal(false);
      });
    }
  }

  it("retains earlier items and rejects conflicting next-page links", async () => {
    const pages = [];
    const gitlab = requireWithMocks(resolveGitlabModule(), { axios: async ({ params }) => {
      pages.push(params.page);
      return {
        data: [{ id: 5 }],
        headers: { link: '<?page=2>; rel="next", <?page=3>; rel="next"' },
      };
    } });
    const { items, error } = await gitlab._test.listProjectAccessTokens({
      baseUrl: "https://gitlab.example.com", token: "token", projectId: 10,
    });
    expect(pages).to.deep.equal([1]);
    expect(items.map(item => item.id)).to.deep.equal([5]);
    expect(error.message).to.match(/conflicting next-page links/);
  });

  it("carries GitLab's real description field through to scan items for PATs, project tokens, and group tokens (issue: filter rules on the 'description' field always fell back to name, because the scan never copied GitLab's own description into the item)", async () => {
    const axiosMock = async (config) => {
      const { pathname } = new URL(config.url);
      if (pathname === "/api/v4/user") {
        return { data: { id: 1, username: "alice", is_admin: false } };
      }
      if (pathname === "/api/v4/projects") {
        return {
          data: [{ id: 10, name: "proj", path_with_namespace: "g/proj" }],
        };
      }
      if (pathname === "/api/v4/projects/10/access_tokens") {
        return {
          data: [
            {
              id: 100,
              name: "proj-token",
              description: "real project token description",
              active: true,
              scopes: ["api"],
              expires_at: "2098-02-23",
            },
          ],
        };
      }
      if (pathname === "/api/v4/groups") {
        return { data: [{ id: 20, name: "grp", full_path: "grp" }] };
      }
      if (pathname === "/api/v4/groups/20/access_tokens") {
        return {
          data: [
            {
              id: 200,
              name: "group-token",
              description: "real group token description",
              active: true,
              scopes: ["api"],
              expires_at: "2098-03-15",
            },
          ],
        };
      }
      if (pathname === "/api/v4/personal_access_tokens") {
        return {
          data: [
            {
              id: 300,
              name: "pat-name",
              description:
                "To be renewed and put back in tokentimer for auto-sync to work. Only requires read_api",
              active: true,
              scopes: ["read_api"],
            },
          ],
        };
      }
      return { data: [] };
    };
    const gitlab = requireWithMocks(resolveGitlabModule(), {
      axios: axiosMock,
    });
    const { items } = await gitlab.scanGitLab({
      baseUrl: "https://gitlab.example.com",
      token: "token",
      include: { tokens: true, keys: false },
      filters: {
        includePATs: true,
        includeProjectTokens: true,
        includeGroupTokens: true,
        includeDeployTokens: false,
        includeTriggerTokens: false,
        includeSSHKeys: false,
        excludeUserPATs: false,
        includeExpired: false,
        includeRevoked: false,
      },
    });

    const pat = items.find((i) => i.source === "gitlab-pat");
    const projectToken = items.find((i) => i.source === "gitlab-project-token");
    const groupToken = items.find((i) => i.source === "gitlab-group-token");

    expect(pat).to.exist;
    expect(pat.description).to.equal(
      "To be renewed and put back in tokentimer for auto-sync to work. Only requires read_api",
    );
    expect(projectToken).to.exist;
    expect(projectToken.description).to.equal("real project token description");
    expect(projectToken.metric_expiration).to.equal("2098-02-23");
    expect(groupToken).to.exist;
    expect(groupToken.description).to.equal("real group token description");
    expect(groupToken.metric_expiration).to.equal("2098-03-15");
  });

  it("skips revoked deploy tokens unless includeRevoked is enabled (issue: deploy tokens revoked in GitLab, hence hidden from its UI, were still imported because the scan only checked expires_at)", async () => {
    const deployTokensResponse = [
      {
        id: 1,
        name: "active-deploy-token",
        revoked: false,
        expired: false,
        expires_at: "2099-01-01T01:02:03Z",
        scopes: ["read_repository"],
      },
      {
        id: 2,
        name: "revoked-deploy-token",
        revoked: true,
        expired: false,
        // Revoked but still carries a valid future expiration date
        expires_at: "2099-01-01T00:00:00Z",
        scopes: ["read_repository"],
      },
    ];
    const axiosMock = async (config) => {
      const { pathname } = new URL(config.url);
      if (pathname === "/api/v4/user") {
        return { data: { id: 1, username: "alice", is_admin: false } };
      }
      if (pathname === "/api/v4/projects") {
        return {
          data: [{ id: 10, name: "proj", path_with_namespace: "g/proj" }],
          headers: {},
        };
      }
      if (pathname === "/api/v4/projects/10/deploy_tokens") {
        return { data: deployTokensResponse };
      }
      return { data: [] };
    };
    const gitlab = requireWithMocks(resolveGitlabModule(), {
      axios: axiosMock,
    });

    const baseFilters = {
      includePATs: false,
      includeProjectTokens: false,
      includeGroupTokens: false,
      includeDeployTokens: true,
      includeTriggerTokens: false,
      includeSSHKeys: false,
      excludeUserPATs: false,
      includeExpired: false,
      includeRevoked: false,
    };

    const { items } = await gitlab.scanGitLab({
      baseUrl: "https://gitlab.example.com",
      token: "token",
      include: { tokens: true, keys: false },
      filters: baseFilters,
    });
    const names = items
      .filter((i) => i.source === "gitlab-deploy-token")
      .map((i) => i.name);
    expect(names).to.deep.equal(["active-deploy-token"]);
    expect(items.find((i) => i.name === "active-deploy-token").metric_expiration)
      .to.equal("2099-01-01T01:02:03Z");

    const gitlabWithRevoked = requireWithMocks(resolveGitlabModule(), {
      axios: axiosMock,
    });
    const { items: itemsWithRevoked } = await gitlabWithRevoked.scanGitLab({
      baseUrl: "https://gitlab.example.com",
      token: "token",
      include: { tokens: true, keys: false },
      filters: { ...baseFilters, includeRevoked: true },
    });
    const namesWithRevoked = itemsWithRevoked
      .filter((i) => i.source === "gitlab-deploy-token")
      .map((i) => i.name);
    expect(namesWithRevoked).to.deep.equal([
      "active-deploy-token",
      "revoked-deploy-token",
    ]);
  });

  // Regression guard: two self-hosted GitLab instances can easily assign the
  // same numeric user/project ids to unrelated accounts. If the scan's
  // provenance only carried the owner id (not the host), a cleanup driven
  // by a scan against instance A could delete tokens actually imported from
  // instance B. scanGitLab must return a `host` reflecting which server was
  // actually scanned, independent of the numeric owner id.
  it("returns a distinct host per self-hosted GitLab instance even when owner ids collide", async () => {
    const buildAxiosMock = () => async (config) => {
      const { pathname } = new URL(config.url);
      if (pathname === "/api/v4/user") {
        return { data: { id: 99, username: "bot", is_admin: false } };
      }
      return { data: [], headers: {} };
    };

    const gitlabA = requireWithMocks(resolveGitlabModule(), {
      axios: buildAxiosMock(),
    });
    const resultA = await gitlabA.scanGitLab({
      baseUrl: "https://gitlab-a.example.com",
      token: "token-a",
      include: { tokens: false, keys: false },
      filters: {
        includePATs: false,
        includeProjectTokens: false,
        includeGroupTokens: false,
        includeDeployTokens: false,
        includeTriggerTokens: false,
        includeSSHKeys: false,
        excludeUserPATs: false,
        includeExpired: false,
        includeRevoked: false,
      },
    });

    const gitlabB = requireWithMocks(resolveGitlabModule(), {
      axios: buildAxiosMock(),
    });
    const resultB = await gitlabB.scanGitLab({
      baseUrl: "https://gitlab-b.example.com",
      token: "token-b",
      include: { tokens: false, keys: false },
      filters: {
        includePATs: false,
        includeProjectTokens: false,
        includeGroupTokens: false,
        includeDeployTokens: false,
        includeTriggerTokens: false,
        includeSSHKeys: false,
        excludeUserPATs: false,
        includeExpired: false,
        includeRevoked: false,
      },
    });

    expect(resultA.host).to.equal("gitlab-a.example.com");
    expect(resultB.host).to.equal("gitlab-b.example.com");
    expect(resultA.host).to.not.equal(resultB.host);
    // Same colliding numeric owner id on both instances -- host is what
    // must keep their cleanup scopes apart.
    expect(resultA.ownerKey).to.equal(resultB.ownerKey);
  });

  it("tags scanned items with an explicit sourceKind and sourceObjectId", async () => {
    const axiosMock = async (config) => {
      const { pathname } = new URL(config.url);
      if (pathname === "/api/v4/user") {
        return { data: { id: 1, username: "alice", is_admin: false } };
      }
      if (pathname === "/api/v4/projects") {
        return {
          data: [{ id: 10, name: "proj", path_with_namespace: "g/proj" }],
        };
      }
      if (pathname === "/api/v4/projects/10/access_tokens") {
        return {
          data: [
            { id: 100, name: "proj-token", active: true, scopes: ["api"] },
          ],
        };
      }
      if (pathname === "/api/v4/user/keys") {
        return { data: [{ id: 55, title: "laptop" }] };
      }
      return { data: [] };
    };
    const gitlab = requireWithMocks(resolveGitlabModule(), {
      axios: axiosMock,
    });
    const { items } = await gitlab.scanGitLab({
      baseUrl: "https://gitlab.example.com",
      token: "token",
      include: { tokens: true, keys: true },
      filters: {
        includePATs: false,
        includeProjectTokens: true,
        includeGroupTokens: false,
        includeDeployTokens: false,
        includeTriggerTokens: false,
        includeSSHKeys: true,
        excludeUserPATs: false,
        includeExpired: false,
        includeRevoked: false,
      },
    });

    const projectToken = items.find((i) => i.source === "gitlab-project-token");
    const sshKey = items.find((i) => i.source === "gitlab-ssh-key");

    expect(projectToken.sourceKind).to.equal("gitlab-project-token");
    expect(projectToken.sourceObjectId).to.equal("10:100");
    expect(sshKey.sourceKind).to.equal("gitlab-ssh-key");
    expect(sshKey.sourceObjectId).to.equal("55");
  });

  it("keeps a GitLab relative URL root on API requests", async () => {
    const seen = [];
    const gitlab = requireWithMocks(resolveGitlabModule(), {
      axios: async (config) => {
        seen.push(new URL(config.url).pathname);
        return { data: { id: 1 } };
      },
    });
    await gitlab._test.gitlabRequest({
      baseUrl: "https://test.com/gitlab",
      token: "token",
      path: "/api/v4/user",
    });
    expect(seen).to.deep.equal(["/gitlab/api/v4/user"]);
  });

  it("prefixes every GitLab scan request with the instance relative URL root", async () => {
    const seen = [];
    const gitlab = requireWithMocks(resolveGitlabModule(), {
      axios: async (config) => {
        const { pathname } = new URL(config.url);
        seen.push(pathname);
        const apiPath = pathname.replace(/^\/gitlab(?=\/)/, "");
        if (apiPath === "/api/v4/user") {
          return { data: { id: 1, username: "alice", is_admin: false } };
        }
        if (apiPath === "/api/v4/user/keys") {
          return { data: [{ id: 55, title: "laptop" }] };
        }
        return { data: [] };
      },
    });
    const result = await gitlab.scanGitLab({
      baseUrl: "https://test.com/gitlab",
      token: "token",
      include: { tokens: false, keys: true },
      filters: {
        includePATs: false,
        includeProjectTokens: false,
        includeGroupTokens: false,
        includeDeployTokens: false,
        includeTriggerTokens: false,
        includeSSHKeys: true,
        excludeUserPATs: false,
        includeExpired: false,
        includeRevoked: false,
      },
    });
    expect(seen.length).to.be.greaterThan(1);
    expect(seen.every((pathname) => pathname.startsWith("/gitlab/"))).to.equal(
      true,
    );
    expect(seen).to.include("/gitlab/api/v4/user");
    expect(seen).to.include("/gitlab/api/v4/user/keys");
    expect(seen).to.not.include("/api/v4/user");
    expect(result.host).to.equal("test.com");
  });

  it("does not treat a gitlab.com query string as GitLab.com", async () => {
    const gitlab = requireWithMocks(resolveGitlabModule(), {
      axios: async (config) => {
        const { pathname } = new URL(config.url);
        if (pathname === "/api/v4/user") {
          return { data: { id: 1, username: "alice", is_admin: false } };
        }
        return { data: [] };
      },
    });
    const result = await gitlab.scanGitLab({
      baseUrl: "https://evil.com/?x=gitlab.com",
      token: "token",
      include: { tokens: false, keys: false },
      filters: {
        includePATs: false,
        includeProjectTokens: false,
        includeGroupTokens: false,
        includeDeployTokens: false,
        includeTriggerTokens: false,
        includeSSHKeys: false,
        excludeUserPATs: false,
        includeExpired: false,
        includeRevoked: false,
      },
    });
    expect(result.host).to.equal("evil.com");
  });
});
