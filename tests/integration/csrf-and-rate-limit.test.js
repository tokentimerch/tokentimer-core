const { expect, request, TEST_CONFIG } = require("./setup");

describe("CSRF token endpoint", () => {
  // The dedicated HTTP security fixture exercises enforcement with CSRF enabled.
  it("issues a token and its companion cookie", async () => {
    const response = await request(TEST_CONFIG.API_URL)
      .get("/api/csrf-token")
      .expect(200);

    expect(response.body.csrfToken).to.be.a("string").that.is.not.empty;
    expect(response.headers["set-cookie"]).to.be.an("array").that.is.not.empty;
  });
});
