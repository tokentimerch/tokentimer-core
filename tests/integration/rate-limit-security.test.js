const { expect, request, TEST_CONFIG } = require("./setup");

describe("Security response headers", () => {
  it("sets frame and content-type protections", async () => {
    const response = await request(TEST_CONFIG.API_URL).get("/").expect(200);

    expect(response.headers).to.have.property("x-frame-options");
    expect(response.headers).to.have.property("x-content-type-options");
    expect(response.headers).to.have.property("x-xss-protection");
  });
});
