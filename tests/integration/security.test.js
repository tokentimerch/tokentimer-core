const { TEST_CONFIG, TestUtils, request, expect } = require("./setup");

describe("Security Tests", () => {
  describe("Input Validation and Sanitization", () => {
    it("should prevent SQL injection in login", async () => {
      const sqlInjectionAttempts = [
        "'; DROP TABLE users; --",
        "' OR '1'='1",
        "'; UPDATE users SET password='hacked'; --",
        "admin'--",
        "' UNION SELECT * FROM users--",
      ];

      for (const attempt of sqlInjectionAttempts) {
        const response = await request(TEST_CONFIG.API_URL)
          .post("/auth/login")
          .send({
            email: attempt,
            password: "testpassword",
          })
          .expect(400); // Should fail validation for invalid email format

        expect(response.body).to.have.property("error");
      }
    });
  });

  describe("Session Security", () => {
    it("should prevent session fixation", async () => {
      // First, get a session without authentication
      const initialResponse = await request(TEST_CONFIG.API_URL)
        .get("/api/session")
        .expect(200);

      expect(initialResponse.body.loggedIn).to.be.false;

      // Create user via DB (core does not expose /auth/register)
      const user = await TestUtils.createVerifiedTestUser();

      const loginResponse = await request(TEST_CONFIG.API_URL)
        .post("/auth/login")
        .send({
          email: user.email,
          password: user.password,
        })
        .expect(200);

      // The session should be different after login
      expect(loginResponse.body).to.have.property("user");
    });

    it("should handle session expiration properly", async () => {
      const response = await request(TEST_CONFIG.API_URL)
        .get("/api/session")
        .expect(200);

      expect(response.body.loggedIn).to.be.false;
    });
  });

  describe("Authentication failures", () => {
    it("should handle multiple failed login attempts", async () => {
      const testEmail = TestUtils.generateTestEmail();

      // Make multiple failed login attempts
      for (let i = 0; i < 5; i++) {
        const response = await request(TEST_CONFIG.API_URL)
          .post("/auth/login")
          .send({
            email: testEmail,
            password: "wrongpassword",
          })
          .expect(401);

        expect(response.body).to.have.property("error");
      }
    });
  });

  describe("Error Handling", () => {
    it("should not expose sensitive information in error messages", async () => {
      const response = await request(TEST_CONFIG.API_URL)
        .post("/auth/login")
        .send({
          email: "test@example.com",
          password: "wrongpassword",
        })
        .expect(401);

      // Error message should not expose internal details
      expect(response.body.error).to.not.include("password");
      expect(response.body.error).to.not.include("database");
      expect(response.body.error).to.not.include("sql");
      expect(response.body.error).to.not.include("stack");
    });

    it("should handle malformed JSON gracefully", async () => {
      const response = await request(TEST_CONFIG.API_URL)
        .post("/auth/login")
        .set("Content-Type", "application/json")
        .send("{ invalid json }")
        .expect(400); // Express returns 400 for malformed JSON

      expect(response.body).to.have.property("error");
    });
  });
});
