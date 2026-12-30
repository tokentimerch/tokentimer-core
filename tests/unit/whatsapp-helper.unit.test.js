const { afterEach, before, beforeEach, describe, it } = require("node:test");
const { expect } = require("chai");
const path = require("node:path");
const { createRequire } = require("node:module");
const { pathToFileURL } = require("node:url");

const workerModulePath = path.join(
  __dirname,
  "..",
  "..",
  "apps",
  "worker",
  "src",
  "notify",
  "whatsapp.js",
);
const workerRequire = createRequire(workerModulePath);

describe("WhatsApp helper unit coverage", () => {
  let axios;
  let loggerModule;
  let sendWhatsApp;
  let setWhatsAppHttpPostOverride;
  let originalEnv;
  let originalPost;
  let originalInfo;
  let originalWarn;
  let originalError;
  let dbPool;
  let originalDbQuery;

  before(async () => {
    axios = workerRequire("axios");
    loggerModule = await import(
      pathToFileURL(
        path.join(__dirname, "..", "..", "apps", "worker", "src", "logger.js"),
      ).href
    );
    ({ pool: dbPool } = await import(
      pathToFileURL(path.join(path.dirname(workerModulePath), "..", "db.js"))
        .href
    ));
  });

  beforeEach(async () => {
    originalEnv = { ...process.env };
    originalPost = axios.post;
    originalInfo = loggerModule.logger.info;
    originalWarn = loggerModule.logger.warn;
    originalError = loggerModule.logger.error;
    originalDbQuery = dbPool.query;
    dbPool.query = async () => ({ rows: [] });
    // Isolate the module's credential cache from other notifier suites.
    ({ sendWhatsApp, setWhatsAppHttpPostOverride } = await import(
      `${pathToFileURL(workerModulePath).href}?test=${require("node:crypto").randomUUID()}`
    ));
    axios.post = async () => {
      throw new Error(
        "Unexpected outbound request in credential validation test",
      );
    };
    loggerModule.logger.info = () => {};
    loggerModule.logger.warn = () => {};
    loggerModule.logger.error = () => {};
  });

  afterEach(() => {
    process.env = originalEnv;
    axios.post = originalPost;
    loggerModule.logger.info = originalInfo;
    loggerModule.logger.warn = originalWarn;
    loggerModule.logger.error = originalError;
    dbPool.query = originalDbQuery;
  });

  it("returns dry-run success when WHATSAPP_DRY_RUN is enabled", async () => {
    process.env.NODE_ENV = "production";
    process.env.WHATSAPP_DRY_RUN = "true";
    const result = await sendWhatsApp({
      to: "+14155550100",
      body: "hello",
      idempotencyKey: "abc",
    });
    expect(result).to.deep.equal({ success: true, messageSid: "DRY_RUN_SID" });
  });

  it("returns not configured when credentials are missing", async () => {
    process.env.NODE_ENV = "production";
    delete process.env.TWILIO_ACCOUNT_SID;
    delete process.env.TWILIO_AUTH_TOKEN;
    delete process.env.TWILIO_WHATSAPP_FROM;
    const result = await sendWhatsApp({ to: "+14155550100", body: "hello" });
    expect(result.success).to.equal(false);
    expect(result.code).to.equal("WHATSAPP_NOT_CONFIGURED");
  });

  it("rejects invalid recipients", async () => {
    process.env.NODE_ENV = "production";
    process.env.TWILIO_ACCOUNT_SID = "sid";
    process.env.TWILIO_AUTH_TOKEN = "token";
    process.env.TWILIO_WHATSAPP_FROM = "+14155559999";
    const result = await sendWhatsApp({ to: "", body: "hello" });
    expect(result).to.deep.include({
      success: false,
      code: "INVALID_RECIPIENT",
    });
  });

  it("logs the cause of a failed request without its message or recipient", async () => {
    process.env.NODE_ENV = "production";
    process.env.TWILIO_ACCOUNT_SID = "sid";
    process.env.TWILIO_AUTH_TOKEN = "token";
    process.env.TWILIO_WHATSAPP_FROM = "+14155559999";
    const lines = [];
    loggerModule.logger.error = (...args) => lines.push(args);
    setWhatsAppHttpPostOverride(async () => {
      throw Object.assign(new Error("timeout for +14155550100"), {
        code: "ECONNABORTED",
      });
    });
    const result = await sendWhatsApp({ to: "+14155550100", body: "hello" });
    expect(result).to.include({ success: false, code: "SEND_ERROR" });
    expect(lines).to.have.length(1);
    const [message, { location, ...details }] = lines[0];
    expect(message).to.equal("whatsapp-send-failed");
    expect(details).to.deep.equal({
      provider: "twilio",
      errorType: "Error",
      errorCode: "ECONNABORTED",
    });
    if (location !== undefined) {
      expect(location).to.match(/^apps\/worker\/src\/notify\/whatsapp\.js:\d+$/);
    }
    expect(JSON.stringify(lines)).not.to.match(/timeout for|14155550100|\*{3}0100/);
  });

  it("requires a body when contentSid is not provided", async () => {
    process.env.NODE_ENV = "production";
    process.env.TWILIO_ACCOUNT_SID = "sid";
    process.env.TWILIO_AUTH_TOKEN = "token";
    process.env.TWILIO_WHATSAPP_FROM = "+14155559999";
    const result = await sendWhatsApp({ to: "+14155550100", body: "   " });
    expect(result).to.deep.include({
      success: false,
      code: "BODY_REQUIRED",
    });
  });
});
