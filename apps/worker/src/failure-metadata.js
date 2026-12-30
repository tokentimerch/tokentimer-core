// Describes a failure for the logs without its message, which can hold a
// provider response, a URL or a recipient. Kept apart from db.js: the logger
// needs this module, but loading db.js reads the root .env file, may print to
// stdout, and creates a pool.
const connectionFailures = new WeakMap();

// Some connection failures have no SQLSTATE or system code. Match only fixed
// driver messages at the connection boundary. Never log the message itself.
const connectionCodes = new Map([
  ["Connection terminated due to connection timeout", "DB_CONNECTION_TIMEOUT"],
  ["timeout exceeded when trying to connect", "DB_CONNECTION_TIMEOUT"],
  ["timeout expired", "DB_CONNECTION_TIMEOUT"],
  ["Connection terminated unexpectedly", "DB_CONNECTION_LOST"],
  ["Connection terminated", "DB_CONNECTION_LOST"],
  ["The server does not support SSL connections", "DB_TLS_UNSUPPORTED"],
  ["SASL: SCRAM-SERVER-FIRST-MESSAGE: client password must be a string", "DB_PASSWORD_REQUIRED"],
  ["SASL: SCRAM-SERVER-FIRST-MESSAGE: client password must be a non-empty string", "DB_PASSWORD_REQUIRED"],
]);

// PostgreSQL (28P01), Node.js and SMTP (ENOTFOUND), TLS (CERT_HAS_EXPIRED),
// TokenTimer (WEBHOOK_INVALID_URL) and Twilio (20003) codes.
const CODE_RE = /^(?:[0-9A-Z]{5}|\d{1,6}|E[A-Z0-9]{2,30}|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)$/;
const FRAME_RE = /^\s+at .*?((?:apps|packages)\/(?:[\w.@-]+\/)*[\w.-]+\.[cm]?js:\d+):\d+\)?$/;

export function recordConnectionFailure(error) {
  if (!error || typeof error !== "object") return;
  if (error.code === "ECONNREFUSED") {
    connectionFailures.set(error, "DB_CONNECTION_REFUSED");
  } else if (!error.code && connectionCodes.has(error.message)) {
    connectionFailures.set(error, connectionCodes.get(error.message));
  }
}

// Copy only the opaque database key. Idempotency keys and delivery inputs
// can include the destination, message or provider configuration.
export function deliveryReference({ alertId, digestRecipientId, notificationId } = {}) {
  const refs = {};
  for (const [key, value] of Object.entries({ alertId, digestRecipientId, notificationId })) {
    if (
      (Number.isSafeInteger(value) && value > 0) ||
      (typeof value === "string" && /^(?:[1-9]\d{0,18}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/i.test(value))
    ) refs[key] = value;
  }
  return refs;
}

function failureLocation(error) {
  // Skip the message: it is untrusted and can imitate a stack frame.
  const header = `${error.name}: ${error.message}`;
  const stack = String(error.stack || "");
  if (!stack.startsWith(header)) return undefined;
  for (const line of stack.slice(header.length).split("\n")) {
    if (line.includes("node_modules")) continue;
    const frame = FRAME_RE.exec(line.replaceAll("\\", "/"));
    if (frame) return frame[1];
  }
  return undefined;
}

// Accepts a thrown error or a failed { code, status } provider result.
export function failureMetadata(failure) {
  const metadata = {};
  const connectionCode = connectionFailures.get(failure);
  if (connectionCode) metadata.failureCode = connectionCode;
  if (failure instanceof Error) {
    metadata.errorType = failure.constructor.name;
    const location = failureLocation(failure);
    if (location) metadata.location = location;
  }
  // Nodemailer (originalCode) and webhook-safety (causeCode) replace the network
  // or TLS code with a general one, so read the kept code first.
  const code = [failure?.originalCode, failure?.causeCode, failure?.code, failure?.cause?.code]
    .map((value) => String(value ?? ""))
    .find((value) => value.length <= 60 && CODE_RE.test(value));
  if (code) metadata.errorCode = code;
  const statusCode = [failure?.responseCode, failure?.status].find(Number.isInteger);
  if (statusCode) metadata.statusCode = statusCode;
  return metadata;
}
