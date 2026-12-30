import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID } from "node:crypto";
import winston from "winston";
import logScrubber from "@tokentimer/log-scrub";
import { failureMetadata } from "./failure-metadata.js";
import { cLogError } from "./metrics.js";

const { sanitizeLogRecord } = logScrubber;

const isDev =
  process.env.NODE_ENV === "development" || process.env.NODE_ENV === "test";
const isStaging = process.env.NODE_ENV === "staging";

const safeLogFormat = winston.format((info) => {
  const sanitized = sanitizeLogRecord(info);
  for (const key of Object.keys(info)) delete info[key];
  Object.assign(info, sanitized);
  return info;
});

// Create Winston logger
const logger = winston.createLogger({
  level: isDev ? "debug" : "info",
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.errors({ stack: true }),
    safeLogFormat(),
    winston.format.json(),
  ),
  defaultMeta: { service: "tokentimer-worker" },
  transports: [],
});

const workerRun = new AsyncLocalStorage();
const write = logger.write;
logger.write = function (record, ...args) {
  const run = workerRun.getStore();
  if (run?.active) {
    // Stamp the record before Winston can buffer it.
    record.runId = run.id;
    record.worker = run.worker;
  }
  return write.call(this, record, ...args);
};

function runWorkerJob(worker, work) {
  const run = { id: randomUUID(), worker, active: true };
  return workerRun.run(run, async () => {
    logger.info("Worker run started");
    try {
      const result = await work();
      logger.info("Worker run finished");
      return result;
    } catch (error) {
      logger.error("Worker run failed", failureMetadata(error));
      throw error;
    } finally {
      run.active = false;
    }
  });
}

// Add transports based on environment
if (isDev) {
  // Development: Console transport with colors
  logger.add(
    new winston.transports.Console({
      format: winston.format.combine(
        winston.format.colorize(),
        winston.format.simple(),
      ),
    }),
  );
} else if (isStaging) {
  // Staging: Console transport with timestamps (goes to stdout/stderr)
  logger.add(
    new winston.transports.Console({
      format: winston.format.combine(
        winston.format.timestamp(),
        winston.format.printf(({ timestamp, level, message, ...meta }) => {
          return `[${timestamp}] [${level.toUpperCase()}] ${message} ${Object.keys(meta).length ? JSON.stringify(meta) : ""}`;
        }),
      ),
    }),
  );
} else {
  // Production: Console transport (will go to stdout/stderr)
  logger.add(
    new winston.transports.Console({
      format: winston.format.combine(
        winston.format.timestamp(),
        winston.format.json(),
      ),
    }),
  );
}

// Hook: increment error metric on any error-level log
const origError = logger.error.bind(logger);
logger.error = (...args) => {
  try {
    cLogError.labels("tokentimer-worker").inc();
  } catch (_) {}
  return origError(...args);
};

export function withoutWorkerRun(callback) {
  return workerRun.exit(callback);
}

export { logger, runWorkerJob };
