#!/usr/bin/env node
import { failureMetadata } from "./failure-metadata.js";
import recipientVerification from "../../../packages/recipient-verification/index.js";
import { weeklyDigestJob } from "./weekly-digest.js";
import { logger } from "./logger.js";
import { warnIfNodeUseEnvProxyUnsupported } from "./proxy-compat-check.js";
import {
  gWeeklyDigestLastRun,
  gWeeklyDigestLastRunSuccess,
  pushMetrics,
} from "./metrics.js";

async function run() {
  warnIfNodeUseEnvProxyUnsupported();
  logger.info("recipient verification mode", recipientVerification.describeEnforcement());
  try {
    await weeklyDigestJob();
    process.exit(0);
  } catch {

    // Mark run as failed in metrics
    try {
      gWeeklyDigestLastRun.set(Date.now() / 1000);
      gWeeklyDigestLastRunSuccess.set(0);
      await pushMetrics("weekly-digest");
    } catch (_err) {
      logger.debug("Non-critical operation failed", failureMetadata(_err));
    }

    process.exit(1);
  }
}

run();
