"use strict";

function queryActiveRenewalFixture(sql, params, jobs) {
  if (!sql.includes("FROM certificate_jobs WHERE workspace_id = $1 AND subject_type = $2 AND lower(subject_id) = lower($3) AND status = ANY($4) AND operation = $5") ||
      !sql.includes("COALESCE(mode, 'real') = 'real'")) return null;

  const [workspaceId, subjectType, subjectId, statuses, operation] = params;
  const rows = jobs.filter((row) =>
    row.workspace_id === workspaceId &&
    row.subject_type === subjectType &&
    String(row.subject_id).toLowerCase() === subjectId.toLowerCase() &&
    statuses.includes(row.status) &&
    row.operation === operation &&
    (row.mode ?? "real") === "real");

  rows.sort((left, right) =>
    new Date(right.created_at) - new Date(left.created_at) ||
    String(left.id).localeCompare(String(right.id)));
  return { rows: rows.slice(0, 1) };
}

module.exports = { queryActiveRenewalFixture };
