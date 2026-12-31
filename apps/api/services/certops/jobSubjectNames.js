"use strict";

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Resolves what a job acts on to a name an operator recognises. A job row only
 * keeps ids, so without this an approver sees "mc_18dgk1m" instead of the
 * certificate they are about to renew.
 *
 * Only public certificate names are read (common name or first DNS name) and
 * the name of a trust anchor. File paths, sources and agents never are, so the
 * result is safe for workspace viewers.
 */

const SUBJECT_NAMES_SQL = `
  SELECT 'identity' AS kind, i.id::text AS id, NULLIF(i.common_name, '') AS name
    FROM certops_certificate_identities i
   WHERE i.workspace_id = $1 AND i.id = ANY($2::uuid[])
  UNION ALL
  SELECT 'managed_certificate', mc.id::text,
         COALESCE(NULLIF(mc.common_name, ''), mc.subject_alt_names[1])
    FROM managed_certificates mc
   WHERE mc.workspace_id = $1 AND mc.id = ANY($3::uuid[])
  UNION ALL
  SELECT 'trust_anchor', ta.id::text, COALESCE(NULLIF(ta.name, ''), ta.subject_common_name)
    FROM certops_trust_anchors ta
   WHERE ta.workspace_id = $1 AND ta.id = ANY($4::uuid[])`;

function uuids(values) {
  return [...new Set(values
    .filter((value) => UUID_PATTERN.test(String(value || "")))
    .map((value) => String(value).toLowerCase()))];
}

function subjectIds(jobs, subjectType) {
  return uuids(
    jobs.filter((job) => job?.subjectType === subjectType).map((job) => job.subjectId),
  );
}

async function attachJobSubjectNames({ db, workspaceId, jobs }) {
  const list = Array.isArray(jobs) ? jobs : [];
  const identities = uuids(list.map((job) => job?.certificateIdentityId));
  const certificates = subjectIds(list, "managed_certificate");
  const anchors = subjectIds(list, "trust_anchor");
  const names = new Map();

  if (identities.length || certificates.length || anchors.length) {
    const result = await db.query(SUBJECT_NAMES_SQL, [
      workspaceId,
      identities,
      certificates,
      anchors,
    ]);
    for (const row of result.rows || []) {
      if (row.name) names.set(`${row.kind}:${row.id}`, row.name);
    }
  }

  const nameOf = (kind, id) => names.get(`${kind}:${String(id || "").toLowerCase()}`);
  return list.map((job) => ({
    ...job,
    // The certificate the job was created for wins over the current record,
    // which a renewal may have moved to another certificate since.
    subjectName:
      nameOf("identity", job?.certificateIdentityId) ||
      nameOf(job?.subjectType, job?.subjectId) ||
      null,
  }));
}

module.exports = { attachJobSubjectNames };
