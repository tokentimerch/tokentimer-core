import { formatAgentLabel } from './certopsAgentLabel.js';
import { subjectTypeLabel, truncateId } from './certopsJobsFormat.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * What a job acts on, in words an operator recognises: the certificate name
 * when the API knows it, else the id. A generated id is shortened; an id
 * chosen by the caller of the API is a name of its own and stays whole.
 */
export function jobSubjectText(job) {
  if (job?.subjectName) return job.subjectName;
  const id = String(job?.subjectId || '');
  if (!id) return '';
  const label = subjectTypeLabel(job.subjectType) || 'Subject';
  return `${label}: ${UUID.test(id) ? truncateId(id) : id}`;
}

/** The agent's own name, without its id unless it has no name. */
export function agentShortName(agentId, agentsById) {
  const id = agentId ? String(agentId) : '';
  if (!id) return '';
  const full = formatAgentLabel(id, agentsById);
  return full === id ? truncateId(id) : full.slice(0, -` (${id})`.length);
}

/** What happens once a pending job is decided, for the approval dialog. */
export function decisionOutcomeText({
  approving,
  confirming,
  agentLabel,
  paused = false,
}) {
  if (!approving) {
    return 'The job never runs and is marked Rejected. This cannot be undone. To do this work later, create a new job.';
  }
  const lead = confirming ? 'Once you confirm,' : 'Once approved,';
  if (paused) {
    return `${lead} this job waits. Certificate operations are paused for this workspace, so ${agentLabel || 'an agent'} runs it only after someone resumes them.`;
  }
  return agentLabel
    ? `${lead} ${agentLabel} runs this job at its next check-in.`
    : `${lead} the first agent able to run this job picks it up.`;
}
