import CertOpsBadge from './CertOpsBadge.jsx';
import { jobStatusLabel, jobStatusScheme } from './certopsJobsFormat';

/**
 * Subtle status chip for a CertOps job.
 *
 * A job keeps its unknown outcome as its status. The API clears the
 * reconciliation flag only after a later check has verified that outcome.
 *
 * @param {{ status?: string, job?: { status?: string, needsOperatorReconciliation?: boolean } }} props
 */
export default function JobStatusBadge({ status, job }) {
  const value = job?.status ?? status;
  const reconciled =
    value === 'orphaned_unknown_effect' &&
    job?.needsOperatorReconciliation === false;
  return (
    <CertOpsBadge colorScheme={reconciled ? 'gray' : jobStatusScheme(value)}>
      {reconciled ? 'Reconciled' : jobStatusLabel(value)}
    </CertOpsBadge>
  );
}
