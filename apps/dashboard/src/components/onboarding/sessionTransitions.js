// Pure session transitions for the wizard page. Kept separate from the
// component so the rules about what survives a change are testable.

import { GOALS } from './modules.js';
import { switchObjective } from './certopsScope.js';
import { GUIDED_IMPORT_STEPS } from './importFlow.js';

/**
 * Whether the guide reached its end. What comes next is then a new journey, on
 * a clean session (SessionController.restart), even for the same goal: only a
 * journey left halfway is resumed with its steps still done. Import goals end
 * right after the import, before any status is saved, so the plan counts too.
 */
export function isJourneyFinished(session, plan) {
  return session?.status === 'completed' || plan?.complete === true;
}

/**
 * Leaving the current goal clears only the goal and its step flags. Facts the
 * server already holds (imports, agent and certificate progress, the chosen
 * provider) are kept, because the next goal may be satisfied by them and the
 * planner re-derives status from reality anyway.
 */
export function clearGoal(session) {
  const progress = session.progress || {};
  return {
    intent: { ...session.intent, goal: '' },
    progress: {
      imported: progress.imported || [],
      certops: progress.certops || {},
      notificationsReviewed: progress.notificationsReviewed === true,
    },
    status: 'in_progress',
  };
}

/**
 * Progress to keep when the chosen goal changes. Imports stay, step flags are
 * reset, and a certificate goal swaps in its own objective's saved progress
 * while parking the previous one. When the import is the whole journey, an
 * earlier one does not count: choosing the goal again means importing again.
 */
export function progressForGoalChange(
  progress,
  goalId,
  guidedImportSteps = GUIDED_IMPORT_STEPS
) {
  const objective = GOALS[goalId]?.certopsObjective;
  const steps = guidedImportSteps ? [] : GOALS[goalId]?.steps || [];
  return {
    imported: (progress?.imported || []).filter(i => !steps.includes(i.step)),
    certops: objective
      ? switchObjective(progress?.certops, objective)
      : progress?.certops || {},
  };
}

export function skipStep(session, stepId) {
  return {
    progress: {
      ...session.progress,
      skipped: Array.from(
        new Set([...(session.progress?.skipped || []), stepId])
      ),
    },
  };
}
