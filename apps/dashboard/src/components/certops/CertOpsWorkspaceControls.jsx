import { Switch } from '@chakra-ui/react';
import { useOutletContext } from 'react-router';
import { showError, showSuccess } from '../../utils/toast.js';
import { DashboardPanel, DashboardPanelHeader } from '../DashboardPrimitives';
import {
  SettingsActionList,
  SettingsActionRow,
} from '../SettingsPageShell.jsx';
import CertOpsBadge from './CertOpsBadge.jsx';
import AssistantWorkspacePolicyRow from './AssistantWorkspacePolicyRow.jsx';
import {
  useCertOpsIsWorkspaceAdmin,
  useCertOpsWorkspaceKillSwitch,
} from './useCertOps.js';

function JobApprovalPolicyRow({ controller }) {
  const isAdmin = useCertOpsIsWorkspaceAdmin();
  const {
    certOpsRequireApprovalAlways,
    jobApprovalMode,
    loading,
    error,
    saving,
    setRequireApprovalAlways,
  } = controller;
  const resolved =
    !loading && !error && certOpsRequireApprovalAlways !== undefined;
  const soloConfirmation = resolved && jobApprovalMode === 'solo_confirmation';
  const handleToggle = async event => {
    const next = event.target.checked;
    try {
      await setRequireApprovalAlways(next);
      showSuccess(
        next ? 'Workspace Job approval is on' : 'Workspace Job approval is off'
      );
    } catch (failure) {
      showError(
        failure?.response?.data?.error ||
          'Could not update the approval policy. Please try again.'
      );
    }
  };
  return (
    <SettingsActionRow
      label='Job approval'
      description={
        soloConfirmation
          ? 'This installation lets an authorized operator confirm eligible jobs.'
          : 'Require a different approver before new jobs can run.'
      }
      note={
        soloConfirmation
          ? 'Workspace Job approval still governs assistant and machine-token requests. Turn it off before enabling automatic distribution.'
          : isAdmin
            ? 'Applies to all job sources. Scheduled renewals also wait for approval when enabled.'
            : 'Only workspace admins can enable or disable job approval.'
      }
      status={
        <>
          <CertOpsBadge
            colorScheme={
              resolved && certOpsRequireApprovalAlways ? 'blue' : 'gray'
            }
          >
            {!resolved
              ? error
                ? 'Unavailable'
                : 'Checking…'
              : certOpsRequireApprovalAlways
                ? 'On'
                : 'Off'}
          </CertOpsBadge>
          {soloConfirmation ? (
            <CertOpsBadge colorScheme='blue'>Solo confirmation</CertOpsBadge>
          ) : null}
        </>
      }
      showDivider
    >
      {isAdmin && resolved ? (
        <Switch
          size='md'
          isChecked={certOpsRequireApprovalAlways === true}
          isDisabled={saving}
          onChange={handleToggle}
          aria-label={
            soloConfirmation
              ? 'Workspace Job approval'
              : 'Require approval for every new job'
          }
        />
      ) : null}
    </SettingsActionRow>
  );
}

function LocalJobApprovalPolicyRow() {
  const controller = useCertOpsWorkspaceKillSwitch();
  return <JobApprovalPolicyRow controller={controller} />;
}

export default function CertOpsWorkspaceControls({ children }) {
  const controller = useOutletContext()?.killSwitch;

  return (
    <DashboardPanel id='workspace-controls'>
      <DashboardPanelHeader
        title='Workspace controls'
        description='Control job execution and assistant access in this workspace.'
      />
      <SettingsActionList>
        {children}
        {controller ? (
          <JobApprovalPolicyRow controller={controller} />
        ) : (
          <LocalJobApprovalPolicyRow />
        )}
        <AssistantWorkspacePolicyRow />
      </SettingsActionList>
    </DashboardPanel>
  );
}
