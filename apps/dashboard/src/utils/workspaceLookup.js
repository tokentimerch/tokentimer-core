import apiClient, { API_ENDPOINTS, workspaceAPI } from './apiClient';
import {
  isWorkspaceAccessible,
  pickAccessibleWorkspace,
} from './lastWorkspacePreference.js';

const PAGE_SIZE = 100;
const MAX_PAGES = 50;

/**
 * Reads one workspace without showing an error message.
 * 'gone' means that the server refused it (403, 404) or that it is frozen.
 * 'unknown' covers network errors and 5xx: callers keep the requested ID.
 */
export async function lookUpWorkspace(id) {
  try {
    const { data } = await apiClient.get(API_ENDPOINTS.WORKSPACE(id));
    return isWorkspaceAccessible(data)
      ? { state: 'ok', workspace: data }
      : { state: 'gone', workspace: null };
  } catch (error) {
    const status = error?.response?.status;
    return {
      state: status === 403 || status === 404 ? 'gone' : 'unknown',
      workspace: null,
    };
  }
}

export function isManagerRole(role) {
  return ['admin', 'workspace_manager'].includes(
    String(role || '').toLowerCase()
  );
}

/** True if the user is a manager or owner of any workspace, on any page. */
export async function hasManagerRoleAnywhere() {
  for (let page = 0; page < MAX_PAGES; page += 1) {
    const result = await workspaceAPI.list(PAGE_SIZE, page * PAGE_SIZE);
    const items = result?.items || [];
    if (items.some(item => isManagerRole(item.role))) return true;
    if (items.length < PAGE_SIZE) return false;
  }
  return false;
}

/**
 * The first page of workspaces plus the requested one when it sits further,
 * and the workspace to show as selected. `selected` is null when the requested
 * workspace cannot be read, so that no other name is shown in its place.
 */
export async function loadWorkspaceSelection({ requestedId, lastWorkspaceId }) {
  const result = await workspaceAPI.list(50, 0);
  let workspaces = result?.items || [];
  if (
    requestedId &&
    !workspaces.some(item => String(item.id) === String(requestedId))
  ) {
    const { state, workspace } = await lookUpWorkspace(requestedId);
    if (state === 'unknown') return { workspaces, selected: null };
    if (workspace) workspaces = [...workspaces, workspace];
  }
  const chosenId = pickAccessibleWorkspace({
    urlWorkspaceId: requestedId,
    lastWorkspaceId,
    workspaces,
  });
  return {
    workspaces,
    selected: chosenId
      ? workspaces.find(item => String(item.id) === String(chosenId)) || null
      : null,
  };
}
