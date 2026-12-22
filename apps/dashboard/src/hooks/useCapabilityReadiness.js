import { useCallback, useEffect, useRef, useState } from 'react';
import apiClient, { API_ENDPOINTS } from '../utils/apiClient.js';

const IDLE = Object.freeze({ data: null, error: '', loading: false });

/**
 * Loads what works in a workspace and what does not. Reading is free of side
 * effects on the server, so it is safe to refresh at any time.
 *
 * @param {string|null} workspaceId
 * @returns {{ data: object|null, error: string, loading: boolean, refetch: () => Promise<void> }}
 */
export function useCapabilityReadiness(workspaceId) {
  const [state, setState] = useState(IDLE);
  const generation = useRef(0);

  const load = useCallback(
    async ({ keepData }) => {
      const current = ++generation.current;
      if (!workspaceId) {
        setState(IDLE);
        return;
      }
      setState(previous => ({
        data: keepData ? previous.data : null,
        error: '',
        loading: true,
      }));
      try {
        const response = await apiClient.get(
          API_ENDPOINTS.WORKSPACE_CONTROL_CENTER_READINESS(workspaceId),
          { _suppressLog: keepData }
        );
        if (current !== generation.current) return;
        setState({ data: response?.data || null, error: '', loading: false });
      } catch (err) {
        if (current !== generation.current) return;
        // An old answer could show "Ready" for something that just broke.
        setState({
          data: null,
          error:
            err?.response?.status === 403
              ? 'You need manager or admin access to view this section.'
              : 'Workspace readiness could not be loaded. Refresh to check again.',
          loading: false,
        });
      }
    },
    [workspaceId]
  );

  useEffect(() => {
    load({ keepData: false });
    return () => {
      generation.current += 1;
    };
  }, [load]);

  const refetch = useCallback(() => load({ keepData: true }), [load]);
  return { ...state, refetch };
}
