import {
  createContext,
  useContext,
  useEffect,
  useMemo,
  useCallback,
  useRef,
  useState,
} from 'react';
import { useLocation, useNavigate, useSearchParams } from 'react-router';
import { workspaceAPI } from './apiClient';
import {
  isWorkspaceAccessible,
  pickAccessibleWorkspace,
  readLastWorkspaceId,
  readSessionLastWorkspaceId,
  writeLastWorkspaceId,
} from './lastWorkspacePreference';
import { lookUpWorkspace } from './workspaceLookup.js';
import {
  clearInventoryFiltersForWorkspaceSwitch,
  isInventoryDashboardPath,
} from '../hooks/useInventoryUrlState.js';

const WorkspaceContext = createContext(null);

const SUBSTITUTE_KEY = 'tt_unconfirmed_workspace';

// Kept per tab so that a reload still asks the user to confirm the workspace.
function readSubstitute() {
  try {
    return JSON.parse(sessionStorage.getItem(SUBSTITUTE_KEY));
  } catch (_) {
    return null;
  }
}

function writeSubstitute(substitute) {
  try {
    if (substitute) {
      sessionStorage.setItem(SUBSTITUTE_KEY, JSON.stringify(substitute));
    } else {
      sessionStorage.removeItem(SUBSTITUTE_KEY);
    }
  } catch (_) {
    // The in-memory value still applies when storage is unavailable.
  }
}

const PUBLIC_WORKSPACE_PATHS = new Set([
  '/login',
  '/register',
  '/reset-password',
  '/verify-email',
  '/',
  '/pricing',
  '/privacy-policy',
  '/terms-of-service',
]);

function isPublicWorkspacePath(path) {
  if (PUBLIC_WORKSPACE_PATHS.has(path)) return true;
  return (
    path.startsWith('/solutions') ||
    path.startsWith('/blog') ||
    path.startsWith('/faq')
  );
}

function idsEqual(left, right) {
  if (left == null || left === '' || right == null || right === '') {
    return false;
  }
  return String(left) === String(right);
}

// First candidate that the user can use, in order. Candidates on the first
// page are judged from that page. Others are confirmed with the server.
async function pickRequestedWorkspace(candidates, items) {
  const known = new Set(items.map(item => String(item.id)));
  const usable = new Set(
    items.filter(isWorkspaceAccessible).map(item => String(item.id))
  );
  for (const candidate of candidates) {
    if (candidate == null || candidate === '') continue;
    const id = String(candidate);
    if (usable.has(id)) return id;
    if (known.has(id)) continue;
    if ((await lookUpWorkspace(id)).state !== 'gone') return id;
  }
  return null;
}

export function WorkspaceProvider({ children, accountId = null }) {
  const navigate = useNavigate();
  const location = useLocation();
  const [searchParams] = useSearchParams();
  const pendingIdRef = useRef(null);
  const selectionEpochRef = useRef(0);
  const searchParamsRef = useRef(searchParams);
  const locationRef = useRef(location);
  const selectWorkspaceRef = useRef(null);
  searchParamsRef.current = searchParams;
  locationRef.current = location;

  const [workspaceId, setWorkspaceId] = useState(() => {
    return searchParams.get('workspace') || null;
  });
  // The workspace selected in place of one that a link named and the user cannot
  // open. It stays unconfirmed until the user continues in it or opens another.
  const [substitute, setSubstitute] = useState(readSubstitute);
  useEffect(() => writeSubstitute(substitute), [substitute]);
  const linkRefused =
    idsEqual(substitute?.workspaceId, workspaceId) &&
    (substitute.accountId == null || idsEqual(substitute.accountId, accountId));

  const selectWorkspace = useCallback(
    (id, { replace = false, confirm = false } = {}) => {
      if (id == null || id === '') return;
      pendingIdRef.current = String(id);
      selectionEpochRef.current += 1;
      const current = locationRef.current;
      const params = new URLSearchParams(current.search);
      const previous = params.get('workspace');
      params.set('workspace', id);
      if (
        previous &&
        String(previous) !== String(id) &&
        isInventoryDashboardPath(current.pathname)
      ) {
        clearInventoryFiltersForWorkspaceSwitch(params);
      }
      const path =
        current.pathname ||
        (typeof window !== 'undefined' ? window.location.pathname : '/') ||
        '/';
      const hash =
        current.hash ||
        (typeof window !== 'undefined' ? window.location.hash : '') ||
        '';
      navigate(`${path}?${params.toString()}${hash}`, { replace });
      setWorkspaceId(id);
      // Automatic selections repeat the current workspace: they confirm nothing.
      setSubstitute(previousSubstitute =>
        !confirm && idsEqual(previousSubstitute?.workspaceId, id)
          ? previousSubstitute
          : null
      );
      writeLastWorkspaceId(accountId, id);
    },
    [navigate, accountId]
  );
  selectWorkspaceRef.current = selectWorkspace;

  useEffect(() => {
    const inUrl = searchParams.get('workspace');
    if (!inUrl) return;
    if (pendingIdRef.current && !idsEqual(inUrl, pendingIdRef.current)) {
      return;
    }
    setWorkspaceId(inUrl);
    if (idsEqual(inUrl, pendingIdRef.current)) {
      pendingIdRef.current = null;
    }
  }, [searchParams]);

  useEffect(() => {
    const path = location.pathname || '';
    if (isPublicWorkspacePath(path)) return;
    // Management validates the link against every page. A first-page fallback
    // here could silently open another workspace before that check completes.
    if (path === '/workspaces' && searchParamsRef.current.get('workspace'))
      return;

    let cancelled = false;
    const epochAtStart = selectionEpochRef.current;

    async function restoreAccessibleWorkspace() {
      let items = [];
      try {
        const ws = await workspaceAPI.list(50, 0);
        items = ws?.items || [];
      } catch (_) {
        items = [];
      }
      if (cancelled) return;

      const lastWorkspaceId =
        accountId != null && accountId !== ''
          ? readLastWorkspaceId(accountId)
          : readSessionLastWorkspaceId();

      const applyChosen = chosen => {
        if (!chosen) return;
        const inUrl = searchParamsRef.current.get('workspace');
        if (idsEqual(inUrl, chosen)) {
          setWorkspaceId(chosen);
          // Banner/deep links set the URL without going through selectWorkspace.
          // Persist them so a later navigation that omits ?workspace= does not
          // snap back to an older last-workspace (e.g. Platform Operations).
          writeLastWorkspaceId(accountId, chosen);
          if (idsEqual(pendingIdRef.current, chosen)) {
            pendingIdRef.current = null;
          }
          return;
        }
        selectWorkspaceRef.current(chosen, { replace: true });
      };

      const livePending = pendingIdRef.current;
      if (livePending) {
        const pendingChosen = await pickRequestedWorkspace(
          [livePending],
          items
        );
        if (cancelled) return;
        if (idsEqual(pendingChosen, livePending)) {
          applyChosen(pendingChosen);
          return;
        }
      }

      if (selectionEpochRef.current !== epochAtStart) {
        const liveUrl = searchParamsRef.current.get('workspace');
        const liveChosen = await pickRequestedWorkspace([liveUrl], items);
        if (cancelled) return;
        if (idsEqual(liveUrl, liveChosen)) {
          applyChosen(liveChosen);
        }
        return;
      }

      const linked = searchParamsRef.current.get('workspace');
      const requested = await pickRequestedWorkspace(
        [linked, lastWorkspaceId],
        items
      );
      if (cancelled || selectionEpochRef.current !== epochAtStart) return;
      const chosen =
        requested ?? pickAccessibleWorkspace({ workspaces: items });
      applyChosen(chosen);
      if (!linked) return;
      if (!idsEqual(linked, requested)) {
        setSubstitute({ accountId, workspaceId: chosen });
      } else {
        setSubstitute(current =>
          idsEqual(current?.workspaceId, linked) ? current : null
        );
      }
    }

    restoreAccessibleWorkspace();
    return () => {
      cancelled = true;
    };
  }, [accountId, location.pathname]);

  const value = useMemo(
    () => ({ workspaceId, selectWorkspace, linkRefused }),
    [workspaceId, selectWorkspace, linkRefused]
  );

  return (
    <WorkspaceContext.Provider value={value}>
      {children}
    </WorkspaceContext.Provider>
  );
}

export function useWorkspace() {
  const ctx = useContext(WorkspaceContext);
  if (!ctx)
    throw new Error('useWorkspace must be used within WorkspaceProvider');
  return ctx;
}
