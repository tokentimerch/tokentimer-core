import { createContext, useContext } from 'react';

// The signed-in user. App provides it to every signed-in page.
export const SessionContext = createContext(null);

/**
 * Only a System admin is expected to reach the server and its logs. The
 * workspace admin role says nothing about that.
 */
export function useIsSystemAdmin() {
  return useContext(SessionContext)?.isAdmin === true;
}
