// API pública de @josepanz/guardian-react: sesión BFF sin tokens en JS, refresh single-flight entre
// pestañas, CSRF automático y permisos para la UI.
export { GuardianHttp, type FetchFn, type GuardianHttpOptions } from "./http.js";
export { hasPermission, permissionMatches } from "./permissions.js";
export {
  GuardianProvider,
  RequirePermission,
  useGuardian,
  useHasPermission,
  useSession,
  type GuardianContextValue,
  type GuardianProviderProps,
  type RequirePermissionProps,
  type SessionInfo,
  type SessionState,
} from "./provider.js";
export {
  RefreshCoordinator,
  type LockManagerLike,
  type RefreshCoordinatorOptions,
} from "./refresh.js";
