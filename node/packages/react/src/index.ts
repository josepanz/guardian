// API pública de @josepanz/guardian-react: sesión BFF sin tokens en JS, refresh single-flight entre
// pestañas, CSRF automático y permisos para la UI.
export { GuardianHttp, type FetchFn, type GuardianHttpOptions } from "./http.js";
export { hasPermission, permissionMatches } from "./permissions.js";
export {
  attributeLabel,
  sessionAttributes,
  type AttributeType,
  type AttributeValue,
  type SelfAttributeField,
  type SessionAttributes,
} from "./attributes.js";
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
export * from "./headless/index.js";
export {
  THEME_API_VERSION,
  applyBranding,
  effectiveScheme,
  fontOriginAllowed,
  loadThemeConfig,
  parseBrandingTokens,
  resolveScreenTokens,
  safeHttpsUrl,
  type ApplyBrandingOptions,
  type BrandingTokens,
  type ColorScheme,
  type Palette,
  type ScreenTokens,
  type TextsByLang,
} from "./branding.js";
