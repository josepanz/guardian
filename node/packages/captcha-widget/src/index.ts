// API pública de @josepanz/guardian-captcha-widget (ESM/CJS). El script servido por el auth-server
// (`api.js`) es el bundle IIFE de `iife.ts`; este índice es para quien lo consume por npm.
export { CaptchaWidget } from "./controller";
export type { WidgetOptions } from "./controller";
export { defineGuardianCaptcha, GuardianCaptchaElement, ELEMENT_NAME } from "./element";
export { createApi } from "./turnstile-compat";
export type { CaptchaApiSurface, RenderParams } from "./turnstile-compat";
export { solvePow, leadingZeroBits } from "./pow";
export {
  APPEARANCES,
  EXECUTIONS,
  REFRESH_EXPIRED,
  RETRIES,
  PROVIDER_LANGUAGES,
  SIZES,
  WIDGET_MODES,
  parseUiOptions,
} from "./options";
export type {
  Appearance,
  Execution,
  ProviderLanguage,
  RefreshExpired,
  RetryMode,
  UiOptions,
  WidgetMode,
  WidgetSize,
} from "./options";
export {
  isTrustedMessage,
  parseFrameMessage,
  parseParentMessage,
  originOf,
  NAMESPACE,
  parseProviderRender,
  parseProviderReply,
  HOST_PROVIDERS,
  HOST_PROVIDER_ERRORS,
} from "./protocol";
export type {
  FrameMessage,
  HostProviderError,
  HostProviderId,
  ParentMessage,
  ProviderRenderMessage,
  ProviderReplyMessage,
} from "./protocol";
export { parseThemeTokens, themeFromData, themeQuery } from "./theme";
export type { ThemeMode, ThemeTokens } from "./theme";
