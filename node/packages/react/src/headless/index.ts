// Entrada pública de los hooks headless (lógica de las pantallas sin UI).
export { AccountClient, type Account, type AccountFactor, type AccountSession } from "./account.js";
export {
  HeadlessError,
  InteractionClient,
  type FactorType,
  type HeadlessOptions,
  type InteractionView,
  type MfaMethod,
  type MfaState,
  type NextStep,
} from "./client.js";
export {
  useAccount,
  useLogin,
  useMfa,
  usePasskey,
  type StartAuthentication,
  type UseAccount,
  type UseAccountOptions,
  type UseLogin,
  type UseLoginOptions,
  type UseMfa,
  type UseMfaOptions,
  type UsePasskey,
  type UsePasskeyOptions,
} from "./hooks.js";
