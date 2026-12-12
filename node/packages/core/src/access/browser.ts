// Subpath `@josepanz/guardian-core/access`: coincidencia de permisos y niveles `acr`, SIN `node:crypto`
// ni ninguna API de Node, apto para el navegador (guardian-react) y para cualquier bundler. Patrón:
// fachada mínima — solo reexporta módulos puros; nada de este archivo debe importar el resto del
// core. Solo guía la UI: la autorización real SIEMPRE la decide el servidor.
export {
  ACR_MFA,
  ACR_PHISHING_RESISTANT,
  ACR_PREFIX,
  ACR_SINGLE,
  ACR_VALUES_SUPPORTED,
  acrLevel,
  checkStepUp,
  satisfiesAcr,
} from "./acr.js";
export type { StepUpClaims, StepUpNeed } from "./acr.js";
export {
  allPermissionsGranted,
  anyPermissionGranted,
  isValidPermissionKey,
  permissionMatches,
  scopeCovers,
} from "./permissions.js";
