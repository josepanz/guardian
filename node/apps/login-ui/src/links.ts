// Enlaces entre pantallas de login-ui. Patrón: constructor único — todo enlace que cambia de
// pantalla conserva `interaction_id` (si hay), `tenant`/`token` (si hacen falta) e idioma, así
// "volver" nunca deja la pantalla sin interacción. Los valores se codifican; nada viene crudo.
import type { Lang } from "./i18n";

export interface LinkParams {
  readonly interactionId?: string | undefined;
  readonly tenant?: string | undefined;
  readonly lang?: Lang | undefined;
}

export function screenLink(path: string, params: LinkParams, hash = ""): string {
  const q = new URLSearchParams();
  if (params.interactionId !== undefined) q.set("interaction_id", params.interactionId);
  if (params.tenant !== undefined) q.set("tenant", params.tenant);
  if (params.lang !== undefined) q.set("lang", params.lang);
  const query = q.toString();
  return `${path}${query === "" ? "" : `?${query}`}${hash}`;
}
