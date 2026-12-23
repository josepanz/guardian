// Definiciones vivas de atributos extensibles de una entidad (oleada 22). Patrón: hook de carga tolerante —
// sin el permiso `attributes:read` (o ante cualquier error) la entidad se muestra sin campos extra: los
// atributos nunca son requisito para operar el resto de la pantalla; el servidor valida igual.
import { useEffect, useState } from "react";
import { query, tenantPath } from "../api/http";
import { attributeDefinition, type AttributeDefinition, type AttributeEntity } from "../api/models";
import { page } from "../api/parse";
import { useSession } from "../state/session";

/** `owner`: el tenant dueño de las definiciones (por defecto el que se opera; la entidad `tenant` usa el editado). */
export function useAttributeDefs(
  entity: AttributeEntity,
  owner?: string,
): readonly AttributeDefinition[] {
  const { api, can, tenantId: operating } = useSession();
  const tenantId = owner ?? operating;
  const allowed = can("attributes:read");
  const [defs, setDefs] = useState<readonly AttributeDefinition[]>([]);
  useEffect(() => {
    if (!allowed) return;
    let cancelled = false;
    api
      .get(
        tenantPath(tenantId, `/attribute-definitions${query({ entity })}`),
        page(attributeDefinition),
      )
      .then((p) => {
        if (!cancelled) setDefs([...p.items].sort((a, b) => a.position - b.position));
      })
      .catch(() => {
        if (!cancelled) setDefs([]);
      });
    return () => {
      cancelled = true;
    };
  }, [api, allowed, tenantId, entity]);
  return allowed ? defs : [];
}
