// Escritura de `Tenant.settings` (JSON) sin pisar cambios ajenos. Patrón: bloqueo optimista —
// se lee la fila con su `aud_version` (sube en cada cambio, lo mantiene el trigger de auditoría de
// datos) y la actualización solo aplica si sigue igual; si otra escritura se coló, se relee y se
// reintenta. Así dos secciones de `settings` (branding, política de login, MFA...) editadas a la
// vez no se pierden entre sí.
import { ConflictException } from "@nestjs/common";
import type { Prisma, Tenant } from "@prisma/client";
import type { PrismaService } from "../../core/prisma/prisma.service";

const MAX_ATTEMPTS = 4;

export const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** Sección `key` de `settings` del tenant, o `undefined` si no es un objeto. */
export function settingsSection(
  settings: unknown,
  key: string,
): Readonly<Record<string, unknown>> | undefined {
  const section = isRecord(settings) ? settings[key] : undefined;
  return isRecord(section) ? section : undefined;
}

/** Aplica `mutate` sobre `settings` y devuelve el tenant actualizado (`409` si no hay forma de ganar la carrera). */
export async function updateTenantSettings(
  prisma: Pick<PrismaService, "tenant">,
  tenantId: string,
  mutate: (current: Record<string, unknown>) => Prisma.InputJsonObject,
): Promise<Tenant | null> {
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
    const row = await prisma.tenant.findFirst({ where: { id: tenantId, deletedAt: null } });
    if (row === null) return null;
    const next = mutate(isRecord(row.settings) ? row.settings : {});
    const done = await prisma.tenant.updateMany({
      where: { id: tenantId, audVersion: row.audVersion },
      data: { settings: next },
    });
    if (done.count === 1) {
      return prisma.tenant.findFirst({ where: { id: tenantId } });
    }
  }
  throw new ConflictException();
}
