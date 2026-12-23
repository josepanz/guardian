// `GET /clients/:id/resource-permissions` (20f): permisos de recursos que lleva un cliente M2M,
// agrupados por recurso, sin borrados lógicos y acotados al tenant.
import { describe, expect, it, vi } from "vitest";
import { AdminOAuthClientsService } from "./admin-oauth-clients.service";

const resource = (id: string, identifier: string, deletedAt: Date | null = null) => ({
  id,
  publicId: `pub-${id}`,
  identifier,
  name: `Recurso ${id}`,
  deletedAt,
});
const link = (key: string, res: ReturnType<typeof resource>, deletedAt: Date | null = null) => ({
  resourcePermission: { key, deletedAt, resource: res },
});

function service(links: unknown[], client: unknown = { id: "c1", tokenEndpointAuthMethod: "x" }) {
  const clientResourcePermission = { findMany: vi.fn().mockResolvedValue(links) };
  const prisma = {
    client: { findFirst: vi.fn().mockResolvedValue(client) },
    apiClient: { findFirst: vi.fn().mockResolvedValue(null) },
    clientResourcePermission,
  };
  const svc = new AdminOAuthClientsService(
    {} as never,
    prisma as never,
    {} as never,
    {} as never,
    {} as never,
    {} as never,
    {} as never,
  );
  return { svc, prisma, clientResourcePermission };
}

describe("AdminOAuthClientsService.resourcePermissions", () => {
  it("agrupa por recurso, ordena y excluye borrados lógicos", async () => {
    const a = resource("a", "https://api.example.com/b");
    const b = resource("b", "https://api.example.com/a");
    const gone = resource("g", "https://api.example.com/gone", new Date());
    const { svc, clientResourcePermission } = service([
      link("write", a),
      link("read", a),
      link("read", b),
      link("x", a, new Date()),
      link("read", gone),
    ]);
    const out = await svc.resourcePermissions("t1", "cli-1");
    expect(out).toEqual([
      {
        resourceId: "pub-b",
        identifier: "https://api.example.com/a",
        name: "Recurso b",
        permissions: ["read"],
      },
      {
        resourceId: "pub-a",
        identifier: "https://api.example.com/b",
        name: "Recurso a",
        permissions: ["read", "write"],
      },
    ]);
    expect(clientResourcePermission.findMany).toHaveBeenCalledWith(
      expect.objectContaining({ where: { tenantId: "t1", clientId: "c1" } }),
    );
  });

  it("cliente inexistente: 404 y no consulta permisos", async () => {
    const { svc, clientResourcePermission } = service([], null);
    await expect(svc.resourcePermissions("t1", "nope")).rejects.toBeDefined();
    expect(clientResourcePermission.findMany).not.toHaveBeenCalled();
  });

  it("sin asignaciones devuelve lista vacía", async () => {
    const { svc } = service([]);
    expect(await svc.resourcePermissions("t1", "cli-1")).toEqual([]);
  });
});
