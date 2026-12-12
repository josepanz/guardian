// Anti-BFLA (AGENTS.md regla 5): toda ruta declara @Public(), @RequirePermissions(...), @ClientAuth(...)
// o @SelfService() (autoservicio: solo actúa sobre el usuario del token, audiencia propia).
// Recorre TODAS las rutas registradas en la app Nest (no una lista escrita a mano):
//  1. estático: si alguna queda sin declaración, el test falla;
//  2. dinámico: cada ruta con permisos se invoca SIN identidad (401), con una identidad válida pero
//     sin permisos (403) y con una identidad que no es miembro del tenant de la ruta (404). Así se
//     prueba que el guard realmente la protege, no solo que el decorador exista.
import { RequestMethod } from "@nestjs/common";
import { METHOD_METADATA, PATH_METADATA } from "@nestjs/common/constants";
import { DiscoveryService as NestDiscoveryService, Reflector } from "@nestjs/core";
import request from "supertest";
import { CLIENT_AUTH_KEY } from "../../src/common/decorators/client-auth.decorator";
import { IS_PUBLIC_KEY } from "../../src/common/decorators/public.decorator";
import { SELF_SERVICE_KEY } from "../../src/common/decorators/self-service.decorator";
import { REQUIRED_PERMISSIONS_KEY } from "../../src/common/decorators/require-permissions.decorator";
import { adminAudience, api, makeUser, seedAdminTenant, tokenFor } from "../support/admin-fixtures";
import { createTestApp, type TestApp } from "../support/app";

interface RouteInfo {
  readonly label: string;
  readonly verb: "get" | "post" | "put" | "patch" | "delete";
  readonly path: string;
  readonly isPublic: boolean;
  readonly permissions: readonly string[] | undefined;
  readonly clientAuth: boolean;
  readonly self: boolean;
}

const VERBS: Readonly<Partial<Record<RequestMethod, RouteInfo["verb"]>>> = {
  [RequestMethod.GET]: "get",
  [RequestMethod.POST]: "post",
  [RequestMethod.PUT]: "put",
  [RequestMethod.PATCH]: "patch",
  [RequestMethod.DELETE]: "delete",
};

const join = (...parts: string[]): string =>
  `/${parts
    .map((p) => p.replace(/^\/+|\/+$/g, ""))
    .filter((p) => p !== "")
    .join("/")}`;

const fill = (path: string, tenantId: string): string =>
  path.replace(/:tenantId/g, tenantId).replace(/:[A-Za-z]+/g, "x");

describe("anti-BFLA: cada ruta declara @Public o @RequirePermissions", () => {
  let t: TestApp;
  let routes: RouteInfo[];

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000", FORM_THROTTLE_LIMIT: "10000" });
    const discovery = t.app.get(NestDiscoveryService);
    const reflector = t.app.get(Reflector);
    routes = [];
    for (const wrapper of discovery.getControllers()) {
      const instance: unknown = wrapper.instance;
      if (typeof instance !== "object" || instance === null) continue;
      const proto = Object.getPrototypeOf(instance) as Record<string, unknown>;
      const klass = instance.constructor;
      const prefix = String(Reflect.getMetadata(PATH_METADATA, klass) ?? "");
      for (const name of Object.getOwnPropertyNames(proto)) {
        const handler = proto[name];
        if (typeof handler !== "function" || name === "constructor") continue;
        const method = Reflect.getMetadata(METHOD_METADATA, handler) as RequestMethod | undefined;
        if (method === undefined) continue;
        const verb = VERBS[method];
        if (verb === undefined) throw new Error(`método HTTP sin soporte en ${klass.name}.${name}`);
        const sub = String(Reflect.getMetadata(PATH_METADATA, handler));
        const targets = [handler, klass];
        routes.push({
          label: `${klass.name}.${name}`,
          verb,
          path: join(prefix, sub),
          isPublic:
            reflector.getAllAndOverride<boolean | undefined>(IS_PUBLIC_KEY, targets) === true,
          permissions: reflector.getAllAndOverride<readonly string[] | undefined>(
            REQUIRED_PERMISSIONS_KEY,
            targets,
          ),
          clientAuth: reflector.getAllAndOverride<unknown>(CLIENT_AUTH_KEY, targets) !== undefined,
          self:
            reflector.getAllAndOverride<boolean | undefined>(SELF_SERVICE_KEY, targets) === true,
        });
      }
    }
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("no hay rutas sin declaración", () => {
    const undeclared = routes
      .filter((r) => !r.isPublic && r.permissions === undefined && !r.clientAuth && !r.self)
      .map((r) => `${r.label} (${r.verb.toUpperCase()} ${r.path})`);
    expect(routes.length).toBeGreaterThanOrEqual(60);
    expect(undeclared).toEqual([]);
  });

  it("ninguna ruta es @Public y @RequirePermissions a la vez, y los permisos tienen formato recurso:acción", () => {
    for (const r of routes) {
      expect(r.isPublic && (r.permissions !== undefined || r.clientAuth || r.self)).toBe(false);
      expect(r.self && (r.permissions !== undefined || r.clientAuth)).toBe(false);
      for (const p of r.permissions ?? []) expect(p).toMatch(/^[a-z][a-z0-9-]*:[a-z][a-z0-9-]*$/);
    }
  });

  it("la API de administración (v1/admin) no tiene ninguna ruta pública", () => {
    const admin = routes.filter((r) => r.path.startsWith("/v1/admin"));
    expect(admin.length).toBeGreaterThanOrEqual(35);
    expect(admin.filter((r) => r.isPublic)).toEqual([]);
    expect(admin.filter((r) => r.permissions === undefined)).toEqual([]);
  });

  describe("el guard protege cada ruta con permisos (recorrido dinámico)", () => {
    const protectedRoutes = (): RouteInfo[] => routes.filter((r) => r.permissions !== undefined);
    const clientRoutes = (): RouteInfo[] =>
      routes.filter((r) => r.permissions === undefined && r.clientAuth);

    it("sin identidad: 401 en todas (usuario y API Client)", async () => {
      const failures: string[] = [];
      expect(clientRoutes().length).toBeGreaterThanOrEqual(3);
      for (const r of [...protectedRoutes(), ...clientRoutes()]) {
        const res = await request(t.app.getHttpServer())[r.verb](fill(r.path, "x")).send({});
        if (res.status !== 401) failures.push(`${r.label} -> ${String(res.status)}`);
      }
      expect(protectedRoutes().length).toBeGreaterThanOrEqual(35);
      expect(failures).toEqual([]);
    });

    it("con identidad válida pero sin permisos: 403 en todas; en un tenant ajeno: 404 en las de tenant", async () => {
      const own = await seedAdminTenant(t, "propio");
      const foreign = await seedAdminTenant(t, "ajeno");
      const nobody = await makeUser(t, own.tenant.id, "nadie@propio.example.com");
      const mine = api(t, await tokenFor(t, nobody, own.tenant));
      const forbidden: string[] = [];
      const notFound: string[] = [];
      for (const r of protectedRoutes()) {
        const own403 = await mine[r.verb](fill(r.path, own.tenant.publicId));
        if (own403.status !== 403) forbidden.push(`${r.label} -> ${String(own403.status)}`);
        if (r.path.includes(":tenantId")) {
          const other = await mine[r.verb](fill(r.path, foreign.tenant.publicId));
          if (other.status !== 404) notFound.push(`${r.label} -> ${String(other.status)}`);
        }
      }
      expect(forbidden).toEqual([]);
      expect(notFound).toEqual([]);
    });
  });

  describe("autoservicio (@SelfService): solo el usuario del token y con la audiencia propia", () => {
    const selfRoutes = (): RouteInfo[] => routes.filter((r) => r.self);

    it("existen rutas de autoservicio y todas viven bajo /v1/me", () => {
      expect(selfRoutes().length).toBeGreaterThanOrEqual(10);
      expect(selfRoutes().filter((r) => !r.path.startsWith("/v1/me"))).toEqual([]);
    });

    it("no tienen parámetros de usuario ni de tenant en la ruta (no hay id ajeno que adivinar)", () => {
      const offending = selfRoutes().filter((r) => /:(userId|tenantId|user|tenant)\b/.test(r.path));
      expect(offending.map((r) => r.label)).toEqual([]);
    });

    it("sin identidad: 401 en todas", async () => {
      const failures: string[] = [];
      for (const r of selfRoutes()) {
        const res = await request(t.app.getHttpServer())[r.verb](fill(r.path, "x")).send({});
        if (res.status !== 401) failures.push(`${r.label} -> ${String(res.status)}`);
      }
      expect(failures).toEqual([]);
    });

    it("con un token de la audiencia de administración (no la propia): 401 en todas", async () => {
      const own = await seedAdminTenant(t, "autoservicio-aud");
      const wrongAudience = api(t, await tokenFor(t, own.admin, own.tenant));
      const failures: string[] = [];
      for (const r of selfRoutes()) {
        const res = await wrongAudience[r.verb](fill(r.path, "x"));
        if (res.status !== 401) failures.push(`${r.label} -> ${String(res.status)}`);
      }
      expect(failures).toEqual([]);
      expect(adminAudience(t)).not.toBe(t.config.selfApi.audience);
    });

    it("con la audiencia propia y sin ningún permiso RBAC: ninguna da 401 ni 403", async () => {
      const own = await seedAdminTenant(t, "autoservicio-ok");
      const nobody = await makeUser(t, own.tenant.id, "nadie@autoservicio-ok.example.com");
      const mine = api(
        t,
        await tokenFor(t, nobody, own.tenant, { audience: t.config.selfApi.audience }),
      );
      const failures: string[] = [];
      for (const r of selfRoutes()) {
        const res = await mine[r.verb](fill(r.path, "x"));
        if (res.status === 401 || res.status === 403)
          failures.push(`${r.label} -> ${String(res.status)}`);
      }
      expect(failures).toEqual([]);
    });
  });

  it("detecta una ruta sin declaración (el recorrido no es decorativo)", async () => {
    const { Controller, Get } = await import("@nestjs/common");
    @Controller("sin-declarar")
    class Undeclared {
      @Get()
      x(): string {
        return "x";
      }
    }
    const reflector = t.app.get(Reflector);
    const handler = Reflect.get(Undeclared.prototype, "x");
    const declared = [IS_PUBLIC_KEY, REQUIRED_PERMISSIONS_KEY].some(
      (key) => reflector.getAllAndOverride(key, [handler, Undeclared]) !== undefined,
    );
    expect(declared).toBe(false);
  });
});
