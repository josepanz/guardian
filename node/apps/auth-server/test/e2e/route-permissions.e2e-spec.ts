// Anti-BFLA (AGENTS.md regla 5): toda ruta declara @Public() o @RequirePermissions(...).
// Recorre TODAS las rutas registradas; si alguna queda sin declaración, el test falla.
import { RequestMethod } from "@nestjs/common";
import { PATH_METADATA, METHOD_METADATA } from "@nestjs/common/constants";
import { DiscoveryService as NestDiscoveryService, Reflector } from "@nestjs/core";
import { IS_PUBLIC_KEY } from "../../src/common/decorators/public.decorator";
import { REQUIRED_PERMISSIONS_KEY } from "../../src/common/decorators/require-permissions.decorator";
import { createTestApp, type TestApp } from "../support/app";

describe("anti-BFLA: cada ruta declara @Public o @RequirePermissions", () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await createTestApp();
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("no hay rutas sin declaración", () => {
    const discovery = t.app.get(NestDiscoveryService);
    const reflector = t.app.get(Reflector);
    const undeclared: string[] = [];
    let routes = 0;

    for (const wrapper of discovery.getControllers()) {
      const instance: unknown = wrapper.instance;
      if (typeof instance !== "object" || instance === null) continue;
      const proto = Object.getPrototypeOf(instance) as Record<string, unknown>;
      const klass = instance.constructor;
      for (const name of Object.getOwnPropertyNames(proto)) {
        const handler = proto[name];
        if (typeof handler !== "function" || name === "constructor") continue;
        const method = Reflect.getMetadata(METHOD_METADATA, handler) as RequestMethod | undefined;
        if (method === undefined) continue;
        routes += 1;
        const path = String(Reflect.getMetadata(PATH_METADATA, handler));
        const declared = [IS_PUBLIC_KEY, REQUIRED_PERMISSIONS_KEY].some(
          (key) => reflector.getAllAndOverride(key, [handler, klass]) !== undefined,
        );
        if (!declared) undeclared.push(`${klass.name}.${name} (${path})`);
      }
    }
    expect(routes).toBeGreaterThanOrEqual(5);
    expect(undeclared).toEqual([]);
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
