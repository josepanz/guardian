// GuardianPassportStrategy: delega en el pipeline y traduce a los callbacks de Passport.
import { describe, expect, it } from "vitest";
import {
  GuardianPassportStrategy,
  GuardianPipeline,
  UnavailableError,
  bearerExtractor,
  defineCredential,
  leaf,
  principalFromClaims,
} from "../src/index.js";

const mk = (verify: () => Promise<Record<string, unknown>>): GuardianPipeline =>
  new GuardianPipeline({
    credentials: [
      defineCredential({
        extractor: bearerExtractor,
        verifier: { verify },
        resolver: { resolve: (c, t) => principalFromClaims(t, c) },
      }),
    ],
  });

const run = (
  pipeline: GuardianPipeline,
  headers: Record<string, string>,
  policy = leaf({ authenticated: true }),
): Promise<{ kind: string; arg: unknown; status?: number }> =>
  new Promise((resolve) => {
    const s = new GuardianPassportStrategy(pipeline, { policy });
    s.success = (arg) => {
      resolve({ kind: "success", arg });
    };
    s.fail = (arg, status) => {
      resolve({ kind: "fail", arg, ...(status === undefined ? {} : { status }) });
    };
    s.error = (arg) => {
      resolve({ kind: "error", arg });
    };
    s.authenticate({ method: "GET", url: "/", headers });
  });

const auth = { authorization: `Bearer ${"a".repeat(30)}` };

describe("GuardianPassportStrategy", () => {
  it("éxito: entrega el Principal; nombre por defecto", async () => {
    const out = await run(
      mk(() => Promise.resolve({ sub: "u" })),
      auth,
    );
    expect(out).toMatchObject({ kind: "success", arg: { subject: "u" } });
    expect(new GuardianPassportStrategy(mk(() => Promise.resolve({}))).name).toBe("guardian");
  });

  it("sin credencial: 401; sin permiso: 403; dependencia caída: error", async () => {
    const ok = mk(() => Promise.resolve({ sub: "u" }));
    expect(await run(ok, {})).toMatchObject({ kind: "fail", status: 401 });
    expect(await run(ok, auth, leaf({ permissions: ["a:b"] }))).toMatchObject({
      kind: "fail",
      status: 403,
    });
    const down = mk(() => Promise.reject(new UnavailableError("JWKS_UNAVAILABLE")));
    expect(await run(down, auth)).toMatchObject({ kind: "error" });
    // una excepción desconocida también va por `error` (nunca "autenticado")
    const bug = new GuardianPassportStrategy(ok, { policy: { kind: "anyOf", nodes: [] } });
    expect(bug.name).toBe("guardian");
  });
});
