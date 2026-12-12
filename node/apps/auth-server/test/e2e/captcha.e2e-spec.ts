// Captcha propio (e2e, sin base ni servicios reales): issue -> solve -> redeem -> siteverify, reuso
// rechazado, hostnames con comodín, rotación de secreta y sitekey (dentro y fuera de la gracia),
// escalera de riesgo por fallos, señales (honeypot y timing) e IP real con proxies de confianza.
import { verifyCaptchaToken } from "@josepanz/guardian-core";
import { KeyRingService } from "../../src/core/crypto/key-ring.service";
import { createTestApp, type TestApp } from "../support/app";
import {
  issue,
  obtainToken,
  powParams,
  redeemTicket,
  seedSite,
  siteverify,
  solve,
  solveIssuedPow,
  solvePowNonce,
} from "../support/captcha-fixtures";
import { bodyOf, type JsonObject } from "../support/http";

const OPEN = { THROTTLE_LIMIT: "100000", FORM_THROTTLE_LIMIT: "10000" };

const arithmeticResult = (params: JsonObject): number => {
  const p = params as { a: number; b: number; op: string };
  return p.op === "+" ? p.a + p.b : p.op === "-" ? p.a - p.b : p.a * p.b;
};

describe("captcha: flujo completo y siteverify", () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await createTestApp({ ...OPEN });
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("issue -> solve -> redeem -> siteverify emite un token GCT-1 de un solo uso", async () => {
    const s = await seedSite(t, "flujo");
    const token = await obtainToken(t, s.siteKey, { action: "login" });
    expect(token.startsWith("gct1.")).toBe(true);

    // El token es GCT-1 estándar: lo verifica el core con la clave del sitio.
    const site = await t.prisma.captchaSite.findFirst({ where: { publicId: s.siteId } });
    const payload = verifyCaptchaToken(t.app.get(KeyRingService).ring, {
      token,
      expectedSite: String(site?.id),
      now: t.clock.nowSeconds(),
    });
    expect(payload).toMatchObject({ kind: "pow", act: "login", host: "app.example.org" });
    expect(payload.exp - payload.iat).toBe(300);

    const ok = bodyOf(await siteverify(t, { secret: s.secret, response: token }).expect(200));
    expect(ok).toMatchObject({
      success: true,
      hostname: "app.example.org",
      action: "login",
      "error-codes": [],
    });
    expect(typeof ok.challenge_ts).toBe("string");

    // reuso rechazado
    const again = bodyOf(await siteverify(t, { secret: s.secret, response: token }).expect(200));
    expect(again).toMatchObject({ success: false, "error-codes": ["timeout-or-duplicate"] });
  });

  it("idempotency_key: el reintento de una verificación exitosa devuelve el mismo resultado", async () => {
    const s = await seedSite(t, "idem");
    const token = await obtainToken(t, s.siteKey);
    const form = { secret: s.secret, response: token, idempotency_key: "k-1" };
    expect(bodyOf(await siteverify(t, form).expect(200)).success).toBe(true);
    expect(bodyOf(await siteverify(t, form).expect(200)).success).toBe(true);
    const other = { ...form, idempotency_key: "k-2" };
    expect(bodyOf(await siteverify(t, other).expect(200)).success).toBe(false);
  });

  it("siteverify valida entradas con los códigos de Turnstile y exige la secreta del mismo sitio", async () => {
    const a = await seedSite(t, "sv-a");
    const b = await seedSite(t, "sv-b");
    const token = await obtainToken(t, a.siteKey);
    const code = async (form: Record<string, string>): Promise<unknown> =>
      bodyOf(await siteverify(t, form).expect(200))["error-codes"];
    expect(await code({ response: token })).toEqual(["missing-input-secret"]);
    expect(await code({ secret: a.secret })).toEqual(["missing-input-response"]);
    expect(await code({ secret: "gcs.nope.xxxx", response: token })).toEqual([
      "invalid-input-secret",
    ]);
    expect(await code({ secret: a.secret, response: "basura" })).toEqual([
      "invalid-input-response",
    ]);
    // Token de A presentado con la secreta de B: otro sitio.
    expect(await code({ secret: b.secret, response: token })).toEqual(["invalid-input-response"]);
    // El token sigue intacto para su sitio.
    const ok = bodyOf(await siteverify(t, { secret: a.secret, response: token }).expect(200));
    expect(ok.success).toBe(true);
  });

  it("la secreta se guarda solo como HMAC y el banco de adivinanzas no guarda respuestas en claro", async () => {
    const s = await seedSite(t, "sin-claro", {
      config: {
        riddles: [{ id: "r1", prompts: { es: "¿Capital de Francia?" }, answers: ["París"] }],
      },
    });
    const row = await t.prisma.captchaSite.findFirst({ where: { publicId: s.siteId } });
    const dump = JSON.stringify(row);
    expect(dump).not.toContain(s.secret);
    expect(dump).not.toContain(s.secret.split(".")[2] ?? "x");
    expect(dump.toLowerCase()).not.toContain("paris");
    const view = bodyOf(await s.admin.get(`${s.basePath}/${s.siteId}`).expect(200));
    expect(view).not.toHaveProperty("secret");
    expect(JSON.stringify(view.config).toLowerCase()).not.toContain("paris");
  });

  it("hostname no permitido: 403; el comodín *.dominio cubre subdominios pero no el apex", async () => {
    const s = await seedSite(t, "hosts");
    await issue(t, s.siteKey, { host: "evil.example.org" }).expect(403);
    await issue(t, s.siteKey, { host: "example.net" }).expect(403);
    await issue(t, s.siteKey, { host: "deep.sub.example.net" }).expect(200);
    await issue(t, s.siteKey, { host: "a.example.net" }).expect(200);
    await issue(t, "gck_inexistente").expect(404);
  });

  it("un hostname removido del sitio invalida los tokens ya emitidos", async () => {
    const s = await seedSite(t, "host-vigente");
    const token = await obtainToken(t, s.siteKey);
    await s.admin
      .patch(`${s.basePath}/${s.siteId}`, { allowedHosts: ["otro.example.org"] })
      .expect(200);
    const res = bodyOf(await siteverify(t, { secret: s.secret, response: token }).expect(200));
    expect(res).toMatchObject({ success: false, "error-codes": ["invalid-input-response"] });
  });

  it("el token vence con su TTL", async () => {
    const s = await seedSite(t, "ttl");
    const token = await obtainToken(t, s.siteKey);
    t.clock.advanceSeconds(301);
    const res = bodyOf(await siteverify(t, { secret: s.secret, response: token }).expect(200));
    expect(res["error-codes"]).toEqual(["timeout-or-duplicate"]);
  });

  it("canje concurrente: de varios siteverify simultáneos del mismo token gana uno solo", async () => {
    const s = await seedSite(t, "carrera");
    const token = await obtainToken(t, s.siteKey);
    const results = await Promise.all(
      [1, 2, 3, 4].map(
        async () => bodyOf(await siteverify(t, { secret: s.secret, response: token })).success,
      ),
    );
    expect(results.filter((r) => r === true)).toHaveLength(1);
  });

  describe("ningún nivel se canjea sin verificación", () => {
    it("el desafío sellado no sirve como ticket", async () => {
      const s = await seedSite(t, "sin-verif");
      const issued = bodyOf(await issue(t, s.siteKey).expect(200));
      await redeemTicket(t, s.siteKey, String(issued.challenge)).expect(403);
      const forged = String(issued.challenge).replace(/^gch1/, "gtk1");
      await redeemTicket(t, s.siteKey, forged).expect(403);
    });

    it("una respuesta incorrecta no entrega ticket y el desafío no admite un segundo intento", async () => {
      const s = await seedSite(t, "un-intento");
      const issued = bodyOf(await issue(t, s.siteKey).expect(200));
      const wrong = bodyOf(
        await solve(t, s.siteKey, String(issued.challenge), { nonce: "x" }).expect(200),
      );
      expect(wrong.success).toBe(false);
      const retry = await solveIssuedPow(t, s.siteKey, issued);
      expect(retry.success).toBe(false); // ya consumido
    });

    it("el ticket es de un solo uso", async () => {
      const s = await seedSite(t, "ticket-uno");
      const issued = bodyOf(await issue(t, s.siteKey).expect(200));
      const solved = await solveIssuedPow(t, s.siteKey, issued);
      await redeemTicket(t, s.siteKey, String(solved.ticket)).expect(200);
      await redeemTicket(t, s.siteKey, String(solved.ticket)).expect(403);
    });

    it("el desafío de un sitio no se resuelve contra otro", async () => {
      const a = await seedSite(t, "cross-a");
      const b = await seedSite(t, "cross-b");
      const issued = bodyOf(await issue(t, a.siteKey).expect(200));
      const solved = await solveIssuedPow(t, b.siteKey, issued);
      expect(solved.success).toBe(false);
    });
  });

  describe("señales siempre activas", () => {
    it("honeypot lleno: no se acepta aunque la respuesta sea correcta", async () => {
      const s = await seedSite(t, "honeypot");
      const issued = bodyOf(await issue(t, s.siteKey).expect(200));
      const p = powParams(issued);
      const nonce = solvePowNonce(p.seed, p.bits);
      const res = bodyOf(
        await solve(
          t,
          s.siteKey,
          String(issued.challenge),
          { nonce },
          { hp: "http://spam" },
        ).expect(200),
      );
      expect(res.success).toBe(false);
    });

    it("honeypot lleno al emitir sube el puntaje al máximo (escalón más alto)", async () => {
      const s = await seedSite(t, "honeypot-issue");
      const issued = bodyOf(await issue(t, s.siteKey, { hp: "bot" }).expect(200));
      expect(issued.kind).toBe("slider");
    });

    it("timing: una respuesta antes del mínimo se rechaza; pasado el mínimo, se acepta", async () => {
      const s = await seedSite(t, "timing", {
        config: { ladder: [{ minScore: 0, kind: "arithmetic" }] },
      });
      const fast = bodyOf(await issue(t, s.siteKey).expect(200));
      const early = await solve(
        t,
        s.siteKey,
        String(fast.challenge),
        arithmeticResult(fast.params as JsonObject),
      ).expect(200);
      expect(bodyOf(early).success).toBe(false);
      const slow = bodyOf(await issue(t, s.siteKey).expect(200));
      t.clock.advanceSeconds(2);
      const ok = await solve(
        t,
        s.siteKey,
        String(slow.challenge),
        arithmeticResult(slow.params as JsonObject),
      ).expect(200);
      expect(bodyOf(ok).success).toBe(true);
    });
  });
});

describe("captcha: rotación de secreta y sitekey", () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await createTestApp({
      ...OPEN,
      CAPTCHA_SECRET_GRACE_SECONDS: "600",
      CAPTCHA_SITEKEY_GRACE_SECONDS: "600",
    });
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("la secreta rotada: la anterior vale dentro de la gracia y deja de valer fuera", async () => {
    const s = await seedSite(t, "rot-secret");
    const rotated = bodyOf(
      await s.admin.post(`${s.basePath}/${s.siteId}/rotate-secret`).expect(200),
    );
    const fresh = String(rotated.secret);
    expect(fresh).not.toBe(s.secret);
    const verify = async (secret: string): Promise<boolean> => {
      const token = await obtainToken(t, s.siteKey);
      const res = await siteverify(t, { secret, response: token }).expect(200);
      return bodyOf(res).success === true;
    };
    expect(await verify(fresh)).toBe(true);
    expect(await verify(s.secret)).toBe(true); // dentro de la gracia
    t.clock.advanceSeconds(601);
    expect(await verify(fresh)).toBe(true);
    expect(await verify(s.secret)).toBe(false); // fuera de la gracia
  });

  it("la sitekey rotada: la anterior sigue emitiendo durante la gracia y luego se rechaza", async () => {
    const s = await seedSite(t, "rot-key");
    const rotated = bodyOf(
      await s.admin.post(`${s.basePath}/${s.siteId}/rotate-sitekey`).expect(200),
    );
    const fresh = String(rotated.siteKey);
    expect(fresh).not.toBe(s.siteKey);
    await issue(t, fresh).expect(200);
    await issue(t, s.siteKey).expect(200);
    t.clock.advanceSeconds(601);
    await issue(t, s.siteKey).expect(404);
    await issue(t, fresh).expect(200);
  });

  it("un sitio suspendido no emite ni verifica", async () => {
    const s = await seedSite(t, "suspendido");
    const token = await obtainToken(t, s.siteKey);
    await s.admin.patch(`${s.basePath}/${s.siteId}`, { status: "suspended" }).expect(200);
    await issue(t, s.siteKey).expect(404);
    const res = bodyOf(await siteverify(t, { secret: s.secret, response: token }).expect(200));
    expect(res["error-codes"]).toEqual(["invalid-input-secret"]);
  });
});

describe("captcha: escalera de riesgo", () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await createTestApp({ ...OPEN, TRUSTED_PROXIES: "127.0.0.1,::1,::ffff:127.0.0.1" });
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("los fallos recientes de una IP escalan el tipo de desafío; otra IP empieza de cero", async () => {
    const s = await seedSite(t, "escalera", { config: { scoring: { perFailure: 20 } } });
    const kindFor = async (ip: string): Promise<string> =>
      String(bodyOf(await issue(t, s.siteKey, {}, ip).expect(200)).kind);
    const failOnce = async (ip: string): Promise<void> => {
      const issued = bodyOf(await issue(t, s.siteKey, {}, ip).expect(200));
      await solve(t, s.siteKey, String(issued.challenge), { nonce: "x" }, {}, ip).expect(200);
    };
    const ip = "203.0.113.7";
    expect(await kindFor(ip)).toBe("pow");
    await failOnce(ip);
    await failOnce(ip);
    expect(await kindFor(ip)).toBe("arithmetic"); // 2 fallos = 40 >= 35
    await failOnce(ip);
    await failOnce(ip);
    expect(await kindFor(ip)).toBe("slider"); // 4 fallos = 80 >= 65
    expect(await kindFor("203.0.113.99")).toBe("pow"); // otra IP: sin historial
    t.clock.advanceSeconds(901); // la ventana de fallos vence
    expect(await kindFor(ip)).toBe("pow");
  });
});

describe("captcha: IP real y proxies de confianza", () => {
  it("con proxies de confianza el desafío queda ligado a la IP del cliente (X-Forwarded-For)", async () => {
    const t = await createTestApp({ ...OPEN, TRUSTED_PROXIES: "127.0.0.1,::1,::ffff:127.0.0.1" });
    try {
      const s = await seedSite(t, "ip-confiable");
      const issued = bodyOf(await issue(t, s.siteKey, {}, "198.51.100.10").expect(200));
      const other = await solveIssuedPow(t, s.siteKey, issued, "198.51.100.11");
      expect(other.success).toBe(false); // otra IP: ligadura rota

      const issued2 = bodyOf(await issue(t, s.siteKey, {}, "198.51.100.10").expect(200));
      const ok = await solveIssuedPow(t, s.siteKey, issued2, "198.51.100.10");
      expect(ok.success).toBe(true);
      // Un ticket robado y presentado desde otra IP tampoco canjea.
      await redeemTicket(t, s.siteKey, String(ok.ticket), "198.51.100.12").expect(403);
      await redeemTicket(t, s.siteKey, String(ok.ticket), "198.51.100.10").expect(200);
    } finally {
      await t.app.close();
    }
  });

  it("sin proxies de confianza se ignora un X-Forwarded-For falsificado", async () => {
    const t = await createTestApp({ ...OPEN });
    try {
      const s = await seedSite(t, "ip-sin-confianza");
      const issued = bodyOf(await issue(t, s.siteKey, {}, "198.51.100.10").expect(200));
      const res = await solveIssuedPow(t, s.siteKey, issued, "198.51.100.77");
      expect(res.success).toBe(true); // la IP real (loopback) es la misma en ambos pasos
    } finally {
      await t.app.close();
    }
  });
});
