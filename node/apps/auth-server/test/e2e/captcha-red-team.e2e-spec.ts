// Batería red-team del captcha (e2e, sin base): ataques de caja negra y gris contra la API pública
// (`/captcha/v1/*`), el alta y las reglas de email, ejecutados como un atacante real (por HTTP, sin
// tocar internals). Cada caso afirma que el servidor RECHAZA o ESCALA; si uno falla, es un hallazgo
// del producto y no se debilita el test. El proveedor del gateway se simula sobre
// `OutboundService.request`. Dominios solo example.com / example.org.
//
// Cobertura que ya existe en otros specs (no se duplica aquí):
//  - enumeración en el alta y en el recupero de contraseña: `account.e2e-spec.ts`
//    ("anti-enumeración: registrar un email existente..." y "pedido idéntico exista o no la cuenta");
//  - email-rules con aliasPolicy deny y rechazo del +etiqueta: `email-rules.e2e-spec.ts`
//    ("aliasPolicy: default allow; con deny rechaza...").
import { type MockInstance, vi } from "vitest";
import request from "supertest";
import { OutboundService } from "../../src/modules/outbound/outbound.service";
import {
  basicAuth,
  call,
  createClient,
  seedApiWorld,
  type CreatedClient,
} from "../support/api-client-fixtures";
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
  type SiteSeed,
} from "../support/captcha-fixtures";
import { bodyOf, type JsonObject } from "../support/http";

const OPEN = {
  THROTTLE_LIMIT: "100000",
  FORM_THROTTLE_LIMIT: "10000",
  CAPTCHA_ISSUE_RATE_LIMIT: "100000",
  CAPTCHA_REDEEM_RATE_LIMIT: "100000",
  CAPTCHA_SITEVERIFY_RATE_LIMIT: "100000",
};
const PROVIDER_SECRET = "secreta-del-proveedor-falsa";
/** Señales "plausibles" que inventa un bot: el servidor no debe creerlas como prueba de humanidad. */
const FAKE_SIGNALS = { interacted: true, clickDelayMs: 480, pointerMoves: 37, webdriver: false };
const RANK: Readonly<Record<string, number>> = {
  pow: 0,
  arithmetic: 1,
  riddle: 2,
  slider: 3,
  gateway: 4,
};

const providerRejects = (t: TestApp): MockInstance =>
  vi.spyOn(t.app.get(OutboundService), "request").mockResolvedValue({
    status: 200,
    headers: new Headers(),
    body: Buffer.from('{"success":false}'),
  });

const redeemWithSignals = (t: TestApp, siteKey: string, ticket: string): request.Test =>
  request(t.app.getHttpServer())
    .post("/captcha/v1/redeem")
    .send({ sitekey: siteKey, ticket, signals: FAKE_SIGNALS });

interface BotRound {
  readonly status: number;
  readonly retryAfter: number | undefined;
  readonly kind: string;
  readonly bits: number | undefined;
  readonly challenge: string;
  readonly token: string | undefined;
}

/** Una vuelta del bot: issue -> fuerza bruta del PoW (si toca) -> solve -> redeem con señales falsas. */
async function botRound(t: TestApp, s: SiteSeed): Promise<BotRound> {
  const res = await issue(t, s.siteKey);
  const retry = res.headers["retry-after"];
  if (res.status !== 200) {
    return {
      status: res.status,
      retryAfter: retry === undefined ? undefined : Number(retry),
      kind: "",
      bits: undefined,
      challenge: "",
      token: undefined,
    };
  }
  const issued = bodyOf(res);
  const kind = String(issued.kind);
  if (kind !== "pow") {
    return {
      status: 200,
      retryAfter: undefined,
      kind,
      bits: undefined,
      challenge: String(issued.challenge),
      token: undefined,
    };
  }
  const bits = powParams(issued).bits;
  const solved = await solveIssuedPow(t, s.siteKey, issued);
  const redeemed =
    solved.success === true
      ? bodyOf(await redeemWithSignals(t, s.siteKey, String(solved.ticket)).expect(200))
      : undefined;
  return {
    status: 200,
    retryAfter: undefined,
    kind,
    bits,
    challenge: String(issued.challenge),
    token: redeemed === undefined ? undefined : String(redeemed.token),
  };
}

describe("red-team 1: bot PoW con señales inventadas (escalada por volumen)", () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await createTestApp({ ...OPEN });
  });
  afterAll(async () => {
    await t.app.close();
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const ESC = {
    windowSeconds: 60,
    everyAttempts: 2,
    powBitsPerStep: 2,
    requireGatewayAt: 4,
    blockAt: 6,
  };

  it("con gateway: la dificultad sube con el volumen y desde requireGatewayAt el bot ya no acuña tokens", async () => {
    providerRejects(t);
    const s = await seedSite(t, "rt-bot-gw", {
      gatewaySecret: PROVIDER_SECRET,
      config: {
        powBits: { min: 4, max: 4 },
        escalation: ESC,
        gateway: { provider: "turnstile", siteKey: "0xPUBLICA", failover: false },
      },
    });
    const rounds: BotRound[] = [];
    for (let n = 1; n <= 5; n++) rounds.push(await botRound(t, s));

    expect(rounds.every((r) => r.status === 200)).toBe(true);
    // escalón monótono creciente: nunca baja con el volumen
    const ranks = rounds.map((r) => RANK[r.kind] ?? -1);
    expect(ranks).toEqual([...ranks].sort((a, b) => a - b));
    expect(rounds[0]?.kind).toBe("pow");
    expect(ranks[ranks.length - 1]).toBeGreaterThan(ranks[0] ?? 0);
    // desde requireGatewayAt (4) solo hay gateway
    expect(rounds.slice(3).map((r) => r.kind)).toEqual(["gateway", "gateway"]);
    // el bot solo acuñó tokens mientras el escalón era pow
    for (const r of rounds) expect(r.token === undefined).toBe(r.kind !== "pow");

    // resolver "como PoW" un desafío de gateway no entrega ticket
    const gwChallenge = rounds[4]?.challenge ?? "";
    const attempt = bodyOf(
      await solve(t, s.siteKey, gwChallenge, { nonce: solvePowNonce("x", 4) }).expect(200),
    );
    expect(attempt).toEqual({ success: false });
  });

  it("sin gateway: termina en el tope local endurecido y blockAt responde 429 con Retry-After; vuelve al pasar la ventana", async () => {
    const s = await seedSite(t, "rt-bot-local", {
      config: {
        ladder: [{ minScore: 0, kind: "pow" }],
        powBits: { min: 6, max: 6 },
        escalation: { ...ESC, requireGatewayAt: null },
      },
    });
    const rounds: BotRound[] = [];
    for (let n = 1; n <= 5; n++) rounds.push(await botRound(t, s));
    const bits = rounds.map((r) => r.bits ?? 0);
    expect(bits).toEqual([6, 8, 8, 10, 10]); // sube powBitsPerStep por tramo y no baja
    expect(rounds.every((r) => r.kind === "pow" && r.token !== undefined)).toBe(true);

    // en blockAt: 429 con Retry-After acotado a la ventana
    const blocked = await botRound(t, s);
    expect(blocked.status).toBe(429);
    expect(blocked.retryAfter).toBeGreaterThanOrEqual(1);
    expect(blocked.retryAfter).toBeLessThanOrEqual(60);
    const problem = await issue(t, s.siteKey).expect(429);
    expect(problem.headers["content-type"]).toMatch(/problem\+json/);
    expect(problem.text).not.toMatch(/blockAt|escalation|volume/i);

    // el bot no puede "ahorrar" desafíos para gastarlos bloqueado: solve y redeem también cortan
    const hoarded = rounds[4]?.challenge ?? "";
    await solve(t, s.siteKey, hoarded, { nonce: "0" }).expect(429);
    await redeemTicket(t, s.siteKey, "gtk1.x.y").expect(429);

    // pasada la ventana fija el contador se reinicia y la dificultad vuelve a la base
    t.clock.advanceSeconds(61);
    const again = await botRound(t, s);
    expect(again.status).toBe(200);
    expect(again.bits).toBe(6);
  });
});

describe("red-team 2: abuso del failover declarado por el navegador", () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await createTestApp({ ...OPEN });
  });
  afterAll(async () => {
    await t.app.close();
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("solo los primeros failoverQuota se aceptan (PoW endurecida); luego se sigue exigiendo gateway", async () => {
    const outbound = providerRejects(t);
    const s = await seedSite(t, "rt-failover", {
      gatewaySecret: PROVIDER_SECRET,
      config: {
        ladder: [{ minScore: 0, kind: "gateway" }],
        powBits: { min: 4, max: 6 },
        escalation: { failoverQuota: 2 },
        gateway: {
          provider: "turnstile",
          siteKey: "0xPUBLICA",
          failover: true,
          clientFailoverExtraBits: 2,
        },
      },
    });
    const outcomes: string[] = [];
    for (let i = 0; i < 5; i++) {
      const issued = bodyOf(await issue(t, s.siteKey).expect(200));
      expect(issued.kind).toBe("gateway");
      const res = bodyOf(
        await solve(t, s.siteKey, String(issued.challenge), {
          unavailable: true,
          providerFailed: "turnstile-load-failed",
        }).expect(200),
      );
      expect(res.success).toBe(false);
      const next = res.next as JsonObject;
      outcomes.push(String(next.kind));
      if (next.kind === "pow") expect(powParams(next).bits).toBe(8); // max 6 + 2 extra
    }
    expect(outcomes).toEqual(["pow", "pow", "gateway", "gateway", "gateway"]);
    // declarar el fallo nunca equivale a aprobar: el proveedor ni siquiera se consultó
    expect(outbound).not.toHaveBeenCalled();
  });
});

describe("red-team 3: forja y manipulación", () => {
  let t: TestApp;
  let s: SiteSeed;
  beforeAll(async () => {
    t = await createTestApp({ ...OPEN });
    s = await seedSite(t, "rt-forja");
  });
  afterAll(async () => {
    await t.app.close();
  });

  /** Cambia un carácter del medio del sello por otro distinto (misma longitud y alfabeto). */
  const tamper = (sealed: string): string => {
    const i = Math.floor(sealed.length / 2);
    const c = sealed[i] === "A" ? "B" : "A";
    return `${sealed.slice(0, i)}${c}${sealed.slice(i + 1)}`;
  };

  it("un token GCT-1 inventado o con la MAC alterada no verifica y la respuesta no filtra detalle", async () => {
    const forged = bodyOf(
      await siteverify(t, { secret: s.secret, response: "gct1.AAAA.BBBB" }).expect(200),
    );
    expect(forged).toEqual({ success: false, "error-codes": ["invalid-input-response"] });
    const real = await obtainToken(t, s.siteKey);
    const altered = bodyOf(
      await siteverify(t, { secret: s.secret, response: tamper(real) }).expect(200),
    );
    expect(altered).toEqual({ success: false, "error-codes": ["invalid-input-response"] });
    // el token original sigue sin gastarse: la manipulación no lo quemó ni lo validó
    expect(
      bodyOf(await siteverify(t, { secret: s.secret, response: real }).expect(200)).success,
    ).toBe(true);
  });

  it("un desafío o un ticket manipulados se rechazan de forma genérica", async () => {
    const issued = bodyOf(await issue(t, s.siteKey).expect(200));
    const nonce = solvePowNonce(powParams(issued).seed, powParams(issued).bits);
    const bad = bodyOf(
      await solve(t, s.siteKey, tamper(String(issued.challenge)), { nonce }).expect(200),
    );
    expect(bad).toEqual({ success: false });
    const solved = await solveIssuedPow(
      t,
      s.siteKey,
      bodyOf(await issue(t, s.siteKey).expect(200)),
    );
    await redeemTicket(t, s.siteKey, tamper(String(solved.ticket))).expect(403);
    // el ticket auténtico sigue siendo canjeable una vez
    await redeemTicket(t, s.siteKey, String(solved.ticket)).expect(200);
  });

  it("reuso de token: el segundo siteverify falla", async () => {
    const token = await obtainToken(t, s.siteKey);
    expect(
      bodyOf(await siteverify(t, { secret: s.secret, response: token }).expect(200)).success,
    ).toBe(true);
    const again = bodyOf(await siteverify(t, { secret: s.secret, response: token }).expect(200));
    expect(again).toMatchObject({ success: false, "error-codes": ["timeout-or-duplicate"] });
  });

  it("sitekey inexistente y hostname ajeno en issue se rechazan (404 y 403)", async () => {
    await issue(t, "gck_inexistente").expect(404);
    await issue(t, s.siteKey, { host: "evil.example.com" }).expect(403);
    await issue(t, s.siteKey, { host: "app.example.org.evil.example.com" }).expect(403);
  });

  it("secret inválida en siteverify: rechazo sin filtrar datos del sitio", async () => {
    const token = await obtainToken(t, s.siteKey);
    const res = await siteverify(t, { secret: "gcs.falsa.xxxx", response: token }).expect(200);
    expect(res.body).toEqual({ success: false, "error-codes": ["invalid-input-secret"] });
    expect(res.text).not.toMatch(/hostname|rt-forja|gck_|challenge_ts/);
    // la secret ajena no quemó el token: el dueño legítimo todavía lo canjea
    expect(
      bodyOf(await siteverify(t, { secret: s.secret, response: token }).expect(200)).success,
    ).toBe(true);
  });
});

describe("red-team 4: spoofing de IP y User-Agent sin proxies de confianza", () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await createTestApp({ ...OPEN }); // sin TRUSTED_PROXIES: X-Forwarded-For / X-Real-IP se ignoran
  });
  afterAll(async () => {
    await t.app.close();
  });

  const spoofedIssue = (s: SiteSeed, n: number): request.Test =>
    request(t.app.getHttpServer())
      .post("/captcha/v1/issue")
      .set("X-Forwarded-For", `203.0.113.${String(n + 10)}, 198.51.100.${String(n + 10)}`)
      .set("X-Real-IP", `192.0.2.${String(n + 10)}`)
      .set("Forwarded", `for=203.0.113.${String(n + 50)}`)
      .set(
        "User-Agent",
        `Mozilla/5.0 (Spoof ${String(n)}) Gecko/20100101 Firefox/${String(100 + n)}.0`,
      )
      .send({ sitekey: s.siteKey, host: "app.example.org" });

  it("variar las cabeceras no evade la escalada por volumen: sigue sumando a la misma IP", async () => {
    const s = await seedSite(t, "rt-spoof-esc", {
      config: {
        escalation: { windowSeconds: 60, everyAttempts: 2, requireGatewayAt: null, blockAt: 4 },
      },
    });
    for (let n = 1; n <= 3; n++) await spoofedIssue(s, n).expect(200);
    const blocked = await spoofedIssue(s, 4).expect(429);
    expect(Number(blocked.headers["retry-after"])).toBeGreaterThanOrEqual(1);
  });

  it("variar las cabeceras no evade el rate limit por sitio", async () => {
    const s = await seedSite(t, "rt-spoof-rl", {
      config: { rateLimit: { issuePerMinute: 2 } },
    });
    await spoofedIssue(s, 1).expect(200);
    await spoofedIssue(s, 2).expect(200);
    const limited = await spoofedIssue(s, 3).expect(429);
    expect(Number(limited.headers["retry-after"])).toBeGreaterThanOrEqual(1);
  });
});

describe("red-team 5: cuerpo grande", () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await createTestApp({ ...OPEN, BODY_LIMIT_BYTES: "1024" });
  });
  afterAll(async () => {
    await t.app.close();
  });

  const big = "a".repeat(4096);

  it.each([
    ["captcha issue", "/captcha/v1/issue", { sitekey: "gck_x", host: "app.example.org", hp: big }],
    ["captcha solve", "/captcha/v1/solve", { sitekey: "gck_x", challenge: "x", answer: big }],
    ["alta de usuario", "/v1/tenants/demo/register", { email: "a@example.com", password: big }],
  ])(
    "%s con cuerpo mayor a BODY_LIMIT_BYTES: 413 problem+json, nunca 500",
    async (_n, path, body) => {
      const res = await request(t.app.getHttpServer()).post(path).send(body).expect(413);
      expect(res.headers["content-type"]).toMatch(/problem\+json/);
      expect(bodyOf(res)).toMatchObject({ status: 413 });
      expect(res.text).not.toContain(big);
    },
  );

  it("siteverify (form) por encima del límite también es 413", async () => {
    const res = await siteverify(t, { secret: "gcs.x.y", response: big }).expect(413);
    expect(res.headers["content-type"]).toMatch(/problem\+json/);
  });
});

describe("red-team 6: honeypot", () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await createTestApp({ ...OPEN });
  });
  afterAll(async () => {
    await t.app.close();
  });
  // Otras variantes (honeypot en issue sube al escalón máximo) viven en `captcha.e2e-spec.ts`.
  it("honeypot lleno al resolver: no hay ticket aunque el PoW sea correcto y no se puede canjear", async () => {
    const s = await seedSite(t, "rt-honeypot");
    const issued = bodyOf(await issue(t, s.siteKey).expect(200));
    const nonce = solvePowNonce(powParams(issued).seed, powParams(issued).bits);
    const res = bodyOf(
      await solve(
        t,
        s.siteKey,
        String(issued.challenge),
        { nonce },
        { hp: "http://spam.example.com" },
      ).expect(200),
    );
    expect(res).toEqual({ success: false });
    await redeemTicket(t, s.siteKey, String(issued.challenge)).expect(403);
  });

  it("honeypot lleno al emitir: el bot no recibe el desafío más fácil", async () => {
    const s = await seedSite(t, "rt-honeypot-issue");
    const issued = bodyOf(await issue(t, s.siteKey, { hp: "bot" }).expect(200));
    expect(issued.kind).not.toBe("pow");
  });
});

describe("red-team 8: reglas de email M2M con credencial ausente o basura", () => {
  let t: TestApp;
  let evaluator: CreatedClient;
  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000" });
    const w = await seedApiWorld(t, "rt-email");
    evaluator = await createClient(w, {
      name: "sistema-rt",
      allowedAuthModes: ["basic"],
      scopes: ["email-rules:evaluate"],
    });
  });
  afterAll(async () => {
    await t.app.close();
  });

  const evaluate = (headers: Record<string, string>): request.Test =>
    call(
      t,
      "post",
      "/v1/email-rules/evaluate",
      { headers },
      JSON.stringify({ ruleset: "altas", email: "ana@example.com" }),
    );

  it("sin credencial o con credencial basura: 401 genérico y del mismo cuerpo, sin pistas", async () => {
    const attempts: Record<string, string>[] = [
      {},
      { Authorization: "Basic !!!no-es-base64!!!" },
      { Authorization: basicAuth("cli_inexistente", "secreta-falsa") },
      { Authorization: basicAuth(evaluator.clientId, "secreta-incorrecta") },
      { Authorization: "Bearer basura.basura.basura" },
      { "x-api-key": "clave-basura" },
    ];
    const bodies: string[] = [];
    for (const headers of attempts) {
      const res = await evaluate(headers).expect(401);
      bodies.push(JSON.stringify({ ...(res.body as object), traceId: undefined }));
      expect(res.text).not.toMatch(/inexistente|incorrecta|secreta|scope|ruleset/i);
    }
    // cliente inexistente y contraseña errónea del cliente real son indistinguibles
    expect(bodies[2]).toBe(bodies[3]);
  });
});

describe("red-team 9: 429 con Retry-After en el rate limit por sitio", () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await createTestApp({ ...OPEN });
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("issuePerMinute: 429 con Retry-After acotado a 60 s y recuperación al pasar la ventana", async () => {
    const s = await seedSite(t, "rt-rate", { config: { rateLimit: { issuePerMinute: 3 } } });
    for (let i = 0; i < 3; i++) await issue(t, s.siteKey).expect(200);
    const limited = await issue(t, s.siteKey).expect(429);
    const retry = Number(limited.headers["retry-after"]);
    expect(retry).toBeGreaterThanOrEqual(1);
    expect(retry).toBeLessThanOrEqual(60);
    expect(limited.headers["content-type"]).toMatch(/problem\+json/);
    // otro sitio de la misma IP no se ve afectado
    const other = await seedSite(t, "rt-rate-otro");
    await issue(t, other.siteKey).expect(200);
    t.clock.advanceSeconds(61);
    await issue(t, s.siteKey).expect(200);
  });
});
