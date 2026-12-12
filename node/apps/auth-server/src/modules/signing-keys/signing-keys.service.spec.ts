import type { GuardianError } from "@josepanz/guardian-core";
import { verifyAccessTokenStrict, signAccessToken, unwrapKey } from "@josepanz/guardian-core";
import { buildHarness } from "../../../test/support/harness";

// JWKS_CACHE_SECONDS por defecto = 300; la pre-publicación exige 2 x 300 s.
const LEAD_SECONDS = 600;

describe("SigningKeysService", () => {
  it("crea la primera clave activa al arrancar y la audita", async () => {
    const h = await buildHarness();
    expect(await h.signing.rotateIfDue()).toBe("created");
    const { keys } = await h.signing.getJwks();
    expect(keys).toHaveLength(1);
    expect(h.prisma.auditEvent.rows.map((r) => r.action)).toEqual(["key.generate"]);
  });

  it("guarda la privada solo como bloque GKB-1 con usage sign y exportability none", async () => {
    const h = await buildHarness();
    await h.signing.rotateIfDue();
    const row = h.prisma.signingKey.rows[0];
    const block = String(row?.privateKeyBlock);
    expect(block.startsWith("gkb1.")).toBe(true);
    const wrapped = unwrapKey(h.keys.ring, block);
    expect(wrapped.header).toMatchObject({
      usage: "sign",
      exportability: "none",
      mode: "generate-only",
    });
    // Exportar jamás: ni siquiera con destino de confianza.
    expect(() =>
      wrapped.exportKey({ now: h.clock.nowSeconds(), actor: "x", destinationTrusted: true }),
    ).toThrow(expect.objectContaining({ code: "EXPORT_DENIED" }) as GuardianError);
    // Verificar con una clave de solo firma tampoco está permitido.
    expect(() =>
      wrapped.withKey("verify", { now: h.clock.nowSeconds(), actor: "x" }, () => 1),
    ).toThrow(expect.objectContaining({ code: "USAGE_VIOLATION" }) as GuardianError);
    // El JWKS nunca contiene material privado.
    expect(JSON.stringify(await h.signing.getJwks())).not.toMatch(/"d"|privateKeyBlock/);
  });

  it("firma un access token que se verifica con la JWKS publicada", async () => {
    const h = await buildHarness();
    await h.signing.rotateIfDue();
    const now = h.clock.nowSeconds();
    const token = await h.signing.withActiveKey((k) =>
      signAccessToken({
        privateKey: k.privateKey,
        kid: k.kid,
        issuer: h.config.issuer,
        audience: "api",
        subject: "user-1",
        tenantId: "t1",
        clientId: "c1",
        ttlSeconds: 600,
        now,
      }),
    );
    const { keys } = await h.signing.getJwks();
    const ok = verifyAccessTokenStrict({
      token,
      jwks: keys.map((k) => ({ ...k })),
      issuer: h.config.issuer,
      audience: "api",
      now: now + 1,
    });
    expect(ok.sub).toBe("user-1");
  });

  it("no rota mientras la clave activa no vence (idempotente)", async () => {
    const h = await buildHarness();
    await h.signing.rotateIfDue();
    h.clock.advanceSeconds(29 * 86_400);
    expect(await h.signing.rotateIfDue()).toBe("not-due");
    expect(h.prisma.signingKey.rows).toHaveLength(1);
  });

  it("rota al vencer: retira la vieja y la sigue publicando hasta verifyUntil", async () => {
    const h = await buildHarness();
    await h.signing.rotateIfDue();
    const oldKid = String(h.prisma.signingKey.rows[0]?.kid);
    h.clock.advanceSeconds(30 * 86_400);
    expect(await h.signing.rotateIfDue()).toBe("pre-published");
    h.clock.advanceSeconds(LEAD_SECONDS);
    expect(await h.signing.rotateIfDue()).toBe("rotated");

    const published = (await h.signing.getJwks()).keys;
    expect(published).toHaveLength(2);
    expect(published[0]?.kid).not.toBe(oldKid); // la activa primero
    expect(published[1]?.kid).toBe(oldKid);
    expect(h.prisma.signingKey.rows.filter((r) => r.state === "active")).toHaveLength(1);

    // TTL máximo (900) + skew (60) = 960 s: justo antes sigue, justo después sale.
    h.clock.advanceSeconds(959);
    expect((await h.signing.getJwks()).keys).toHaveLength(2);
    h.clock.advanceSeconds(2);
    const after = (await h.signing.getJwks()).keys;
    expect(after).toHaveLength(1);
    expect(after[0]?.kid).not.toBe(oldKid);
  });

  it("rota si cambió el algoritmo configurado, aunque no haya vencido", async () => {
    const first = await buildHarness();
    await first.signing.rotateIfDue();
    const second = await buildHarness({ SIGNING_ALG: "RS256" }, first.prisma);
    expect(await second.signing.rotateIfDue()).toBe("pre-published");
    // Hasta que se activa, la vieja ES256 sigue firmando; la RS256 ya está publicada.
    expect(await second.signing.withActiveKey((k) => k.alg)).toBe("ES256");
    second.clock.advanceSeconds(LEAD_SECONDS);
    expect(await second.signing.rotateIfDue()).toBe("rotated");
    const algs = (await second.signing.getJwks()).keys.map((k) => k.alg);
    expect(algs).toEqual(["RS256", "ES256"]);
    // RS256 firma de verdad con la clave desenvuelta.
    const alg = await second.signing.withActiveKey((k) => k.alg);
    expect(alg).toBe("RS256");
  });

  it("con el lock tomado por otro pod no rota ni crea claves", async () => {
    const h = await buildHarness();
    // Otro pod ya tiene el advisory lock: simulado con una transacción abierta.
    let release: () => void = () => undefined;
    const held = new Promise<void>((r) => (release = r));
    const holder = h.repo.withRotationLock(() => held);
    await new Promise((r) => setImmediate(r));
    expect(await h.signing.rotateIfDue()).toBe("locked");
    expect(h.prisma.signingKey.rows).toHaveLength(0);
    release();
    await holder;
    expect(await h.signing.rotateIfDue()).toBe("created");
  });

  it("dos pods arrancando a la vez producen una sola clave", async () => {
    const h = await buildHarness();
    const [a, b] = await Promise.all([h.signing.rotateIfDue(), h.signing.rotateIfDue()]);
    expect([a, b].sort()).toEqual(["created", "locked"]);
    expect(h.prisma.signingKey.rows).toHaveLength(1);
  });

  it("el arranque falla cerrado si no hay clave y no se puede tomar el lock", async () => {
    const h = await buildHarness();
    let release: () => void = () => undefined;
    const held = new Promise<void>((r) => (release = r));
    const holder = h.repo.withRotationLock(() => held);
    await new Promise((r) => setImmediate(r));
    await expect(h.signing.onApplicationBootstrap()).rejects.toThrow("SIGNING_KEY_UNAVAILABLE");
    release();
    await holder;
  });

  it("withActiveKey falla cerrado sin clave activa", async () => {
    const h = await buildHarness();
    await expect(h.signing.withActiveKey(() => 1)).rejects.toThrow("SIGNING_KEY_UNAVAILABLE");
  });

  it("publica los algoritmos vigentes para discovery", async () => {
    const h = await buildHarness();
    await h.signing.rotateIfDue();
    expect(await h.signing.publishedAlgorithms()).toEqual(["ES256"]);
  });

  describe("pre-publicación de la clave siguiente", () => {
    const DAY = 86_400;

    it("no publica nada antes de la ventana (vencimiento menos 2 x JWKS_CACHE_SECONDS)", async () => {
      const h = await buildHarness();
      await h.signing.rotateIfDue();
      h.clock.advanceSeconds(30 * DAY - LEAD_SECONDS - 1);
      expect(await h.signing.rotateIfDue()).toBe("not-due");
      expect(h.prisma.signingKey.rows).toHaveLength(1);
      expect((await h.signing.getJwks()).keys).toHaveLength(1);
    });

    it("al entrar en la ventana publica la siguiente como pending, con la activa primero", async () => {
      const h = await buildHarness();
      await h.signing.rotateIfDue();
      const activeKid = String(h.prisma.signingKey.rows[0]?.kid);
      h.clock.advanceSeconds(30 * DAY - LEAD_SECONDS);
      expect(await h.signing.rotateIfDue()).toBe("pre-published");

      const rows = h.prisma.signingKey.rows;
      expect(rows.map((r) => r.state)).toEqual(["active", "pending"]);
      const keys = (await h.signing.getJwks()).keys;
      expect(keys).toHaveLength(2);
      expect(keys[0]?.kid).toBe(activeKid);
      expect(keys[1]?.kid).toBe(rows[1]?.kid);
      // Pública solamente: nada del bloque privado en la JWKS de la pendiente.
      expect(JSON.stringify(keys)).not.toMatch(/"d"|privateKeyBlock/);
      expect(h.prisma.auditEvent.rows.map((r) => r.action)).toEqual([
        "key.generate",
        "key.prepublish",
      ]);
    });

    it("la activación queda al menos 2 x JWKS_CACHE_SECONDS después de publicarse", async () => {
      const h = await buildHarness({ JWKS_CACHE_SECONDS: "120" });
      await h.signing.rotateIfDue();
      h.clock.advanceSeconds(30 * DAY - 240);
      await h.signing.rotateIfDue();
      const pending = h.prisma.signingKey.rows.find((r) => r.state === "pending");
      const published = (pending?.publishedAt as Date).getTime();
      expect((pending?.activatedAt as Date).getTime() - published).toBeGreaterThanOrEqual(240_000);
    });

    it("aunque ya esté vencida (cambio de algoritmo) respeta el margen mínimo", async () => {
      const first = await buildHarness();
      await first.signing.rotateIfDue();
      const second = await buildHarness({ SIGNING_ALG: "RS256" }, first.prisma);
      expect(await second.signing.rotateIfDue()).toBe("pre-published");
      const pending = second.prisma.signingKey.rows.find((r) => r.state === "pending");
      const margin =
        (pending?.activatedAt as Date).getTime() - (pending?.publishedAt as Date).getTime();
      expect(margin).toBeGreaterThanOrEqual(LEAD_SECONDS * 1000);
    });

    it("mientras es pending NUNCA firma, ni un segundo antes del margen", async () => {
      const h = await buildHarness();
      await h.signing.rotateIfDue();
      const activeKid = String(h.prisma.signingKey.rows[0]?.kid);
      h.clock.advanceSeconds(30 * DAY - LEAD_SECONDS);
      await h.signing.rotateIfDue();
      const pendingKid = String(h.prisma.signingKey.rows[1]?.kid);

      for (const advance of [0, 1, LEAD_SECONDS - 2]) {
        h.clock.advanceSeconds(advance);
        expect(await h.signing.rotateIfDue()).toBe("not-due");
        expect(await h.signing.withActiveKey((k) => k.kid)).toBe(activeKid);
      }
      // Un tick extra tampoco genera otra pendiente.
      expect(h.prisma.signingKey.rows.filter((r) => r.state === "pending")).toHaveLength(1);
      expect(h.prisma.signingKey.rows[1]?.kid).toBe(pendingKid);
    });

    it("cumplido el margen se activa: la pendiente firma y la vieja queda retirada pero publicada", async () => {
      const h = await buildHarness();
      await h.signing.rotateIfDue();
      const oldKid = String(h.prisma.signingKey.rows[0]?.kid);
      h.clock.advanceSeconds(30 * DAY - LEAD_SECONDS);
      await h.signing.rotateIfDue();
      const newKid = String(h.prisma.signingKey.rows[1]?.kid);

      h.clock.advanceSeconds(LEAD_SECONDS);
      expect(await h.signing.rotateIfDue()).toBe("rotated");
      expect(h.prisma.signingKey.rows.map((r) => r.state)).toEqual(["retired", "active"]);
      expect(await h.signing.withActiveKey((k) => k.kid)).toBe(newKid);
      expect((await h.signing.getJwks()).keys.map((k) => k.kid)).toEqual([newKid, oldKid]);
    });

    it("no activa una pendiente antes de cumplir el margen aunque su fecha programada sea anterior", async () => {
      const h = await buildHarness();
      await h.signing.rotateIfDue();
      h.clock.advanceSeconds(30 * DAY - LEAD_SECONDS);
      await h.signing.rotateIfDue();
      // Fila alterada (o config con caché más larga): programada ya, pero publicada hace poco.
      const pending = h.prisma.signingKey.rows[1];
      if (pending === undefined) throw new Error("falta la pendiente");
      pending.activatedAt = new Date(h.clock.nowDate().getTime() - 1000);
      expect(await h.signing.rotateIfDue()).toBe("not-due");
      expect(h.prisma.signingKey.rows[1]?.state).toBe("pending");
    });

    it("con JWKS_CACHE_SECONDS=0 no hay margen: se pre-publica y se activa en el tick siguiente", async () => {
      const h = await buildHarness({ JWKS_CACHE_SECONDS: "0" });
      await h.signing.rotateIfDue();
      h.clock.advanceSeconds(30 * DAY);
      expect(await h.signing.rotateIfDue()).toBe("pre-published");
      expect(await h.signing.rotateIfDue()).toBe("rotated");
    });

    it("dos pods en la ventana producen una sola pendiente", async () => {
      const h = await buildHarness();
      await h.signing.rotateIfDue();
      h.clock.advanceSeconds(30 * DAY - LEAD_SECONDS);
      const out = await Promise.all([h.signing.rotateIfDue(), h.signing.rotateIfDue()]);
      expect(out.sort()).toEqual(["locked", "pre-published"]);
      expect(h.prisma.signingKey.rows.filter((r) => r.state === "pending")).toHaveLength(1);
    });
  });
});
