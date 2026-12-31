import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { FakePrisma } from "../../test/support/fake-prisma";
import { testConfig } from "../../test/support/test-env";
import { KeyRingService } from "../core/crypto/key-ring.service";
import { CaptchaKeysService } from "../modules/captcha/captcha-keys.service";
import { readSiteConfig } from "../modules/captcha/site-config";
import {
  applyCaptchaSites,
  fileSecretsSink,
  parseCaptchaSites,
  SeedCaptchaConfigError,
  SeedCaptchaConflictError,
  type CaptchaSiteSeed,
  type SecretsSink,
  type SeedSecrets,
} from "./seed-captcha";
import { parseSeedArgs, resolveSeedPlan } from "./seed-settings";

const RIDDLE = { id: "q1", prompts: { es: "¿Capital de Francia?" }, answers: ["París", "Lutecia"] };
const SITE: CaptchaSiteSeed = {
  tenant: "platform",
  name: "web",
  allowedHosts: ["app.example.com"],
  config: { riddles: [RIDDLE], defaultLocale: "es" },
};

async function setup() {
  const prisma = new FakePrisma();
  const tenant = await prisma.tenant.create({ data: { slug: "platform", name: "Platform" } });
  const ring = new KeyRingService(testConfig());
  await ring.onModuleInit();
  const keys = new CaptchaKeysService(ring);
  const captured: SeedSecrets[] = [];
  const sink: SecretsSink = {
    write: (e) => {
      captured.push(e);
    },
  };
  const run = (sites: CaptchaSiteSeed[], over: { dryRun?: boolean; noSink?: boolean } = {}) =>
    applyCaptchaSites(prisma as never, sites, {
      keys,
      platformSlug: "platform",
      dryRun: over.dryRun ?? false,
      sink: over.noSink === true ? undefined : sink,
      loginUiHost: "login.example.com",
    });
  return { prisma, tenant, run, captured, ring };
}

const sitesOf = (p: FakePrisma) => p.captchaSite.rows;

describe("applyCaptchaSites", () => {
  it("crea el sitio con sitekey, secreta (solo HMAC guardado) y respuestas selladas", async () => {
    const { prisma, run, captured } = await setup();
    const { report, events } = await run([SITE]);
    expect(report).toMatchObject({ created: 1, updated: 0, unchanged: 0 });
    expect(report.sites).toEqual([{ site: "platform/web", outcome: "created" }]);
    expect(events).toHaveLength(1);
    const row = sitesOf(prisma)[0];
    expect(row?.allowedHosts).toEqual(["app.example.com"]);
    expect(row?.secretHash).not.toBe("");
    const cfg = readSiteConfig(row?.config);
    expect(cfg.riddles[0]?.answerMacs).toHaveLength(2);
    expect(JSON.stringify(row)).not.toMatch(/paris|lutecia/i);
    const entry = captured[0]?.["platform/web"];
    expect(entry?.siteKey).toBe(row?.siteKey);
    expect(entry?.secret.startsWith(`gcs.${String(row?.publicId)}.`)).toBe(true);
    expect(JSON.stringify(report)).not.toContain(entry?.secret ?? "?");
  });

  it("acepta las secciones de 15b (casilla, señales, widget, onSuspended) y rechaza valores inválidos", async () => {
    const { prisma, run } = await setup();
    const site: CaptchaSiteSeed = {
      ...SITE,
      config: {
        interaction: { clickMode: "risk", riskThreshold: 40 },
        scoring: { webdriver: 60, clickTooFast: 10 },
        widget: { mode: "non_interactive" },
        onSuspended: "bypass",
      },
    };
    await run([site]);
    const cfg = readSiteConfig(sitesOf(prisma)[0]?.config);
    expect(cfg.interaction).toEqual({ clickMode: "risk", riskThreshold: 40 });
    expect(cfg.scoring).toMatchObject({ webdriver: 60, clickTooFast: 10, perFailure: 20 });
    expect(cfg.widget.mode).toBe("non_interactive");
    expect(cfg.onSuspended).toBe("bypass");
    // idempotente: re-aplicar lo mismo no cuenta como cambio
    const again = await run([site]);
    expect(again.report).toMatchObject({ updated: 0, unchanged: 1 });
    // y un valor inválido falla antes de escribir
    await expect(
      run([{ ...SITE, name: "otro", config: { interaction: { clickMode: "maybe" } } }]),
    ).rejects.toBeInstanceOf(SeedCaptchaConfigError);
    expect(sitesOf(prisma)).toHaveLength(1);
  });

  it("acepta las secciones de 16b (gateway ampliado, rateLimit, events), es idempotente y rechaza inválidos", async () => {
    const { prisma, run } = await setup();
    const site: CaptchaSiteSeed = {
      ...SITE,
      config: {
        ladder: [
          { minScore: 0, kind: "pow" },
          { minScore: 50, kind: "gateway" },
        ],
        gateway: {
          provider: "recaptcha",
          siteKey: "pub",
          failover: true,
          minScore: 0.7,
          clientFailoverExtraBits: 3,
        },
        rateLimit: { issuePerMinute: 20, siteverifyPerMinute: 200 },
        events: { storeClientIp: true, storeUserAgent: false, retentionDays: 14 },
      },
    };
    await run([site]);
    const cfg = readSiteConfig(sitesOf(prisma)[0]?.config);
    expect(cfg.gateway).toMatchObject({ minScore: 0.7, clientFailoverExtraBits: 3 });
    expect(cfg.rateLimit).toEqual({ issuePerMinute: 20, siteverifyPerMinute: 200 });
    expect(cfg.events).toEqual({ storeClientIp: true, storeUserAgent: false, retentionDays: 14 });
    expect((await run([site])).report).toMatchObject({ updated: 0, unchanged: 1 });
    const bad = { ...SITE, name: "malo", config: { events: { retentionDays: 0 } } };
    await expect(run([bad])).rejects.toBeInstanceOf(SeedCaptchaConfigError);
    expect(sitesOf(prisma)).toHaveLength(1);
  });

  it("acepta la escalada por volumen del seed (null apaga umbrales), es idempotente y rechaza blockAt incoherente", async () => {
    const { prisma, run } = await setup();
    const site: CaptchaSiteSeed = {
      ...SITE,
      config: {
        escalation: { everyAttempts: 5, blockAt: 60, requireGatewayAt: 30, failoverQuota: 1 },
      },
    };
    await run([site]);
    const cfg = readSiteConfig(sitesOf(prisma)[0]?.config);
    expect(cfg.escalation).toMatchObject({
      everyAttempts: 5,
      blockAt: 60,
      requireGatewayAt: 30,
      failoverQuota: 1,
      windowSeconds: 600,
    });
    expect((await run([site])).report).toMatchObject({ updated: 0, unchanged: 1 });
    const bad = { ...SITE, name: "malo", config: { escalation: { blockAt: 10 } } };
    await expect(run([bad])).rejects.toBeInstanceOf(SeedCaptchaConfigError);
  });

  it("sin cambios: no escribe (aud_version intacto) y no genera secretas ni eventos", async () => {
    const { prisma, run, captured } = await setup();
    await run([SITE]);
    const before = JSON.stringify(sitesOf(prisma)[0]);
    const versionBefore = sitesOf(prisma)[0]?.audVersion;
    const { report, events } = await run([SITE]);
    expect(report).toMatchObject({ created: 0, updated: 0, unchanged: 1 });
    expect(events).toHaveLength(0);
    expect(captured).toHaveLength(1);
    expect(JSON.stringify(sitesOf(prisma)[0])).toBe(before);
    expect(sitesOf(prisma)[0]?.audVersion).toBe(versionBefore);
  });

  it("una pregunta existente sin `answers` conserva las respuestas y no cuenta como cambio", async () => {
    const { prisma, run } = await setup();
    await run([SITE]);
    const macs = readSiteConfig(sitesOf(prisma)[0]?.config).riddles[0]?.answerMacs;
    const bare = { ...SITE, config: { riddles: [{ id: "q1", prompts: RIDDLE.prompts }] } };
    const { report } = await run([bare]);
    expect(report.unchanged).toBe(1);
    expect(readSiteConfig(sitesOf(prisma)[0]?.config).riddles[0]?.answerMacs).toEqual(macs);
  });

  it("actualiza hosts, estado y config; no rota sitekey ni secreta", async () => {
    const { prisma, run, captured } = await setup();
    await run([SITE]);
    const before = { ...sitesOf(prisma)[0] };
    const next = {
      ...SITE,
      allowedHosts: ["app.example.com", "*.example.org"],
      status: "suspended" as const,
      config: { defaultLocale: "en", bindIp: false },
    };
    const { report, events } = await run([next]);
    expect(report).toMatchObject({ created: 0, updated: 1, unchanged: 0 });
    expect(events[0]?.action).toBe("update");
    const row = sitesOf(prisma)[0];
    expect(row?.allowedHosts).toEqual(["app.example.com", "*.example.org"]);
    expect(row?.status).toBe("suspended");
    expect(readSiteConfig(row?.config)).toMatchObject({ defaultLocale: "en", bindIp: false });
    // PATCH parcial: lo no enviado (el banco de preguntas) se conserva.
    expect(readSiteConfig(row?.config).riddles).toHaveLength(1);
    expect(row?.siteKey).toBe(before.siteKey);
    expect(row?.secretHash).toBe(before.secretHash);
    expect(row?.audVersion).toBe(Number(before.audVersion) + 1);
    expect(captured).toHaveLength(1);
  });

  it("un sitio con borrado lógico falla con código claro y no se resucita", async () => {
    const { prisma, tenant, run } = await setup();
    await prisma.captchaSite.create({
      data: {
        tenantId: tenant.id,
        name: "web",
        siteKey: "gck_x",
        secretHash: "h",
        masterKeyVersion: 1,
        allowedHosts: ["a.example.com"],
        deletedAt: new Date(),
        status: "revoked",
      },
    });
    await expect(run([SITE])).rejects.toMatchObject({
      name: "SeedCaptchaConflictError",
      code: "SITE_DELETED",
    });
    expect(sitesOf(prisma)).toHaveLength(1);
    expect(sitesOf(prisma)[0]?.status).toBe("revoked");
    expect(new SeedCaptchaConflictError("SITE_DELETED").code).toBe("SITE_DELETED");
  });

  it("tenant inexistente o borrado: falla sin escribir", async () => {
    const { prisma, run } = await setup();
    await expect(run([{ ...SITE, tenant: "otro" }])).rejects.toMatchObject({
      code: "SITE_TENANT_NOT_FOUND",
    });
    expect(sitesOf(prisma)).toHaveLength(0);
  });

  it("si un sitio no valida, no se escribe NINGUNO (validación antes de escribir)", async () => {
    const { prisma, run, captured } = await setup();
    const bad: CaptchaSiteSeed = {
      ...SITE,
      name: "mal",
      config: { riddles: [{ id: "q9", prompts: { es: "hola" } }] },
    };
    const err = await run([SITE, bad]).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SeedCaptchaConfigError);
    expect((err as SeedCaptchaConfigError).problems).toEqual([
      "captchaSites[1].config: riddles.newNeedsAnswers",
    ]);
    expect(sitesOf(prisma)).toHaveLength(0);
    expect(captured).toHaveLength(0);
  });

  it("keepAnswers sobre una pregunta existente usa las mismas refs que el PATCH", async () => {
    const { prisma, run } = await setup();
    await run([SITE]);
    const bad = {
      ...SITE,
      config: { riddles: [{ id: "q1", prompts: RIDDLE.prompts, keepAnswers: ["r7"] }] },
    };
    await expect(run([bad])).rejects.toMatchObject({
      problems: ["captchaSites[0].config: riddles.keepRef"],
    });
    const ok = {
      ...SITE,
      config: { riddles: [{ id: "q1", prompts: RIDDLE.prompts, keepAnswers: ["r1"] }] },
    };
    const { report } = await run([ok]);
    expect(report.updated).toBe(1);
    expect(readSiteConfig(sitesOf(prisma)[0]?.config).riddles[0]?.answerMacs).toHaveLength(1);
  });

  it("crear sin destino de secretas falla (exit 2) ANTES de escribir; sin altas no hace falta", async () => {
    const { prisma, run } = await setup();
    await expect(run([SITE], { noSink: true })).rejects.toBeInstanceOf(SeedCaptchaConfigError);
    expect(sitesOf(prisma)).toHaveLength(0);
    await run([SITE]);
    const { report } = await run([SITE], { noSink: true });
    expect(report.unchanged).toBe(1);
  });

  it("dry-run informa created/updated/unchanged sin escribir ni emitir secretas", async () => {
    const { prisma, run, captured } = await setup();
    const preview = await run([SITE], { dryRun: true, noSink: true });
    expect(preview.report).toMatchObject({ created: 1 });
    expect(sitesOf(prisma)).toHaveLength(0);
    await run([SITE]);
    const sinks = captured.length;
    const upd = await run([{ ...SITE, allowedHosts: ["b.example.com"] }], { dryRun: true });
    expect(upd.report).toMatchObject({ updated: 1 });
    expect(sitesOf(prisma)[0]?.allowedHosts).toEqual(["app.example.com"]);
    expect(captured).toHaveLength(sinks);
  });

  it("resguardo del login propio: enforcedActions sin el host de la login-ui o con providerRender host falla sin escribir", async () => {
    const { prisma, run, captured } = await setup();
    const foreign: CaptchaSiteSeed = {
      ...SITE,
      allowedHosts: ["shop.example.com"],
      config: {
        enforcedActions: ["login", "register", "reset", "email"],
        widget: { providerRender: "host" },
      },
    };
    const err = await run([foreign]).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SeedCaptchaConfigError);
    expect((err as SeedCaptchaConfigError).problems).toEqual([
      "captchaSites[0].config: enforcedActions.loginUiHostNotAllowed",
      "captchaSites[0].config: enforcedActions.providerRenderHost",
    ]);
    expect(sitesOf(prisma)).toHaveLength(0);
    expect(captured).toHaveLength(0);
    // también en dry-run (mismo plan) y sobre un sitio existente que no cambia de config
    await expect(run([foreign], { dryRun: true })).rejects.toBeInstanceOf(SeedCaptchaConfigError);
    await run([SITE]);
    await expect(run([{ ...SITE, config: { enforcedActions: ["login"] } }])).rejects.toMatchObject({
      problems: ["captchaSites[0].config: enforcedActions.loginUiHostNotAllowed"],
    });
    // con el host de la login-ui (exacto o comodín) y providerRender frame pasa
    const ok = await run([
      {
        ...SITE,
        allowedHosts: ["app.example.com", "*.example.com"],
        config: { enforcedActions: ["login"] },
      },
    ]);
    expect(ok.report.updated).toBe(1);
  });

  it("dry-run con el tenant de plataforma aún inexistente: lo planea como alta", async () => {
    const { prisma, run } = await setup();
    prisma.tenant.rows.length = 0;
    const { report } = await run([SITE], { dryRun: true });
    expect(report.created).toBe(1);
  });
});

describe("parseCaptchaSites / resolveSeedPlan", () => {
  const parse = (raw: unknown) => {
    const problems: string[] = [];
    const sites = parseCaptchaSites(raw, "platform", problems);
    return { sites, problems };
  };

  it("usa el tenant de plataforma por defecto y normaliza hosts", () => {
    const { sites, problems } = parse([
      { name: "web", allowedHosts: ["APP.example.com", "app.example.com"], status: "active" },
    ]);
    expect(problems).toEqual([]);
    expect(sites).toEqual([
      { tenant: "platform", name: "web", allowedHosts: ["app.example.com"], status: "active" },
    ]);
  });

  it("informa problemas por posición sin valores", () => {
    const { problems } = parse([
      { name: "", allowedHosts: [] },
      { name: "a", allowedHosts: ["a.example.com"], status: "revoked", config: [] },
      { name: "a", allowedHosts: ["a.example.com"] },
      { name: "a", allowedHosts: ["a.example.com"] },
    ]);
    expect(problems).toEqual([
      "captchaSites[0].name: obligatorio (1 a 100 caracteres)",
      "captchaSites[0].allowedHosts: lista de 1 a 50 hostnames válidos",
      "captchaSites[1].status: debe ser active o suspended",
      "captchaSites[1].config: config.object",
      "captchaSites[2]: (tenant, name) repetido",
      "captchaSites[3]: (tenant, name) repetido",
    ]);
  });

  it("el seed.json y --secrets-out / GUARDIAN_SEED_SECRETS_OUT llegan al plan", () => {
    const file = JSON.stringify({
      captchaSites: [{ name: "web", allowedHosts: ["a.example.com"] }],
    });
    const env = {
      GUARDIAN_SEED_ADMIN_EMAIL: "a@example.com",
      GUARDIAN_SEED_ADMIN_PASSWORD: "una-clave-larga-y-unica-2026",
      GUARDIAN_SEED_SECRETS_OUT: "/out/env.json",
    };
    const read = () => file;
    expect(resolveSeedPlan(env, { file: "/s.json", dryRun: false }, read)).toMatchObject({
      secretsOut: "/out/env.json",
      captchaSites: [{ tenant: "platform", name: "web" }],
    });
    const args = parseSeedArgs(["--secrets-out", "/out/cli.json"]);
    if (args === undefined) throw new Error("argumentos inválidos");
    expect(args.secretsOut).toBe("/out/cli.json");
    expect(resolveSeedPlan(env, { ...args, file: "/s.json" }, read).secretsOut).toBe(
      "/out/cli.json",
    );
  });
});

describe("fileSecretsSink", () => {
  const dir = mkdtempSync(join(tmpdir(), "seed-secrets-"));
  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });
  const entry = (n: string) => ({ [`platform/${n}`]: { siteKey: `gck_${n}`, secret: `gcs.${n}` } });

  it("crea el archivo (0600 en POSIX) y mezcla sin pisar otras claves", () => {
    const path = join(dir, "a.json");
    const sink = fileSecretsSink(path);
    sink.write(entry("uno"));
    if (process.platform !== "win32") expect(statSync(path).mode & 0o777).toBe(0o600);
    sink.write(entry("dos"));
    expect(Object.keys(JSON.parse(readFileSync(path, "utf8")) as object)).toEqual([
      "platform/uno",
      "platform/dos",
    ]);
  });

  it("falla claro si el archivo existente no es un objeto JSON, sin pisarlo", () => {
    const path = join(dir, "b.json");
    writeFileSync(path, "[1]");
    expect(() => {
      fileSecretsSink(path).write(entry("x"));
    }).toThrow(SeedCaptchaConfigError);
    expect(readFileSync(path, "utf8")).toBe("[1]");
  });
});
