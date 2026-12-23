// Hashes heredados en el login: rehash a Argon2id tras el primer login correcto y limitador global
// (saturado: mismo resultado genérico que una clave mala, sin sumar fallos a la cuenta).
import { scryptSync } from "node:crypto";
import * as core from "@josepanz/guardian-core";
import { FakePrisma } from "../../../test/support/fake-prisma";
import { FakeClock } from "../../../test/support/harness";
import { makeLoginPolicy } from "../../../test/support/policy";
import { testConfig } from "../../../test/support/test-env";
import { InternalIdentitySource } from "./internal-identity.source";
import { WebhookEventsService } from "../webhooks/webhook-events.service";

/** Hash heredado en formato PHC de scrypt (ln=10, r=8, p=1: barato, dentro de los topes). */
function scryptPhc(password: string): string {
  const b64 = (b: Buffer): string => b.toString("base64").replace(/=+$/, "");
  const salt = Buffer.from("saltsaltsalt1234");
  const hash = scryptSync(password, salt, 32, { N: 1024, r: 8, p: 1 });
  return `$scrypt$ln=10,r=8,p=1$${b64(salt)}$${b64(hash)}`;
}

describe("InternalIdentitySource: hashes heredados", () => {
  const PASSWORD = "una contraseña larga y única";

  async function setup(env: Record<string, string> = {}) {
    const prisma = new FakePrisma();
    const clock = new FakeClock();
    const tenant = await prisma.tenant.create({ data: { slug: "demo", name: "Demo" } });
    const user = await prisma.user.create({
      data: { tenantId: tenant.id, email: "ana@example.com" },
    });
    const legacy = scryptPhc(PASSWORD);
    await prisma.userCredential.create({ data: { userId: user.id, passwordHash: legacy } });
    const config = testConfig(env);
    const source = new InternalIdentitySource(
      config,
      prisma.asPrisma(),
      clock,
      makeLoginPolicy(prisma, config, clock).policy,
      new WebhookEventsService(prisma.asPrisma(), clock),
    );
    return {
      source,
      legacy,
      userRow: prisma.user.rows[0],
      credential: prisma.userCredential.rows[0],
      tenantId: String(tenant.id),
    };
  }
  const login = (s: Awaited<ReturnType<typeof setup>>, password = PASSWORD) =>
    s.source.authenticate({ tenantId: s.tenantId, email: "ana@example.com", password });

  afterEach(() => {
    core.configureLegacyVerification({ maxConcurrent: 2, maxWaitMs: 2000, maxQueue: 16 });
  });

  it("el primer login correcto heredado (scrypt) reescribe el hash a Argon2id vigente", async () => {
    const s = await setup();
    expect((await login(s)).ok).toBe(true);
    const updated = String(s.credential?.passwordHash);
    expect(updated).not.toBe(s.legacy);
    expect(updated.startsWith("$argon2id$")).toBe(true);
    expect(core.needsRehash(updated)).toBe(false);
    expect(await core.verifyPassword(updated, PASSWORD)).toBe(true);
    expect((await login(s)).ok).toBe(true); // ya por Argon2id
  });

  it("una clave incorrecta sigue siendo ok:false y suma un fallo", async () => {
    const s = await setup();
    expect((await login(s, "otra clave cualquiera")).ok).toBe(false);
    expect(s.userRow?.failedLoginCount).toBe(1);
  });

  it("saturado el limitador: ok:false genérico, sin sumar fallo ni tocar el hash; liberado, entra", async () => {
    const s = await setup({ LEGACY_HASH_MAX_CONCURRENCY: "1", LEGACY_HASH_MAX_WAIT_MS: "0" });
    let release = (): void => undefined;
    const held = new Promise<void>((r) => {
      release = r;
    });
    const occupying = core.legacyVerifyGate.run(() => held);
    try {
      for (let i = 0; i < 6; i += 1) {
        expect(await login(s)).toEqual({ ok: false });
      }
      expect(s.userRow?.failedLoginCount ?? 0).toBe(0);
      expect(s.userRow?.lockedUntil ?? null).toBeNull();
      expect(s.credential?.passwordHash).toBe(s.legacy);
    } finally {
      release();
      await occupying;
    }
    expect((await login(s)).ok).toBe(true);
  });
});
