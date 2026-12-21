// Hashes importados (oleada 20a): el primer login correcto con un hash heredado entra y lo
// reemplaza por Argon2id sin renovar `passwordChangedAt`; con clave errónea no cambia nada.
import { pbkdf2Sync } from "node:crypto";
import * as core from "@josepanz/guardian-core";
import { FakePrisma } from "../../../test/support/fake-prisma";
import { FakeClock } from "../../../test/support/harness";
import { makeLoginPolicy } from "../../../test/support/policy";
import { testConfig } from "../../../test/support/test-env";
import { WebhookEventsService } from "../webhooks/webhook-events.service";
import { InternalIdentitySource } from "./internal-identity.source";

const PASSWORD = "una contraseña larga y única";
const salt = Buffer.from("0123456789abcdef");
const b64 = (b: Buffer): string => b.toString("base64").replace(/=+$/, "");
const LEGACY =
  "$pbkdf2-sha512$i=3000$" + b64(salt) + "$" + b64(pbkdf2Sync(PASSWORD, salt, 3000, 64, "sha512"));

async function setup() {
  const prisma = new FakePrisma();
  const clock = new FakeClock();
  const tenant = await prisma.tenant.create({ data: { slug: "demo", name: "Demo" } });
  const user = await prisma.user.create({
    data: { tenantId: tenant.id, email: "ana@example.com" },
  });
  await prisma.userCredential.create({ data: { userId: user.id, passwordHash: LEGACY } });
  const config = testConfig();
  const source = new InternalIdentitySource(
    config,
    prisma.asPrisma(),
    clock,
    makeLoginPolicy(prisma, config, clock).policy,
    new WebhookEventsService(prisma.asPrisma(), clock),
  );
  const credential = prisma.userCredential.rows[0];
  const changedAt = credential?.passwordChangedAt;
  return { source, credential, changedAt, tenantId: String(tenant.id) };
}

describe("InternalIdentitySource: hash heredado importado", () => {
  it("el primer login correcto migra el hash a Argon2id y no renueva passwordChangedAt", async () => {
    const s = await setup();
    const out = await s.source.authenticate({
      tenantId: s.tenantId,
      email: "ana@example.com",
      password: PASSWORD,
    });
    expect(out.ok).toBe(true);
    const updated = String(s.credential?.passwordHash);
    expect(updated).toMatch(/^\$argon2id\$/);
    expect(core.needsRehash(updated)).toBe(false);
    expect(await core.verifyPassword(updated, PASSWORD)).toBe(true);
    expect(s.credential?.passwordChangedAt).toBe(s.changedAt);
  });

  it("una clave errónea no entra y deja el hash heredado intacto", async () => {
    const s = await setup();
    const out = await s.source.authenticate({
      tenantId: s.tenantId,
      email: "ana@example.com",
      password: "otra clave cualquiera",
    });
    expect(out.ok).toBe(false);
    expect(s.credential?.passwordHash).toBe(LEGACY);
  });
});
