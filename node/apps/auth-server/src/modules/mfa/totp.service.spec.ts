// TOTP: replay del mismo paso rechazado (lastUsedStep), ventana ±1 y confirmación de enrolamiento.
// Servicios reales sobre FakePrisma y la master key de prueba.
import { totp } from "@josepanz/guardian-core";
import type { User } from "@prisma/client";
import { buildHarness } from "../../../test/support/harness";
import { base32Decode } from "./base32";
import { SecretBoxService } from "./secret-box.service";
import { TotpService } from "./totp.service";

async function setup() {
  const h = await buildHarness();
  const service = new TotpService(
    h.config,
    h.prisma.asPrisma(),
    h.clock,
    new SecretBoxService(h.keys),
  );
  const tenant = await h.prisma.tenant.create({ data: { slug: "t", name: "T" } });
  const user = (await h.prisma.user.create({
    data: { tenantId: tenant.id, email: "ana@example.com" },
  })) as unknown as User;
  const enrollment = await service.enroll(user, undefined);
  const secret = base32Decode(enrollment.secretBase32);
  const codeAt = (seconds: number): string =>
    totp(secret, seconds, { digits: 6, algorithm: "SHA1" }).code;
  return { h, service, enrollment, codeAt };
}

describe("TotpService", () => {
  it("el URI otpauth lleva el secreto base32, el emisor y los parámetros; el secreto no queda en claro", async () => {
    const { h, enrollment } = await setup();
    const uri = new URL(enrollment.otpauthUri);
    expect(uri.protocol).toBe("otpauth:");
    expect(uri.searchParams.get("issuer")).toBe("guardian");
    expect(uri.searchParams.get("digits")).toBe("6");
    expect(uri.searchParams.get("period")).toBe("30");
    expect(JSON.stringify(h.prisma.mfaFactor.rows)).not.toContain(enrollment.secretBase32);
  });

  it("rechaza el replay del mismo paso aunque esté dentro de la ventana", async () => {
    const { h, service, enrollment, codeAt } = await setup();
    const now = h.clock.nowSeconds();
    expect(await service.confirm(enrollment.factor, codeAt(now))).toBe(true);
    const factor = h.prisma.mfaFactor.rows[0];
    if (factor === undefined) throw new Error("sin factor");
    // Mismo código, mismo paso: REPLAYED_STEP.
    expect(await service.check(factor as never, codeAt(now))).toEqual({ ok: false });
    // Un paso anterior (también en ventana) tampoco: solo avanza.
    expect(await service.check(factor as never, codeAt(now - 30))).toEqual({ ok: false });
    // El paso siguiente sí.
    h.clock.advanceSeconds(30);
    const next = await service.check(factor as never, codeAt(h.clock.nowSeconds()));
    expect(next.ok).toBe(true);
  });

  it("dos verificaciones concurrentes del mismo paso: solo una gana", async () => {
    const { h, service, enrollment, codeAt } = await setup();
    await service.confirm(enrollment.factor, codeAt(h.clock.nowSeconds()));
    h.clock.advanceSeconds(30);
    const factor = h.prisma.mfaFactor.rows[0];
    const code = codeAt(h.clock.nowSeconds());
    const results = await Promise.all([
      service.check(factor as never, code),
      service.check(factor as never, code),
    ]);
    expect(results.filter((r) => r.ok)).toHaveLength(1);
  });

  it("rechaza un código fuera de la ventana y uno con formato inválido", async () => {
    const { h, service, enrollment, codeAt } = await setup();
    const far = codeAt(h.clock.nowSeconds() + 300);
    expect(await service.confirm(enrollment.factor, far)).toBe(false);
    expect(await service.confirm(enrollment.factor, "12ab56")).toBe(false);
  });
});
