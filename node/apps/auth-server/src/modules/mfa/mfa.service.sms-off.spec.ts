// Con el canal SMS apagado (`NOTIFY_SMS_PROVIDERS=none`) el factor `sms` desaparece de la política
// efectiva: no se ofrece, no se enrola, no se envía ni se verifica. Mismo efecto que un factor que la
// política no admite (cae el mismo camino de "factor no disponible"), sin filtrar configuración.
import type { Tenant, User } from "@prisma/client";
import { testConfig } from "../../../test/support/test-env";
import { NotificationPort } from "../notifications/notification.port";
import { MfaService } from "./mfa.service";

class FakeNotifications extends NotificationPort {
  constructor(private readonly smsOn: boolean) {
    super();
  }
  send(): Promise<void> {
    return Promise.resolve();
  }
  deliver(): Promise<boolean> {
    return Promise.resolve(true);
  }
  override isChannelEnabled(channel: "email" | "sms"): boolean {
    return channel === "email" || this.smsOn;
  }
}

function build(smsOn: boolean): MfaService {
  const prisma = {
    userRole: { findMany: () => Promise.resolve([]) },
    role: { findMany: () => Promise.resolve([]) },
    mfaFactor: {
      findMany: () => Promise.resolve([]),
      findFirst: () => Promise.resolve({ id: "f1", type: "sms", enabled: true }),
    },
  };
  const clock = { nowDate: () => new Date("2026-01-01T00:00:00Z") };
  return new MfaService(
    testConfig({}),
    prisma as never,
    clock as never,
    {} as never,
    {} as never,
    {} as never,
    {} as never,
    {} as never,
    new FakeNotifications(smsOn),
    {} as never,
  );
}

const user = { id: "u1", tenantId: "t1" } as unknown as User;
const tenantWith = (mfa: unknown): Tenant => ({ id: "t1", settings: { mfa } }) as unknown as Tenant;

describe("MfaService con el canal SMS apagado", () => {
  it("con sms encendido el factor sms está permitido", async () => {
    const policy = await build(true).policyFor(user, tenantWith({}));
    expect(policy.allowedFactors).toContain("sms");
  });

  it("con sms apagado el factor sms no figura entre los permitidos", async () => {
    const svc = build(false);
    const policy = await svc.policyFor(user, tenantWith({}));
    expect(policy.allowedFactors).toEqual(["totp", "email", "webauthn"]);
    expect(await svc.canEnroll(user, tenantWith({}), "sms")).toBe(false);
    expect(await svc.canEnrollSelf(user, tenantWith({}), "sms")).toBe(false);
    expect(await svc.canEnroll(user, tenantWith({}), "email")).toBe(true);
  });

  it("si la política solo permite sms y está apagado, no queda ningún factor (como un factor no admitido)", async () => {
    const svc = build(false);
    const tenant = tenantWith({ mode: "required", allowedFactors: ["sms"] });
    const policy = await svc.policyFor(user, tenant);
    expect(policy.allowedFactors).toEqual([]);
    expect(await svc.canEnroll(user, tenant, "sms")).toBe(false);
    expect(await svc.requirementFor(user, tenant, 0)).toBe("enroll");
  });

  it("no se envía OTP de login por un factor sms: el factor no se resuelve", async () => {
    const svc = build(false);
    expect(await svc.sendLoginOtp(user, tenantWith({}), "f1")).toBe(false);
  });
});
