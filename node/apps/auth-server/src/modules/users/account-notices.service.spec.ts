import { computeNotices, hasLoginNotice } from "./account-notices.service";

const NOW = new Date("2026-03-01T12:00:00.000Z");
const daysAgo = (d: number): Date => new Date(NOW.getTime() - d * 86_400_000);
const named = { displayName: "Ana" };

describe("computeNotices", () => {
  const policy = { maxAgeDays: 90, warningDays: 14 };

  it("avisa solo cuando quedan <= N días (umbral inclusivo) y expone la fecha de vencimiento", () => {
    const at = computeNotices(named, daysAgo(76), policy, NOW); // quedan 14
    expect(at).toMatchObject({ passwordDaysRemaining: 14, passwordExpiryWarning: true });
    expect(at.passwordExpiresAt).toBe(new Date(NOW.getTime() + 14 * 86_400_000).toISOString());
    expect(computeNotices(named, daysAgo(75), policy, NOW)).toMatchObject({
      passwordDaysRemaining: 15,
      passwordExpiryWarning: false,
    });
  });

  it("redondea hacia arriba y no baja de cero", () => {
    const almost = new Date(NOW.getTime() - (90 * 86_400_000 - 3_600_000)); // queda 1 h
    expect(computeNotices(named, almost, policy, NOW).passwordDaysRemaining).toBe(1);
    expect(computeNotices(named, daysAgo(200), policy, NOW)).toMatchObject({
      passwordDaysRemaining: 0,
      passwordExpiryWarning: true,
    });
  });

  it("con aviso apagado (0) expone los días pero no avisa", () => {
    const n = computeNotices(named, daysAgo(89), { maxAgeDays: 90, warningDays: 0 }, NOW);
    expect(n).toMatchObject({ passwordDaysRemaining: 1, passwordExpiryWarning: false });
    expect(hasLoginNotice(n)).toBe(false);
  });

  it("sin vencimiento de contraseñas (max age 0) no hay nada de contraseña, aunque haya umbral", () => {
    const n = computeNotices(named, daysAgo(900), { maxAgeDays: 0, warningDays: 14 }, NOW);
    expect(n).toEqual({ passwordExpiryWarning: false, missingName: false });
  });

  it("sin contraseña local (federada o LDAP) no aplica", () => {
    expect(computeNotices(named, null, policy, NOW)).toEqual({
      passwordExpiryWarning: false,
      missingName: false,
    });
  });

  it("detecta el nombre faltante (nulo, vacío o en blanco)", () => {
    for (const displayName of [null, "", "   "]) {
      const n = computeNotices({ displayName }, null, policy, NOW);
      expect(n.missingName).toBe(true);
      expect(hasLoginNotice(n)).toBe(true);
    }
    expect(hasLoginNotice(computeNotices(named, daysAgo(1), policy, NOW))).toBe(false);
  });
});
