import { normalizePhone, maskRecipient } from "./recipient";
import { renderTemplate, resolveLocale, LOCALES, type Locale } from "./templates";

describe("plantillas i18n y destinatarios", () => {
  it("rinde es y en con variables y cae al idioma por defecto si es desconocido", () => {
    const es = renderTemplate("otp", resolveLocale("es-AR", "en"), {
      code: "123456",
      minutes: "5",
    });
    expect(es.text).toContain("123456");
    expect(es.subject).toBe("Tu código de verificación");
    const en = renderTemplate("otp", resolveLocale("en-US", "es"), {
      code: "123456",
      minutes: "5",
    });
    expect(en.subject).toBe("Your verification code");
    const pt = renderTemplate("otp", resolveLocale("pt-BR", "es"), {
      code: "123456",
      minutes: "5",
    });
    expect(pt.subject).toBe("Seu código de verificação");
    expect(pt.text).toContain("123456");
    expect(resolveLocale("fr", "es")).toBe("es");
    expect(resolveLocale(undefined, "en")).toBe("en");
  });

  it("existen las plantillas de alerta de login y cambio de factor en todos los idiomas", () => {
    expect(LOCALES).toEqual(["es", "en", "pt"]);
    for (const locale of LOCALES) {
      expect(renderTemplate("login-alert", locale, { client: "App" }).text).toContain("App");
      expect(renderTemplate("factor-changed", locale, { factor: "totp" }).text).toContain("totp");
    }
  });

  it("paridad: todas las plantillas existen en cada idioma, sin vacíos y con las mismas variables", () => {
    const names = [
      "email-verification",
      "password-reset",
      "account-exists",
      "password-changed",
      "otp",
      "login-alert",
      "factor-changed",
    ] as const;
    const vars = {
      link: "[link]",
      code: "[code]",
      minutes: "[minutes]",
      client: "[client]",
      factor: "[factor]",
    };
    const used = (t: string): string[] => Object.values(vars).filter((v) => t.includes(v));
    for (const name of names) {
      const base = used(renderTemplate(name, "es", vars).text);
      for (const locale of LOCALES as readonly Locale[]) {
        const r = renderTemplate(name, locale, vars);
        expect(r.subject.trim()).not.toBe("");
        expect(r.text.trim()).not.toBe("");
        expect(r.text).not.toContain("{{");
        expect(used(r.text)).toEqual(base);
      }
    }
  });

  it("normaliza teléfonos con el prefijo por defecto de la config", () => {
    expect(normalizePhone("+1 (555) 010-0100", undefined)).toBe("+15550100100");
    expect(normalizePhone("0015550100100", undefined)).toBe("+15550100100");
    expect(normalizePhone("0555010010", "+99")).toBe("+99555010010");
    expect(normalizePhone("555010010", undefined)).toBeUndefined();
    expect(normalizePhone("+0123", undefined)).toBeUndefined();
  });

  it("enmascara email y teléfono", () => {
    expect(maskRecipient("ana@example.com")).toBe("a***@example.com");
    expect(maskRecipient("+15550100100")).toBe("**********00");
  });
});
