import {
  ADMIN_CONSOLE_SCREENS,
  LOGIN_UI_SCREENS,
  SCREEN_IDS,
  contrastRatio,
  escapeTenantText,
  projectBrandingDoc,
  projectNotificationTexts,
  resolveScreen,
  validateBranding,
  type BrandingDoc,
} from "./branding-schema";
import { applyTenantTexts } from "../notifications/templates";

const CTX = { fontOrigins: ["https://fonts.example.com"] };
const LIGHT = {
  primary: "#1d4ed8",
  accent: "#0f766e",
  bg: "#ffffff",
  surface: "#f3f4f6",
  text: "#111827",
  muted: "#4b5563",
  danger: "#b91c1c",
};
const DARK = { ...LIGHT, bg: "#0b1220", surface: "#111a2e", text: "#f9fafb" };
const reasons = (input: unknown, ctx = CTX): readonly string[] =>
  validateBranding(input, ctx).reasons;

describe("contraste WCAG", () => {
  it("negro sobre blanco es 21:1 y mismo color es 1:1", () => {
    expect(contrastRatio("#000000", "#ffffff")).toBeCloseTo(21, 5);
    expect(contrastRatio("#777777", "#777777")).toBeCloseTo(1, 5);
  });
  it("#767676 sobre blanco es el límite AA (4.54)", () => {
    expect(contrastRatio("#767676", "#ffffff")).toBeGreaterThan(4.5);
    expect(contrastRatio("#777777", "#ffffff")).toBeLessThan(4.5);
  });
});

describe("validateBranding", () => {
  it("acepta un documento completo", () => {
    const v = validateBranding(
      {
        logoUrl: "https://cdn.example.com/l.svg",
        faviconUrl: "https://cdn.example.com/f.ico",
        palette: { light: LIGHT, dark: DARK },
        colorScheme: "auto",
        radius: 24,
        fontFamily: "Inter, Helvetica Neue, sans-serif",
        fontCssUrl: "https://fonts.example.com/css?family=Inter",
        spacing: 1.25,
        shadow: "sm",
        buttonStyle: "outline",
        logoPosition: "left",
        texts: { es: { loginTitle: "Hola" } },
        screens: { login: { radius: 0, palette: { light: LIGHT } } },
        notificationTexts: { es: { emailSubject: "Asunto", smsPrefix: "[Acme]" } },
      },
      CTX,
    );
    expect(v.reasons).toEqual([]);
    expect(v.doc.palette?.light?.bg).toBe("#ffffff");
  });

  it("contraste AA: 422-reasons para texto sobre fondo y superficie, en claro, oscuro y por pantalla", () => {
    const low = { ...LIGHT, text: "#9ca3af" }; // gris claro sobre blanco
    expect(reasons({ palette: { light: low } })).toEqual(
      expect.arrayContaining([
        "CONTRAST:text-on-bg:palette.light",
        "CONTRAST:text-on-surface:palette.light",
      ]),
    );
    expect(reasons({ palette: { dark: { ...DARK, text: "#111827" } } })).toContain(
      "CONTRAST:text-on-bg:palette.dark",
    );
    expect(reasons({ screens: { login: { palette: { light: low } } } })).toContain(
      "CONTRAST:text-on-bg:screens.login.palette.light",
    );
    expect(
      reasons({ palette: { light: { ...LIGHT, text: "#767676", surface: "#f3f4f6" } } }),
    ).toContain("CONTRAST:text-on-surface:palette.light");
  });

  it("paleta incompleta o con colores que no son #RRGGBB (inyección de CSS)", () => {
    expect(reasons({ palette: { light: { primary: "#000000" } } })).toContain(
      "PALETTE_INCOMPLETE:palette.light.bg",
    );
    expect(
      reasons({ palette: { light: { ...LIGHT, primary: "red; background:url(x)" } } }),
    ).toContain("COLOR_INVALID:palette.light.primary");
    expect(reasons({ primaryColor: "#fff" })).toContain("COLOR_INVALID:primaryColor");
    expect(reasons({ palette: { sepia: LIGHT } })).toContain("UNKNOWN_FIELD:palette.sepia");
  });

  it("URLs solo https y sin credenciales; la fuente solo de orígenes permitidos", () => {
    expect(reasons({ logoUrl: "http://cdn.example.com/l.png" })).toContain("URL_INVALID:logoUrl");
    expect(reasons({ logoUrl: "javascript:alert(1)" })).toContain("URL_INVALID:logoUrl");
    expect(reasons({ faviconUrl: "https://u:p@cdn.example.com/f.ico" })).toContain(
      "URL_INVALID:faviconUrl",
    );
    expect(reasons({ logoUrl: 'https://cdn.example.com/"onerror=x' })).toContain(
      "URL_INVALID:logoUrl",
    );
    expect(reasons({ fontCssUrl: "https://evil.example.org/css" })).toEqual([
      "FONT_ORIGIN_NOT_ALLOWED",
    ]);
    expect(reasons({ fontCssUrl: "https://fonts.example.com.evil.example.org/css" })).toEqual([
      "FONT_ORIGIN_NOT_ALLOWED",
    ]);
    expect(reasons({ fontCssUrl: "http://fonts.example.com/css" })).toEqual([
      "URL_INVALID:fontCssUrl",
    ]);
    expect(reasons({ fontCssUrl: "https://fonts.example.com/css" })).toEqual([]);
    // sin orígenes configurados, ninguna fuente externa (fallo cerrado)
    expect(reasons({ fontCssUrl: "https://fonts.example.com/css" }, { fontOrigins: [] })).toEqual([
      "FONT_ORIGIN_NOT_ALLOWED",
    ]);
  });

  it("rangos y enumerados: radius 0-24, spacing 0.75-1.5, shadow, buttonStyle, logoPosition, colorScheme", () => {
    expect(reasons({ radius: 25 })).toContain("OUT_OF_RANGE:radius");
    expect(reasons({ radius: -1 })).toContain("OUT_OF_RANGE:radius");
    expect(reasons({ radius: 2.5 })).toContain("OUT_OF_RANGE:radius");
    expect(reasons({ spacing: 0.7 })).toContain("OUT_OF_RANGE:spacing");
    expect(reasons({ spacing: 1.6 })).toContain("OUT_OF_RANGE:spacing");
    expect(reasons({ radius: 0, spacing: 0.75 })).toEqual([]);
    expect(reasons({ shadow: "lg" })).toContain("INVALID_VALUE:shadow");
    expect(reasons({ buttonStyle: "ghost" })).toContain("INVALID_VALUE:buttonStyle");
    expect(reasons({ logoPosition: "right" })).toContain("INVALID_VALUE:logoPosition");
    expect(reasons({ colorScheme: "sepia" })).toContain("INVALID_VALUE:colorScheme");
  });

  it("fontFamily con caracteres seguros: sin comillas, punto y coma, paréntesis ni url()", () => {
    for (const f of ["a;b", "x} body{", "url(https://x)", 'Inter"', "Inter\nx", "a".repeat(121)]) {
      expect(reasons({ fontFamily: f })).toContain("INVALID_VALUE:fontFamily");
    }
  });

  it("textos: lenguajes de 2 letras, claves conocidas, largo y sin control; notificación con límites propios", () => {
    expect(reasons({ texts: { "es-AR": { loginTitle: "x" } } })).toContain(
      "TEXTS_INVALID:texts.es-AR",
    );
    expect(reasons({ texts: { es: { desconocida: "x" } } })).toContain(
      "UNKNOWN_FIELD:texts.es.desconocida",
    );
    expect(reasons({ texts: { es: { loginTitle: "x".repeat(201) } } })).toContain(
      "TEXT_INVALID:texts.es.loginTitle",
    );
    expect(reasons({ texts: { es: { loginTitle: "a\nb" } } })).toContain(
      "TEXT_INVALID:texts.es.loginTitle",
    );
    expect(reasons({ notificationTexts: { es: { emailSubject: "x".repeat(121) } } })).toContain(
      "TEXT_INVALID:notificationTexts.es.emailSubject",
    );
    expect(reasons({ notificationTexts: { es: { smsPrefix: "x".repeat(31) } } })).toContain(
      "TEXT_INVALID:notificationTexts.es.smsPrefix",
    );
    expect(
      reasons({ notificationTexts: { es: { emailSubject: "Hola\r\nBcc: x@y.z" } } }),
    ).toContain("TEXT_INVALID:notificationTexts.es.emailSubject");
  });

  it("el catálogo de pantallas es cerrado: un id desconocido o una clave no permitida se rechazan", () => {
    expect(reasons({ screens: { inventada: { radius: 1 } } })).toContain(
      "UNKNOWN_SCREEN:inventada",
    );
    expect(
      reasons({ screens: { login: { fontCssUrl: "https://fonts.example.com/css" } } }),
    ).toContain("UNKNOWN_FIELD:screens.login.fontCssUrl");
    expect(reasons({ screens: { login: { radius: 99 } } })).toContain(
      "OUT_OF_RANGE:screens.login.radius",
    );
    expect(reasons({ desconocido: 1 })).toContain("UNKNOWN_FIELD:desconocido");
    expect(reasons("texto")).toEqual(["BRANDING_INVALID"]);
    expect(LOGIN_UI_SCREENS).toEqual([
      "login",
      "mfa",
      "passkey",
      "recovery",
      "consent",
      "account",
      "error",
      "logout",
      "device",
      "terms",
    ]);
    expect(SCREEN_IDS).toEqual(
      expect.arrayContaining([...ADMIN_CONSOLE_SCREENS, "captcha-widget", "email", "sms"]),
    );
    expect(new Set(SCREEN_IDS).size).toBe(SCREEN_IDS.length);
  });
});

describe("overrides por pantalla y proyección", () => {
  const doc: BrandingDoc = {
    radius: 8,
    shadow: "md",
    logoPosition: "top",
    palette: { light: LIGHT, dark: DARK },
    texts: { es: { loginTitle: "Global", footer: "Pie" } },
    screens: {
      login: {
        radius: 0,
        texts: { es: { loginTitle: "Entrar" } },
        palette: { light: { ...LIGHT, primary: "#000000" } },
      },
    },
  };

  it("la pantalla pisa el global campo a campo y lo no declarado queda del global", () => {
    const r = resolveScreen(doc, "login");
    expect(r.radius).toBe(0);
    expect(r.shadow).toBe("md");
    expect(r.texts).toEqual({ es: { loginTitle: "Entrar", footer: "Pie" } });
    expect(r.palette?.light?.primary).toBe("#000000");
    expect(r.palette?.dark?.primary).toBe(DARK.primary); // el esquema oscuro no se pierde
    // otra pantalla: solo el global
    expect(resolveScreen(doc, "mfa").radius).toBe(8);
    expect(resolveScreen(doc, "mfa").texts).toEqual(doc.texts);
  });

  it("la proyección pública descarta lo inválido por clave sin tumbar lo bueno ni rechazar la lectura", () => {
    const out = projectBrandingDoc(
      {
        radius: 99, // inválido
        shadow: "sm",
        fontCssUrl: "https://evil.example.org/css", // origen no permitido ahora
        logoUrl: "http://x.example.com/l.png",
        screens: { login: { radius: 1 }, inventada: { radius: 2 }, mfa: { radius: 999 } },
        basura: true,
      },
      CTX,
    );
    expect(out).toEqual({ shadow: "sm", screens: { login: { radius: 1 } } });
  });

  it("textos de notificación: solo los del idioma pedido, revalidados", () => {
    const stored = {
      notificationTexts: { es: { emailSubject: "Hola", otra: "x" }, en: { smsPrefix: "[A]" } },
    };
    expect(projectNotificationTexts(stored, "es")).toEqual({ emailSubject: "Hola" });
    expect(projectNotificationTexts(stored, "fr")).toBeUndefined();
    expect(projectNotificationTexts(null, "es")).toBeUndefined();
  });
});

describe("escape de los textos del tenant en las notificaciones", () => {
  const base = { subject: "Tu código", text: "Tu código es 123456." };

  it("escapa HTML y quita caracteres de control (sin saltos de línea en el asunto)", () => {
    expect(escapeTenantText(`<script>alert("x")</script> & 'y'`)).toBe(
      "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#39;y&#39;",
    );
    expect(escapeTenantText("a\r\nBcc: x@y.z")).not.toMatch(/[\r\n]/);
  });

  it("email: asunto, encabezado y pie escapados alrededor de un cuerpo que arma el servidor", () => {
    const out = applyTenantTexts(base, "email", {
      emailSubject: "<b>Acme</b>",
      emailHeader: "Hola <img src=x onerror=1>",
      emailFooter: "Pie & más",
    });
    expect(out.subject).toBe("&lt;b&gt;Acme&lt;/b&gt;");
    expect(out.text).toBe(
      "Hola &lt;img src=x onerror=1&gt;\n\nTu código es 123456.\n\nPie &amp; más",
    );
  });

  it("el tenant no puede inyectar variables: {{code}} y {{link}} quedan como texto", () => {
    const out = applyTenantTexts(base, "email", { emailHeader: "{{code}} {{link}}" });
    expect(out.text).toContain("{{code}} {{link}}");
    expect(out.text).not.toContain("123456\n\n123456");
  });

  it("sms: prefijo escapado; sin textos devuelve la plantilla tal cual", () => {
    expect(applyTenantTexts(base, "sms", { smsPrefix: "[<Acme>]" }).text).toBe(
      "[&lt;Acme&gt;] Tu código es 123456.",
    );
    expect(applyTenantTexts(base, "sms", undefined)).toBe(base);
    expect(applyTenantTexts(base, "email", {})).toEqual(base);
  });
});
