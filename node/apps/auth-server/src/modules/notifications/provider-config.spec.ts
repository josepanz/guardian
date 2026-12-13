import { KeyRingService } from "../../core/crypto/key-ring.service";
import { FakeClock } from "../../../test/support/harness";
import { testConfig } from "../../../test/support/test-env";
import { SECRET_MAX_BYTES, buildProvider, validateProvider } from "./provider-config";
import { ProviderSecretService } from "./provider-secret.service";

describe("validación de proveedores de notificación", () => {
  it("acepta la configuración mínima de cada tipo", () => {
    expect(
      validateProvider(
        "twilio",
        { accountSid: "AC123", from: "+15550100" },
        { authToken: "t" },
        false,
      ).reasons,
    ).toEqual([]);
    expect(
      validateProvider("infobip", { baseUrl: "https://api.example.com" }, { apiKey: "k" }, false)
        .reasons,
    ).toEqual([]);
    expect(validateProvider("aws-sns", { region: "us-east-1" }, undefined, false).reasons).toEqual(
      [],
    );
    expect(
      validateProvider(
        "ses",
        { region: "eu-west-1", from: "no-reply@example.com" },
        undefined,
        false,
      ).reasons,
    ).toEqual([]);
    expect(
      validateProvider("sendgrid", { from: "no-reply@example.com" }, { apiKey: "k" }, false)
        .reasons,
    ).toEqual([]);
    expect(
      validateProvider(
        "smtp",
        { host: "smtp.example.com", port: 587, secure: false, from: "a@example.com" },
        undefined,
        false,
      ).reasons,
    ).toEqual([]);
  });

  it("razones cerradas: requeridos, inválidos y claves desconocidas, sin eco del valor", () => {
    const r = validateProvider(
      "twilio",
      { accountSid: "no válido!!", from: "+1", extra: "x", otra: 1 },
      { authToken: "t", sorpresa: "y" },
      false,
    ).reasons;
    expect(r).toEqual(
      expect.arrayContaining([
        "SETTING_INVALID:accountSid",
        "UNKNOWN_SETTING:extra",
        "UNKNOWN_SETTING:otra",
        "UNKNOWN_SECRET_FIELD:sorpresa",
      ]),
    );
    expect(JSON.stringify(r)).not.toContain("no válido");
    expect(validateProvider("twilio", {}, {}, false).reasons).toEqual(
      expect.arrayContaining([
        "SETTING_REQUIRED:accountSid",
        "SETTING_REQUIRED:from",
        "SECRET_REQUIRED:authToken",
      ]),
    );
  });

  it("baseUrl solo https; email sin caracteres de cabecera; hosts y regiones acotados", () => {
    const base = { accountSid: "AC1", from: "x" };
    expect(
      validateProvider("infobip", { baseUrl: "http://a.example.com" }, { apiKey: "k" }, false)
        .reasons,
    ).toEqual(["SETTING_INVALID:baseUrl"]);
    for (const from of ["a@example.com\r\nBcc: x@y.z", "Nombre <a@example.com>", "a@b@c"]) {
      expect(
        validateProvider("ses", { region: "us-east-1", from }, undefined, false).reasons,
      ).toEqual(["SETTING_INVALID:from"]);
    }
    expect(
      validateProvider("smtp", { host: "bad host", from: "a@example.com" }, undefined, false)
        .reasons,
    ).toEqual(["SETTING_INVALID:host"]);
    expect(validateProvider("aws-sns", { region: "mars" }, undefined, false).reasons).toEqual([
      "SETTING_INVALID:region",
    ]);
    expect(base.from).toBe("x");
  });

  it("un tipo sin secreto rechaza uno enviado; smtp con usuario exige contraseña", () => {
    expect(
      validateProvider("ses", { region: "us-east-1", from: "a@example.com" }, { k: "v" }, false)
        .reasons,
    ).toEqual(["SECRET_INVALID"]);
    const smtp = { host: "smtp.example.com", user: "u", from: "a@example.com" };
    expect(validateProvider("smtp", smtp, undefined, false).reasons).toEqual([
      "SECRET_REQUIRED:password",
    ]);
    expect(validateProvider("smtp", smtp, { password: "p" }, false).reasons).toEqual([]);
    // un PATCH sin secreto nuevo conserva el guardado
    expect(validateProvider("smtp", smtp, undefined, true).reasons).toEqual([]);
  });

  it("acota el tamaño del secreto al máximo del bloque GKB-1", () => {
    const big = { apiKey: "a".repeat(512) };
    expect(validateProvider("sendgrid", { from: "a@example.com" }, big, false).reasons).toEqual([]);
    expect(SECRET_MAX_BYTES).toBeLessThan(1024);
    const r = validateProvider(
      "sendgrid",
      { from: "a@example.com" },
      { apiKey: "a".repeat(513) },
      false,
    );
    expect(r.reasons).toContain("SECRET_INVALID:apiKey");
  });

  it("buildProvider rechaza una fila inconsistente y nombra al proveedor con el de la fila", () => {
    expect(buildProvider("sms-principal", "twilio", { accountSid: "AC1" }, {})).toBeUndefined();
    const p = buildProvider(
      "sms-principal",
      "twilio",
      { accountSid: "AC1", from: "+15550100" },
      { authToken: "t" },
    );
    expect(p?.name).toBe("sms-principal");
  });
});

describe("secretos de proveedores (GKB-1)", () => {
  async function setup() {
    const keys = new KeyRingService(testConfig());
    await keys.onModuleInit();
    return new ProviderSecretService(keys, new FakeClock());
  }

  it("ida y vuelta; el bloque no contiene el secreto en claro", async () => {
    const svc = await setup();
    const block = svc.seal("prov1", { authToken: "super-secreto-123" });
    expect(block.startsWith("gkb1.")).toBe(true);
    expect(block).not.toContain("super-secreto");
    expect(Buffer.from(block.split(".")[1] ?? "", "base64url").toString("latin1")).toContain(
      "notification_provider:prov1",
    );
    expect(svc.open("prov1", block)).toEqual({ authToken: "super-secreto-123" });
  });

  it("un bloque de otro proveedor, manipulado o basura no abre (fallo cerrado)", async () => {
    const svc = await setup();
    const block = svc.seal("prov1", { authToken: "x" });
    expect(svc.open("prov2", block)).toBeUndefined();
    const parts = block.split(".");
    expect(
      svc.open(
        "prov1",
        [parts[0], parts[1], parts[2], "A".repeat((parts[3] ?? "").length)].join("."),
      ),
    ).toBeUndefined();
    expect(svc.open("prov1", "no-es-un-bloque")).toBeUndefined();
  });
});
