import { describe, expect, it } from "vitest";
import { parseAttestation, validateAttestation } from "./attestation-config";

const FP =
  "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
const android = { packageName: "com.example.app", certSha256: [FP] };
const ios = { teamId: "ABCDE12345", bundleId: "com.example.app", environment: "production" };

describe("validateAttestation", () => {
  it("normaliza huellas y aplica valores por defecto", () => {
    const r = validateAttestation({ mode: "enforce", android, ios });
    expect(r.problems).toEqual([]);
    expect(r.value).toEqual({
      mode: "enforce",
      android: {
        packageName: "com.example.app",
        certSha256: [FP.replaceAll(":", "").toLowerCase()],
        requireDeviceIntegrity: "device",
        requirePlayRecognized: true,
      },
      ios,
    });
  });

  it("off no exige plataforma; shadow y enforce sí", () => {
    expect(validateAttestation({ mode: "off" }).problems).toEqual([]);
    expect(validateAttestation({ mode: "shadow" }).problems).toContain("attestation.platform");
    expect(validateAttestation({ mode: "enforce" }).problems).toContain("attestation.platform");
  });

  it.each([
    [{ mode: "loud", android }, "attestation.mode"],
    [{ mode: "enforce", android, extra: 1 }, "attestation.unknownKey"],
    [{ mode: "enforce", android: { ...android, extra: 1 } }, "attestation.android.unknownKey"],
    [
      { mode: "enforce", android: { ...android, packageName: "sin-puntos" } },
      "attestation.android.packageName",
    ],
    [
      { mode: "enforce", android: { ...android, certSha256: [] } },
      "attestation.android.certSha256",
    ],
    [
      { mode: "enforce", android: { ...android, certSha256: ["abcd"] } },
      "attestation.android.certSha256",
    ],
    [
      { mode: "enforce", android: { ...android, requireDeviceIntegrity: "ultra" } },
      "attestation.android.requireDeviceIntegrity",
    ],
    [
      { mode: "enforce", android: { ...android, requirePlayRecognized: "si" } },
      "attestation.android.requirePlayRecognized",
    ],
    [{ mode: "enforce", ios: { ...ios, teamId: "corto" } }, "attestation.ios"],
    [{ mode: "enforce", ios: { ...ios, environment: "prod" } }, "attestation.ios"],
    [{ mode: "enforce", ios: { ...ios, extra: 1 } }, "attestation.ios.unknownKey"],
  ])("rechaza %j", (doc, problem) => {
    const r = validateAttestation(doc);
    expect(r.problems).toContain(problem);
    expect(r.value).toBeUndefined();
  });

  it("no es un objeto", () => {
    expect(validateAttestation("x").problems).toEqual(["attestation"]);
    expect(validateAttestation([]).problems).toEqual(["attestation"]);
  });
});

describe("parseAttestation (lectura de la base)", () => {
  it("off, ausente o roto: sin atestación", () => {
    expect(parseAttestation(null)).toBeUndefined();
    expect(parseAttestation({ mode: "off", android })).toBeUndefined();
    expect(parseAttestation({ mode: "enforce" })).toBeUndefined();
    expect(parseAttestation({ mode: "enforce", android: { packageName: 7 } })).toBeUndefined();
  });

  it("descarta la plataforma inválida y conserva la buena", () => {
    const cfg = parseAttestation({ mode: "enforce", android: { packageName: "x" }, ios });
    expect(cfg?.android).toBeUndefined();
    expect(cfg?.ios?.teamId).toBe("ABCDE12345");
  });
});
