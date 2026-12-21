import { parseEvents } from "./apple-notifications.service";

describe("parseEvents (notificaciones de Apple)", () => {
  it("acepta texto JSON u objeto con tipo conocido y sub", () => {
    const e = { type: "consent-revoked", sub: "001.abc", event_time: 1 };
    expect(parseEvents(JSON.stringify(e))).toEqual({ type: "consent-revoked", sub: "001.abc" });
    expect(parseEvents(e)).toEqual({ type: "consent-revoked", sub: "001.abc" });
    for (const type of ["email-disabled", "email-enabled", "account-delete"]) {
      expect(parseEvents({ type, sub: "s" })?.type).toBe(type);
    }
  });

  it("rechaza tipos desconocidos, sub vacío o enorme, JSON roto y no objetos", () => {
    expect(parseEvents({ type: "otro", sub: "s" })).toBeUndefined();
    expect(parseEvents({ type: "account-delete", sub: "" })).toBeUndefined();
    expect(parseEvents({ type: "account-delete", sub: "x".repeat(257) })).toBeUndefined();
    expect(parseEvents({ type: "account-delete", sub: 5 })).toBeUndefined();
    expect(parseEvents("{no json")).toBeUndefined();
    expect(parseEvents(null)).toBeUndefined();
    expect(parseEvents(3)).toBeUndefined();
  });
});
