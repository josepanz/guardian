import {
  EVENT_CATALOG,
  EVENT_TYPES,
  SUBSCRIBABLE,
  definitionOf,
  eventProblems,
  isSubscribable,
  subscribes,
} from "./event-catalog";

describe("catálogo de eventos de webhook", () => {
  it("es cerrado, sin repetidos y con tipos con forma recurso.accion", () => {
    expect(new Set(EVENT_TYPES).size).toBe(EVENT_TYPES.length);
    for (const e of EVENT_CATALOG) {
      expect(e.type).toMatch(/^[a-z]+\.[a-z_]+$/);
      expect(e.version).toBeGreaterThanOrEqual(1);
      expect(e.fields.length).toBeGreaterThan(0);
    }
  });

  it("solo lo que lleva datos personales los declara (correo, nombre y atributos extensibles)", () => {
    const withPii = EVENT_CATALOG.filter((e) => e.pii.length > 0).map((e) => e.type);
    expect(withPii).toEqual(["user.created", "user.updated", "membership.changed"]);
    expect(definitionOf("user.created")?.pii).toEqual(["email", "displayName", "attributes"]);
    expect(definitionOf("user.updated")?.pii).toEqual(["attributes"]);
  });

  it("membership.changed existe y se suscribe por familia", () => {
    expect(definitionOf("membership.changed")?.fields).toEqual([
      "userId",
      "change",
      "attributes",
      "at",
    ]);
    expect(SUBSCRIBABLE).toContain("membership.*");
    expect(subscribes(["membership.*"], "membership.changed")).toBe(true);
  });

  it("webhook.test existe como evento pero no se puede suscribir", () => {
    expect(definitionOf("webhook.test")).toBeDefined();
    expect(isSubscribable("webhook.test")).toBe(false);
    expect(SUBSCRIBABLE).toContain("user.*");
  });

  it("valida events[] con razones cerradas", () => {
    expect(eventProblems(["user.created", "user.*"])).toEqual([]);
    expect(eventProblems([])).toEqual(["events"]);
    expect(eventProblems(["client.updated"])).toEqual(["events", "events.unknown"]);
    expect(eventProblems(["user.created", "user.created"])).toEqual(["events", "events.duplicate"]);
    expect(eventProblems(["x.*"])).toContain("events.unknown");
  });

  it("subscribes: exacto o comodín de familia; lo guardado fuera de catálogo se ignora", () => {
    expect(subscribes(["user.created"], "user.created")).toBe(true);
    expect(subscribes(["user.created"], "user.deleted")).toBe(false);
    expect(subscribes(["user.*"], "user.mfa_enrolled")).toBe(true);
    expect(subscribes(["client.updated", "client.*"], "client.updated")).toBe(false);
    expect(subscribes(["user.*"], "webhook.test")).toBe(false);
  });
});
