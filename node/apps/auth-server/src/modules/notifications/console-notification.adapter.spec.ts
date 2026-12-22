// Adaptador console: fuera de producción escribe destinatario enmascarado y contenido (código/enlace);
// con la config de producción jamás escribe el contenido.
import { Logger } from "@nestjs/common";
import type { AppConfig } from "../../core/config";
import { ConsoleNotificationAdapter } from "./console-notification.adapter";
import type { OutboundMessage } from "./provider";

const message: OutboundMessage = {
  channel: "email",
  to: "ana@example.com",
  subject: "Tu código",
  text: "Tu código de verificación es 123456 y el enlace https://id.example.com/reset?t=abc",
  notification: {
    channel: "email",
    to: "ana@example.com",
    template: "email_verification",
    tenantSlug: "demo",
    vars: { code: "123456" },
  },
};

describe("ConsoleNotificationAdapter", () => {
  let lines: string[];
  beforeEach(() => {
    lines = [];
    vi.spyOn(Logger.prototype, "log").mockImplementation((m: unknown) => {
      lines.push(String(m));
    });
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("fuera de producción registra destinatario enmascarado y el contenido del mensaje", async () => {
    const adapter = new ConsoleNotificationAdapter({ isProduction: false } as AppConfig);
    await adapter.send(message);
    const out = lines.join("\n");
    expect(out).toContain("to=a***@example.com");
    expect(out).not.toContain("ana@example.com");
    expect(out).toContain("subject: Tu código");
    expect(out).toContain("123456");
    expect(out).toContain("https://id.example.com/reset?t=abc");
    expect(adapter.outbox).toHaveLength(1);
  });

  it("sin config (tests) también registra el contenido", async () => {
    await new ConsoleNotificationAdapter().send(message);
    expect(lines.join("\n")).toContain("123456");
  });

  it("con la config de producción nunca escribe códigos ni enlaces", async () => {
    await new ConsoleNotificationAdapter({ isProduction: true } as AppConfig).send(message);
    const out = lines.join("\n");
    expect(out).toContain("template=email_verification");
    expect(out).not.toContain("123456");
    expect(out).not.toContain("reset?t=");
  });
});
