// Failover con circuit breaker: el primer proveedor cae y entra el segundo; el breaker abre
// (y se salta al proveedor sin llamarlo) y vuelve a cerrar tras `resetTimeout` si la prueba sale bien.
import { FailoverSender } from "./failover-sender";
import type { Notification } from "./notification.port";
import type { NotificationProvider, OutboundMessage } from "./provider";

const NOTIFICATION: Notification = {
  channel: "sms",
  to: "+15550100",
  template: "otp",
  tenantSlug: "demo",
  vars: { code: "123456", minutes: "5" },
};

const MESSAGE: OutboundMessage = {
  channel: "sms",
  to: "+15550100",
  subject: "s",
  text: "t",
  notification: NOTIFICATION,
};

const OPTIONS = {
  timeoutMs: 1000,
  errorThresholdPercentage: 50,
  volumeThreshold: 2,
  resetTimeoutMs: 10_000,
};

function provider(
  name: string,
  impl: () => Promise<void>,
): NotificationProvider & {
  readonly calls: () => number;
} {
  let calls = 0;
  return {
    name,
    send: () => {
      calls += 1;
      return impl();
    },
    calls: () => calls,
  };
}

describe("FailoverSender", () => {
  let sender: FailoverSender | undefined;
  afterEach(() => {
    sender?.shutdown();
    sender = undefined;
    jest.useRealTimers();
  });

  it("el primer proveedor cae y entra el segundo; el intento fallido queda registrado", async () => {
    const first = provider("twilio", () => Promise.reject(new Error("secreto-del-proveedor")));
    const second = provider("infobip", () => Promise.resolve());
    sender = new FailoverSender([first, second], OPTIONS);
    const result = await sender.send(MESSAGE);
    expect(result.deliveredBy).toBe("infobip");
    expect(result.attempts).toEqual([
      { provider: "twilio", ok: false, errorCode: "PROVIDER_ERROR" },
      { provider: "infobip", ok: true },
    ]);
    expect(JSON.stringify(result)).not.toContain("secreto-del-proveedor");
  });

  it("si todos fallan informa deliveredBy indefinido", async () => {
    const a = provider("a", () => Promise.reject(new Error("x")));
    const b = provider("b", () => Promise.reject(new Error("y")));
    sender = new FailoverSender([a, b], OPTIONS);
    const result = await sender.send(MESSAGE);
    expect(result.deliveredBy).toBeUndefined();
    expect(result.attempts.map((x) => x.ok)).toEqual([false, false]);
  });

  it("el breaker abre tras fallos repetidos (se salta al proveedor) y cierra con la prueba exitosa", async () => {
    jest.useFakeTimers();
    let healthy = false;
    const flaky = provider("twilio", () =>
      healthy ? Promise.resolve() : Promise.reject(new Error("caído")),
    );
    const backup = provider("infobip", () => Promise.resolve());
    sender = new FailoverSender([flaky, backup], OPTIONS);

    await sender.send(MESSAGE);
    await sender.send(MESSAGE);
    expect(sender.stateOf("twilio")).toBe("open");
    const callsWhenOpened = flaky.calls();

    const skipped = await sender.send(MESSAGE);
    expect(flaky.calls()).toBe(callsWhenOpened); // abierto: ni se invoca
    expect(skipped.attempts[0]).toEqual({
      provider: "twilio",
      ok: false,
      errorCode: "BREAKER_OPEN",
    });
    expect(skipped.deliveredBy).toBe("infobip");

    healthy = true;
    await jest.advanceTimersByTimeAsync(OPTIONS.resetTimeoutMs + 1);
    expect(sender.stateOf("twilio")).toBe("halfOpen");
    const probe = await sender.send(MESSAGE);
    expect(probe.deliveredBy).toBe("twilio");
    expect(sender.stateOf("twilio")).toBe("closed");
  });
});
