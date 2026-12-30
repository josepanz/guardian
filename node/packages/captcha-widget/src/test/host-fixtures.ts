// Utilidades de los tests de `providerRender: "host"`: widget real en jsdom, mensajes con origen y
// fuente elegidos, y un Turnstile falso ya cargado en la ventana.
import { vi, type Mock } from "vitest";
import { CaptchaWidget, type WidgetOptions } from "../controller";

const BASE = "https://captcha.example.com";
const TURNSTILE = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";

const request = {
  type: "guardian-captcha:provider-render",
  id: "w-1",
  provider: "turnstile",
  siteKey: "sk",
  scriptUrl: TURNSTILE,
  action: "a",
  cdata: "cid",
} as const;

interface ProviderOptions extends Record<string, unknown> {
  callback: (token: string) => void;
  "error-callback": () => void;
  "expired-callback": () => void;
}

interface FakeTurnstile {
  readonly render: Mock;
  readonly remove: Mock;
  readonly options: () => ProviderOptions;
}

function fakeTurnstile(): FakeTurnstile {
  let last: ProviderOptions | undefined;
  const render = vi.fn((_node: HTMLElement, options: ProviderOptions) => {
    last = options;
    return "p-1";
  });
  const remove = vi.fn();
  (window as unknown as Record<string, unknown>).turnstile = { render, remove };
  return {
    render,
    remove,
    options: (): ProviderOptions => {
      if (last === undefined) throw new Error("sin render");
      return last;
    },
  };
}

interface HostSetup {
  readonly widget: CaptchaWidget;
  readonly iframe: HTMLIFrameElement;
  readonly sent: [unknown, unknown][];
  readonly fromFrame: (data: unknown, origin?: string, source?: unknown) => void;
}

function setup(extra: Partial<WidgetOptions> = {}): HostSetup {
  const box = document.createElement("div");
  document.body.append(box);
  const widget = new CaptchaWidget(box, { sitekey: "s", baseUrl: BASE, ...extra });
  const iframe = box.querySelector("iframe");
  if (iframe === null || iframe.contentWindow === null) throw new Error("sin iframe");
  const sent: [unknown, unknown][] = [];
  vi.spyOn(iframe.contentWindow, "postMessage").mockImplementation(((m: unknown, o: unknown) => {
    sent.push([m, o]);
  }) as typeof window.postMessage);
  const fromFrame = (
    data: unknown,
    origin = BASE,
    source: unknown = iframe.contentWindow,
  ): void => {
    window.dispatchEvent(
      new MessageEvent("message", { data, origin, source: source as MessageEventSource }),
    );
  };
  return { widget, iframe, sent, fromFrame };
}

export function resetDom(): void {
  document.body.replaceChildren();
  document.head.replaceChildren();
  Reflect.deleteProperty(window, "turnstile");
  Reflect.deleteProperty(window, "hcaptcha");
}

export const hostFixture = { BASE, TURNSTILE, request, fakeTurnstile, setup };
