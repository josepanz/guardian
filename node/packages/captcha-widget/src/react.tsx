// Adapter React del widget. Patrón: componente delgado sobre `CaptchaWidget` — monta el iframe en un
// <div> y lo limpia al desmontar. `react` es dependencia opcional (peer) y vive en un subpath propio
// (`@josepanz/guardian-captcha-widget/react`) para no arrastrarlo a quien usa el web component.
// Con `ref` se obtiene la API imperativa (`execute`, `reset`, `getResponse`, `isExpired`,
// `setTheme`); cambiar una opción de UI remonta el widget, salvo `theme`, que usa `setTheme`.
import { forwardRef, useEffect, useImperativeHandle, useRef } from "react";
import { CaptchaWidget, type WidgetOptions } from "./controller";
import type { ThemeMode } from "./theme";

export interface GuardianCaptchaProps extends Omit<
  WidgetOptions,
  "callback" | "onError" | "onExpired" | "onInteractive"
> {
  readonly onToken?: (token: string) => void;
  readonly onError?: (code: string) => void;
  readonly onExpired?: () => void;
  readonly onInteractive?: (needed: boolean) => void;
  readonly className?: string;
}

/** API imperativa expuesta por `ref`. */
export interface GuardianCaptchaHandle {
  execute(): void;
  reset(): void;
  getResponse(): string | undefined;
  isExpired(): boolean;
  setTheme(theme: ThemeMode): void;
}

export const GuardianCaptcha = forwardRef<GuardianCaptchaHandle, GuardianCaptchaProps>(
  function GuardianCaptcha(props, ref) {
    const host = useRef<HTMLDivElement>(null);
    const widgetRef = useRef<CaptchaWidget | undefined>(undefined);
    const handlers = useRef(props);
    handlers.current = props;
    const {
      sitekey,
      baseUrl,
      action,
      cData,
      locale,
      theme,
      primary,
      radius,
      refreshBeforeSeconds,
      mode,
      appearance,
      execution,
      retry,
      retryInterval,
      refreshExpired,
      size,
      providerSize,
      responseFieldName,
    } = props;
    // Pasar de "sin tema" a un tema (o al revés) remonta; entre temas alcanza con `setTheme`.
    const themed = theme !== undefined;

    useImperativeHandle(
      ref,
      () => ({
        execute: () => {
          widgetRef.current?.execute();
        },
        reset: () => {
          widgetRef.current?.reset();
        },
        getResponse: () => widgetRef.current?.getResponse(),
        isExpired: () => widgetRef.current?.isExpired() ?? false,
        setTheme: (next) => {
          widgetRef.current?.setTheme(next);
        },
      }),
      [],
    );

    useEffect(() => {
      const container = host.current;
      if (container === null) return undefined;
      const { theme: initialTheme } = handlers.current;
      const widget = new CaptchaWidget(container, {
        sitekey,
        baseUrl,
        ...(action === undefined ? {} : { action }),
        ...(cData === undefined ? {} : { cData }),
        ...(locale === undefined ? {} : { locale }),
        ...(initialTheme === undefined ? {} : { theme: initialTheme }),
        ...(primary === undefined ? {} : { primary }),
        ...(radius === undefined ? {} : { radius }),
        ...(refreshBeforeSeconds === undefined ? {} : { refreshBeforeSeconds }),
        ...(mode === undefined ? {} : { mode }),
        ...(appearance === undefined ? {} : { appearance }),
        ...(execution === undefined ? {} : { execution }),
        ...(retry === undefined ? {} : { retry }),
        ...(retryInterval === undefined ? {} : { retryInterval }),
        ...(refreshExpired === undefined ? {} : { refreshExpired }),
        ...(size === undefined ? {} : { size }),
        ...(providerSize === undefined ? {} : { providerSize }),
        ...(responseFieldName === undefined ? {} : { responseFieldName }),
        callback: (token) => {
          handlers.current.onToken?.(token);
        },
        onError: (code) => {
          handlers.current.onError?.(code);
        },
        onExpired: () => {
          handlers.current.onExpired?.();
        },
        onInteractive: (needed) => {
          handlers.current.onInteractive?.(needed);
        },
      });
      widgetRef.current = widget;
      return () => {
        widget.remove();
        widgetRef.current = undefined;
      };
    }, [
      sitekey,
      baseUrl,
      action,
      cData,
      locale,
      themed,
      primary,
      radius,
      refreshBeforeSeconds,
      mode,
      appearance,
      execution,
      retry,
      retryInterval,
      refreshExpired,
      size,
      providerSize,
      responseFieldName,
    ]);

    useEffect(() => {
      if (theme !== undefined) widgetRef.current?.setTheme(theme);
    }, [theme]);

    return (
      <div ref={host} {...(props.className === undefined ? {} : { className: props.className })} />
    );
  },
);
