// Adapter React del widget. Patrón: componente delgado sobre `CaptchaWidget` — monta el iframe en un
// <div> y lo limpia al desmontar. `react` es dependencia opcional (peer) y vive en un subpath propio
// (`@josepanz/guardian-captcha-widget/react`) para no arrastrarlo a quien usa el web component.
import { useEffect, useRef } from "react";
import { CaptchaWidget, type WidgetOptions } from "./controller";

export interface GuardianCaptchaProps extends Omit<
  WidgetOptions,
  "callback" | "onError" | "onExpired"
> {
  readonly onToken?: (token: string) => void;
  readonly onError?: (code: string) => void;
  readonly onExpired?: () => void;
  readonly className?: string;
}

export function GuardianCaptcha(props: GuardianCaptchaProps) {
  const host = useRef<HTMLDivElement>(null);
  const handlers = useRef(props);
  handlers.current = props;
  const { sitekey, baseUrl, action, locale, theme, primary, radius, refreshBeforeSeconds } = props;

  useEffect(() => {
    const container = host.current;
    if (container === null) return undefined;
    const widget = new CaptchaWidget(container, {
      sitekey,
      baseUrl,
      ...(action === undefined ? {} : { action }),
      ...(locale === undefined ? {} : { locale }),
      ...(theme === undefined ? {} : { theme }),
      ...(primary === undefined ? {} : { primary }),
      ...(radius === undefined ? {} : { radius }),
      ...(refreshBeforeSeconds === undefined ? {} : { refreshBeforeSeconds }),
      callback: (token) => {
        handlers.current.onToken?.(token);
      },
      onError: (code) => {
        handlers.current.onError?.(code);
      },
      onExpired: () => {
        handlers.current.onExpired?.();
      },
    });
    return () => {
      widget.remove();
    };
  }, [sitekey, baseUrl, action, locale, theme, primary, radius, refreshBeforeSeconds]);

  return (
    <div ref={host} {...(props.className === undefined ? {} : { className: props.className })} />
  );
}
