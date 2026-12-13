// Subárbol con su propio `screenId` (p. ej. la sección de passkey dentro de login o el slot del
// captcha). Aplica los overrides `screens.<screenId>` sobre su raíz y la marca con `data-gd-screen`,
// para que el `custom.css` pueda apuntarla. Sin estilos en línea: solo variables por CSSOM.
import { useLayoutEffect, useRef, type ReactNode } from "react";
import { useBranding } from "../branding/BrandingProvider";

export function ScreenScope(props: {
  readonly screen: string;
  readonly as?: "div" | "section";
  readonly className?: string;
  readonly hidden?: boolean;
  readonly label?: string;
  readonly dataCaptchaSlot?: string;
  readonly children: ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const { applyTo } = useBranding();
  const { screen } = props;
  useLayoutEffect(() => {
    if (ref.current !== null) applyTo(ref.current, screen);
  }, [applyTo, screen]);
  const common = {
    ref,
    "data-gd-screen": screen,
    ...(props.className === undefined ? {} : { className: props.className }),
    ...(props.hidden === undefined ? {} : { hidden: props.hidden }),
    ...(props.dataCaptchaSlot === undefined ? {} : { "data-captcha-slot": props.dataCaptchaSlot }),
  };
  return props.as === "section" ? (
    <section {...common} {...(props.label === undefined ? {} : { "aria-label": props.label })}>
      {props.children}
    </section>
  ) : (
    <div {...common}>{props.children}</div>
  );
}
