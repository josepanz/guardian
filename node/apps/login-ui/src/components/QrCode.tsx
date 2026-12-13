// Código QR como SVG con elementos de React (sin HTML inyectado, sin estilos en línea: compatible
// con la CSP estricta). La matriz la calcula la librería `qrcode`; acá solo se dibuja, un único
// `<path>` con un cuadrado por módulo oscuro, sobre fondo blanco con la zona de silencio.
import { useMemo } from "react";
import { create } from "qrcode";

const QUIET_ZONE = 4;

export function QrCode(props: { readonly value: string; readonly label: string }) {
  const { size, path } = useMemo(() => {
    const { modules } = create(props.value, { errorCorrectionLevel: "M" });
    let d = "";
    for (let y = 0; y < modules.size; y += 1) {
      for (let x = 0; x < modules.size; x += 1) {
        if (modules.get(x, y)) d += `M${String(x)} ${String(y)}h1v1h-1z`;
      }
    }
    return { size: modules.size, path: d };
  }, [props.value]);
  const full = size + QUIET_ZONE * 2;
  return (
    <svg
      className="gd-qr"
      role="img"
      aria-label={props.label}
      viewBox={`${String(-QUIET_ZONE)} ${String(-QUIET_ZONE)} ${String(full)} ${String(full)}`}
      shapeRendering="crispEdges"
    >
      <rect x={-QUIET_ZONE} y={-QUIET_ZONE} width={full} height={full} fill="#ffffff" />
      <path d={path} fill="#000000" />
    </svg>
  );
}
