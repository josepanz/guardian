// Rechaza con 400 las URLs con un NUL (`%00` o el byte 0x00) en la ruta o la query. PostgreSQL no admite
// 0x00 en texto: sin este filtro llegaba a la base y respondía 500 con un error interno. El detalle no se
// refleja. Los cuerpos JSON se cubren en `json-depth.ts`.
import type { NextFunction, Request, Response } from "express";

export function rejectNulMiddleware(req: Request, res: Response, next: NextFunction): void {
  if (/%00/i.test(req.originalUrl) || req.originalUrl.includes("\u0000")) {
    res
      .status(400)
      .type("application/problem+json")
      .json({ type: "about:blank", title: "Solicitud inválida", status: 400 });
    return;
  }
  next();
}
