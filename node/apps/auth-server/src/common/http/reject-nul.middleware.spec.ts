import type { NextFunction, Request, Response } from "express";
import { describe, expect, it, vi } from "vitest";
import { rejectNulMiddleware } from "./reject-nul.middleware";

function run(url: string): { status: number | undefined; next: boolean } {
  let status: number | undefined;
  const res = {
    status(s: number) {
      status = s;
      return res;
    },
    type: () => res,
    json: () => res,
  } as unknown as Response;
  const next = vi.fn() as unknown as NextFunction;
  rejectNulMiddleware({ originalUrl: url } as unknown as Request, res, next);
  return { status, next: (next as unknown as ReturnType<typeof vi.fn>).mock.calls.length > 0 };
}

describe("rejectNulMiddleware", () => {
  it("responde 400 si la ruta o la query traen un NUL", () => {
    for (const url of [
      "/v1/admin/tenants/x/users/%00",
      "/v1/me?a=%00",
      "/x?q=%2500%00",
      "/v1/a\u0000b",
    ]) {
      expect(run(url)).toEqual({ status: 400, next: false });
    }
  });
  it("deja pasar el resto (incluido %2500, que es el texto «%00» ya codificado)", () => {
    for (const url of ["/v1/me", "/v1/users?search=ana%20perez", "/x?q=%2500"]) {
      expect(run(url)).toEqual({ status: undefined, next: true });
    }
  });
});
