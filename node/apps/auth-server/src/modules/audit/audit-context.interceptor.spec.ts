import type { CallHandler, ExecutionContext } from "@nestjs/common";
import { lastValueFrom, of } from "rxjs";
import { PRINCIPAL_KEY } from "../../common/auth/principal";
import { currentAuditContext } from "../../core/prisma/audit-context";
import { AuditContextInterceptor } from "./audit-context.interceptor";

function ctxOf(req: Record<string, unknown>): ExecutionContext {
  return {
    getType: () => "http",
    switchToHttp: () => ({ getRequest: () => req }),
  } as unknown as ExecutionContext;
}

const principal = { userPublicId: "u1", ip: "203.0.113.5" };
const seen = (): CallHandler => ({ handle: () => of(currentAuditContext()) });

describe("AuditContextInterceptor", () => {
  const interceptor = new AuditContextInterceptor();

  it("abre el contexto con actor, motivo, IP y user agent en una mutación autenticada", async () => {
    const req = {
      method: "PATCH",
      headers: { "x-change-reason": "ticket-9", "user-agent": "curl/8" },
      [PRINCIPAL_KEY]: principal,
    };
    const ctx = await lastValueFrom(interceptor.intercept(ctxOf(req), seen()));
    expect(ctx).toMatchObject({
      actor: "user:u1",
      reason: "ticket-9",
      ip: "203.0.113.5",
      userAgent: "curl/8",
    });
  });

  it("no abre contexto en lecturas, sin principal ni fuera de http", async () => {
    const get = { method: "GET", headers: {}, [PRINCIPAL_KEY]: principal };
    const anon = { method: "POST", headers: {} };
    expect(await lastValueFrom(interceptor.intercept(ctxOf(get), seen()))).toBeUndefined();
    expect(await lastValueFrom(interceptor.intercept(ctxOf(anon), seen()))).toBeUndefined();
    const rpc = { getType: () => "rpc" } as unknown as ExecutionContext;
    expect(await lastValueFrom(interceptor.intercept(rpc, seen()))).toBeUndefined();
  });
});
