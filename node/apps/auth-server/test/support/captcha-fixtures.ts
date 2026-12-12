// Fixtures del captcha (e2e, sin base): alta de un sitio por la API de administración y un
// "cliente" que recorre issue -> solve -> redeem por HTTP, resolviendo el pow como lo haría el widget.
import { verifyPow } from "@josepanz/guardian-core";
import request from "supertest";
import type { TestApp } from "./app";
import { api, seedAdminTenant, tokenFor, type AdminTenant } from "./admin-fixtures";
import { bodyOf, type JsonObject } from "./http";

export interface SiteSeed {
  readonly world: AdminTenant;
  readonly siteId: string;
  readonly siteKey: string;
  readonly secret: string;
  readonly admin: ReturnType<typeof api>;
  readonly basePath: string;
}

export async function seedSite(
  t: TestApp,
  slug: string,
  body: Record<string, unknown> = {},
): Promise<SiteSeed> {
  const world = await seedAdminTenant(t, slug);
  const admin = api(t, await tokenFor(t, world.admin, world.tenant));
  const basePath = `/v1/admin/tenants/${world.tenant.publicId}/captcha-sites`;
  const res = await admin
    .post(basePath, {
      name: "principal",
      allowedHosts: ["app.example.org", "*.example.net"],
      ...body,
    })
    .expect(201);
  const b = bodyOf(res);
  return {
    world,
    siteId: String(b.id),
    siteKey: String(b.siteKey),
    secret: String(b.secret),
    admin,
    basePath,
  };
}

export function solvePowNonce(seed: string, bits: number): string {
  for (let n = 0; ; n++) if (verifyPow(seed, String(n), bits)) return String(n);
}

export interface PowParams {
  readonly seed: string;
  readonly bits: number;
}

export const powParams = (issued: JsonObject): PowParams => issued.params as PowParams;

const post = (t: TestApp, path: string, body: JsonObject, ip?: string): request.Test => {
  const req = request(t.app.getHttpServer()).post(path);
  return (ip === undefined ? req : req.set("X-Forwarded-For", ip)).send(body);
};

export const issue = (
  t: TestApp,
  siteKey: string,
  extra: JsonObject = {},
  ip?: string,
): request.Test =>
  post(t, "/captcha/v1/issue", { sitekey: siteKey, host: "app.example.org", ...extra }, ip);

export const solve = (
  t: TestApp,
  siteKey: string,
  challenge: string,
  answer: unknown,
  extra: JsonObject = {},
  ip?: string,
): request.Test =>
  post(t, "/captcha/v1/solve", { sitekey: siteKey, challenge, answer, ...extra }, ip);

export const redeemTicket = (
  t: TestApp,
  siteKey: string,
  ticket: string,
  ip?: string,
): request.Test => post(t, "/captcha/v1/redeem", { sitekey: siteKey, ticket }, ip);

export const siteverify = (t: TestApp, form: Record<string, string>): request.Test =>
  request(t.app.getHttpServer()).post("/captcha/v1/siteverify").type("form").send(form);

/** Resuelve un desafío `pow` ya emitido y devuelve la respuesta de `solve`. */
export async function solveIssuedPow(
  t: TestApp,
  siteKey: string,
  issued: JsonObject,
  ip?: string,
): Promise<JsonObject> {
  const p = powParams(issued);
  const nonce = solvePowNonce(p.seed, p.bits);
  return bodyOf(await solve(t, siteKey, String(issued.challenge), { nonce }, {}, ip).expect(200));
}

/** Recorre el flujo completo con un pow y devuelve el token GCT-1. */
export async function obtainToken(
  t: TestApp,
  siteKey: string,
  extra: JsonObject = {},
  ip?: string,
): Promise<string> {
  const issued = bodyOf(await issue(t, siteKey, extra, ip).expect(200));
  if (issued.kind !== "pow") throw new Error(`se esperaba pow, llegó ${String(issued.kind)}`);
  const solved = await solveIssuedPow(t, siteKey, issued, ip);
  if (solved.success !== true) throw new Error("el desafío no se resolvió");
  const redeemed = bodyOf(await redeemTicket(t, siteKey, String(solved.ticket), ip).expect(200));
  return String(redeemed.token);
}
