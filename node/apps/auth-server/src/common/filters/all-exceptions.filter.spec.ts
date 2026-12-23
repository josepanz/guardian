import { BadRequestException, HttpException, NotFoundException } from "@nestjs/common";
import { isTransientDbError, publicStatus } from "./all-exceptions.filter";

describe("publicStatus", () => {
  it("conserva los estados conocidos de HttpException", () => {
    expect(publicStatus(new NotFoundException())).toBe(404);
    expect(publicStatus(new BadRequestException())).toBe(400);
    expect(publicStatus(new HttpException("x", 429))).toBe(429);
  });

  it("cualquier excepción no HTTP o 5xx se vuelve 500", () => {
    expect(publicStatus(new Error("detalle interno"))).toBe(500);
    expect(publicStatus(new HttpException("x", 502))).toBe(500);
    expect(publicStatus("cadena")).toBe(500);
  });

  it("respeta el estado 4xx de errores de middleware (http-errors) y no el de un 5xx", () => {
    expect(publicStatus(Object.assign(new Error("too large"), { status: 413 }))).toBe(413);
    expect(publicStatus(Object.assign(new Error("x"), { statusCode: 400 }))).toBe(400);
    expect(publicStatus(Object.assign(new Error("x"), { status: 503 }))).toBe(500);
  });

  it("los 4xx desconocidos se normalizan a 400", () => {
    expect(publicStatus(new HttpException("x", 418))).toBe(400);
  });
});

describe("saturación transitoria de la base", () => {
  it("P2024 y P2028 de Prisma son 503 (reintentable), no 500", () => {
    for (const code of ["P2024", "P2028"]) {
      const e = Object.assign(new Error("tx"), { code });
      expect(isTransientDbError(e)).toBe(true);
      expect(publicStatus(e)).toBe(503);
    }
    expect(isTransientDbError(Object.assign(new Error("x"), { code: "P2002" }))).toBe(false);
    expect(publicStatus(Object.assign(new Error("x"), { code: "P2002" }))).toBe(500);
  });
});
