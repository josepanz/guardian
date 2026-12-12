import { BadRequestException, HttpException, NotFoundException } from "@nestjs/common";
import { publicStatus } from "./all-exceptions.filter";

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
