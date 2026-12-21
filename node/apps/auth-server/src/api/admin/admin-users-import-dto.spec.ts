// Forma del cuerpo de la importación de usuarios: tope de 1000 filas y campos no declarados. Además,
// la ruta pide `users:import` con step-up (y `users:*` del rol admin lo cubre).
import "reflect-metadata";
import { plainToInstance } from "class-transformer";
import { validate } from "class-validator";
import { permissionMatches } from "../../modules/authz/permission-matcher";
import { REQUIRED_PERMISSIONS_KEY } from "../../common/decorators/require-permissions.decorator";
import { STEP_UP_KEY } from "../../common/decorators/step-up.decorator";
import { AdminUsersController } from "./admin-users.controller";
import { IMPORT_MAX_ROWS, ImportUsersDto } from "./admin-users-import-dto";

const check = (body: unknown) =>
  validate(plainToInstance(ImportUsersDto, body), {
    whitelist: true,
    forbidNonWhitelisted: true,
  });

describe("ImportUsersDto", () => {
  it("acepta hasta 1000 filas y rechaza 1001", async () => {
    const row = { username: "a@example.com" };
    expect(await check({ users: Array.from({ length: IMPORT_MAX_ROWS }, () => row) })).toEqual([]);
    expect(
      (await check({ users: Array.from({ length: IMPORT_MAX_ROWS + 1 }, () => row) })).length,
    ).toBeGreaterThan(0);
  });

  it("valida la forma de cada fila y no admite campos desconocidos", async () => {
    expect(
      await check({
        users: [{ username: "u", passwordHash: "$2b$10$x", roles: ["a"], emailVerified: true }],
        dryRun: true,
      }),
    ).toEqual([]);
    expect((await check({ users: [{ email: "a@example.com" }] })).length).toBeGreaterThan(0);
    expect((await check({ users: [{ username: "u", extra: 1 }] })).length).toBeGreaterThan(0);
    expect((await check({ users: [{ username: "u", roles: [1] }] })).length).toBeGreaterThan(0);
    expect((await check({})).length).toBeGreaterThan(0);
  });
});

describe("AdminUsersController.importUsers", () => {
  // eslint-disable-next-line @typescript-eslint/unbound-method -- solo se leen los metadatos del decorador
  const handler = AdminUsersController.prototype.importUsers;

  it("exige users:import y step-up", () => {
    expect(Reflect.getMetadata(STEP_UP_KEY, handler)).toMatchObject({ maxAge: 900 });
    expect(Reflect.getMetadata(REQUIRED_PERMISSIONS_KEY, handler)).toEqual(["users:import"]);
    expect(permissionMatches("users:*", "users:import")).toBe(true);
    expect(permissionMatches("users:update", "users:import")).toBe(false);
  });
});
