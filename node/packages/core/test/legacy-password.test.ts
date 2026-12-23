// Hashes heredados (bcrypt, PBKDF2, scrypt): verificación, topes anti-DoS y rehash a Argon2id.
import { pbkdf2Sync, scryptSync } from "node:crypto";
import bcrypt from "bcryptjs";
import { describe, expect, it } from "vitest";
import {
  LEGACY_LIMITS,
  LegacyVerifyBusyError,
  LegacyVerifyGate,
  isAcceptedImportHash,
  legacyHashFormat,
  legacyVerifyGate,
} from "../src/legacy-password.js";
import {
  PasswordVerifier,
  hashPassword,
  needsRehash,
  verifyPassword,
  verifyPasswordOutcome,
} from "../src/password.js";

const b64 = (b: Buffer): string => b.toString("base64").replace(/=+$/, "");
const ab64 = (b: Buffer): string => b64(b).replace(/\+/g, ".");

function pbkdf2Phc(
  password: string,
  digest: "sha256" | "sha512",
  iter: number,
  enc: (b: Buffer) => string,
  prefix = "i=",
): string {
  const salt = Buffer.from("0123456789abcdef");
  const len = digest === "sha256" ? 32 : 64;
  const h = pbkdf2Sync(password, salt, iter, len, digest);
  return `$pbkdf2-${digest}$${prefix}${String(iter)}$${enc(salt)}$${enc(h)}`;
}

function scryptPhc(password: string, ln: number, r: number, p: number): string {
  const salt = Buffer.from("saltsaltsalt1234");
  const h = scryptSync(password, salt, 32, { N: 2 ** ln, r, p, maxmem: 256 * 1024 * 1024 });
  return `$scrypt$ln=${String(ln)},r=${String(r)},p=${String(p)}$${b64(salt)}$${b64(h)}`;
}

describe("bcrypt", () => {
  it("vector fijo crypt_blowfish con $2y$ y $2a$", async () => {
    const tail = "05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW";
    for (const v of ["$2y$", "$2a$"]) {
      expect(await verifyPassword(v + tail, "U*U")).toBe(true);
      expect(await verifyPassword(v + tail, "U*V")).toBe(false);
    }
  });

  it("vectores generados ($2b$)", async () => {
    const h = await bcrypt.hash("clave-ñandú", 5);
    expect(legacyHashFormat(h)).toBe("bcrypt");
    expect(await verifyPassword(h, "clave-ñandú")).toBe(true);
    expect(await verifyPassword(h, "otra")).toBe(false);
  });

  it("rechaza contraseñas de más de 72 bytes en lugar de truncarlas", async () => {
    const long = "a".repeat(72);
    const h = await bcrypt.hash(long, 4);
    expect(await verifyPassword(h, long)).toBe(true);
    expect(await verifyPassword(h, long + "b")).toBe(false);
    // 37 caracteres de 2 bytes = 74 bytes
    expect(await verifyPassword(h, "é".repeat(37))).toBe(false);
  });

  it("topes de coste: 14 sí; 15, 16 y 3 no", () => {
    const salt = "CCCCCCCCCCCCCCCCCCCCC.";
    const body = "E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW";
    expect(LEGACY_LIMITS.bcryptMaxCost).toBe(14);
    expect(isAcceptedImportHash(`$2b$14$${salt}${body}`)).toBe(true);
    expect(isAcceptedImportHash(`$2b$15$${salt}${body}`)).toBe(false);
    expect(isAcceptedImportHash(`$2b$16$${salt}${body}`)).toBe(false);
    expect(isAcceptedImportHash(`$2b$03$${salt}${body}`)).toBe(false);
  });
});

describe("PBKDF2 (PHC)", () => {
  it("vector fijo estilo passlib (sin i=, base64 adaptado)", async () => {
    const h =
      "$pbkdf2-sha256$29000$AAECAwQFBgcICQoLDA0ODw$oQniwjLkYbajNGr0RGSng8udgXKplgpN15LZNV56KTQ";
    expect(await verifyPassword(h, "password")).toBe(true);
    expect(await verifyPassword(h, "Password")).toBe(false);
    expect(legacyHashFormat(h)).toBe("pbkdf2");
  });

  it.each(["sha256", "sha512"] as const)("%s con base64 estándar y adaptado", async (d) => {
    for (const enc of [b64, ab64]) {
      const h = pbkdf2Phc("s3cr3t", d, 2000, enc);
      expect(await verifyPassword(h, "s3cr3t")).toBe(true);
      expect(await verifyPassword(h, "s3cr3T")).toBe(false);
    }
    expect(await verifyPassword(pbkdf2Phc("x", d, 2000, b64, ""), "x")).toBe(true);
  });

  it("topes de iteraciones: 1000..2_000_000", () => {
    const mk = (n: number): string =>
      `$pbkdf2-sha256$i=${String(n)}$c2FsdHNhbHQ$${b64(Buffer.alloc(32, 1))}`;
    expect(isAcceptedImportHash(mk(999))).toBe(false);
    expect(isAcceptedImportHash(mk(1000))).toBe(true);
    expect(isAcceptedImportHash(mk(2_000_000))).toBe(true);
    expect(isAcceptedImportHash(mk(2_000_001))).toBe(false);
  });
});

describe("scrypt (PHC)", () => {
  it("verifica un hash generado", async () => {
    const h = scryptPhc("pw", 10, 8, 1);
    expect(legacyHashFormat(h)).toBe("scrypt");
    expect(await verifyPassword(h, "pw")).toBe(true);
    expect(await verifyPassword(h, "pw2")).toBe(false);
  });

  it("topes ln<=20, r<=32, p<=16 y memoria total de 256 MiB", () => {
    const tail = `$${b64(Buffer.from("saltsaltsalt1234"))}$${b64(Buffer.alloc(32, 2))}`;
    expect(LEGACY_LIMITS.scryptMaxMemoryBytes).toBe(256 * 1024 * 1024);
    expect(isAcceptedImportHash(`$scrypt$ln=17,r=8,p=1${tail}`)).toBe(true);
    expect(isAcceptedImportHash(`$scrypt$ln=18,r=8,p=1${tail}`)).toBe(true); // 256 MiB justos
    expect(isAcceptedImportHash(`$scrypt$ln=19,r=8,p=1${tail}`)).toBe(false); // 512 MiB
    expect(isAcceptedImportHash(`$scrypt$ln=20,r=8,p=1${tail}`)).toBe(false); // 1 GiB
    expect(isAcceptedImportHash(`$scrypt$ln=21,r=1,p=1${tail}`)).toBe(false);
    expect(isAcceptedImportHash(`$scrypt$ln=10,r=33,p=1${tail}`)).toBe(false);
    expect(isAcceptedImportHash(`$scrypt$ln=10,r=8,p=17${tail}`)).toBe(false);
    expect(isAcceptedImportHash(`$scrypt$ln=20,r=32,p=1${tail}`)).toBe(false); // 4 GiB
    expect(isAcceptedImportHash(`$scrypt$ln=0,r=8,p=1${tail}`)).toBe(false);
  });
});

describe("fail-closed y rehash", () => {
  it.each([
    "",
    "basura",
    "$1$salt$hash",
    "{bcrypt}$2a$10$x",
    "$pbkdf2-sha1$1000$YQ$YQ",
    "$2b$10$corto",
  ])("formato desconocido o malformado %j → false sin excepción", async (h) => {
    expect(isAcceptedImportHash(h)).toBe(false);
    expect(await verifyPassword(h, "x")).toBe(false);
  });

  it("argon2id sigue verificando y aceptándose como importable", async () => {
    const h = await hashPassword("clave");
    expect(legacyHashFormat(h)).toBe("argon2id");
    expect(isAcceptedImportHash(h)).toBe(true);
    expect(await verifyPassword(h, "clave")).toBe(true);
    expect(needsRehash(h)).toBe(false);
  });

  it("needsRehash es true para todo formato heredado", async () => {
    const hashes = [
      await bcrypt.hash("x", 4),
      pbkdf2Phc("x", "sha256", 1000, b64),
      pbkdf2Phc("x", "sha512", 1000, ab64),
      scryptPhc("x", 4, 8, 1),
    ];
    for (const h of hashes) expect(needsRehash(h)).toBe(true);
  });
});
