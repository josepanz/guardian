// Servidor LDAP en proceso para los tests (ldapjs, solo desarrollo): bind de servicio, búsqueda con
// filtro real (`filter.matches`) y bind de usuario con contraseña. Cuenta los binds para verificar
// que ciertos casos (contraseña vacía) NO llegan al servidor.
import { createServer, InvalidCredentialsError } from "ldapjs";
import type { AddressInfo } from "node:net";

export interface LdapUser {
  readonly dn: string;
  readonly mail: string;
  readonly cn: string;
  readonly entryUUID: string;
  readonly password: string;
}

export interface FakeLdap {
  readonly url: string;
  readonly hostPort: string;
  readonly binds: string[];
  readonly searches: string[];
  close(): Promise<void>;
}

export const BASE_DN = "ou=people,dc=example,dc=com";
export const SERVICE_DN = "cn=svc,dc=example,dc=com";
export const SERVICE_PASSWORD = "service-bind-pass-0001";

/** Superficie de ldapjs que usa el fake (los tipos de la serie 3 de `@types/ldapjs` no la cubren). */
interface LdapRequest {
  readonly dn: { toString(): string };
  readonly credentials: string;
  readonly filter: { toString(): string; matches(attrs: Record<string, string>): boolean };
}
interface LdapResponse {
  send(entry: { dn: string; attributes: Record<string, string> }): void;
  end(): void;
}
type LdapHandler = (req: LdapRequest, res: LdapResponse, next: (err?: Error) => void) => void;
interface LdapServerLike {
  bind(dn: string, handler: LdapHandler): void;
  search(dn: string, handler: LdapHandler): void;
  listen(port: number, host: string, cb: () => void): void;
  address(): AddressInfo;
  close(cb: () => void): void;
}

export async function startFakeLdap(users: readonly LdapUser[], listenPort = 0): Promise<FakeLdap> {
  // El cast reconcilia los tipos desactualizados de ldapjs 3 con la superficie real que se usa.
  const server = createServer({}) as unknown as LdapServerLike;
  const binds: string[] = [];
  const searches: string[] = [];
  server.bind("dc=example,dc=com", (req, res, next) => {
    const dn = req.dn.toString();
    binds.push(dn);
    const match = users.find((u) => u.dn.toLowerCase() === dn.toLowerCase());
    const ok =
      (dn.toLowerCase() === SERVICE_DN && req.credentials === SERVICE_PASSWORD) ||
      (match !== undefined && req.credentials !== "" && match.password === req.credentials);
    if (!ok) {
      next(new InvalidCredentialsError() as unknown as Error);
      return;
    }
    res.end();
    next();
  });
  server.search(BASE_DN, (req, res, next) => {
    searches.push(req.filter.toString());
    for (const u of users) {
      const attributes = { mail: u.mail, cn: u.cn, uid: u.entryUUID, objectClass: "person" };
      if (req.filter.matches(attributes)) res.send({ dn: u.dn, attributes });
    }
    res.end();
    next();
  });
  await new Promise<void>((resolve) => {
    server.listen(listenPort, "127.0.0.1", resolve);
  });
  const port = server.address().port;
  return {
    url: `ldap://127.0.0.1:${String(port)}`,
    hostPort: `127.0.0.1:${String(port)}`,
    binds,
    searches,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => {
          resolve();
        });
      }),
  };
}
