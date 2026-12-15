// Cliente de reglas de email con las credenciales M2M de este paquete. Patrón: composición — arma un
// `GuardianClient` (Basic, API key, GRS-1 o client_credentials, con reintentos y anti-SSRF) y se lo da
// al `EmailRulesClient` del core, que aporta modo, failMode, caché, single-flight y timeout.
// El API Client necesita el scope `email-rules:evaluate`.
import { EmailRulesClient, type EmailRulesClientOptions } from "@josepanz/guardian-core";
import { GuardianClient, type GuardianClientOptions } from "./client.js";

export type CreateEmailRulesClientOptions = Omit<EmailRulesClientOptions, "request"> & {
  /** Conexión a guardian: `baseUrl` y `auth` (p. ej. `clientCredentials(...)` o `basic(...)`). */
  readonly connection: GuardianClientOptions;
};

export function createEmailRulesClient(o: CreateEmailRulesClientOptions): EmailRulesClient {
  const { connection, ...policy } = o;
  const http = new GuardianClient({
    // La consulta ya tiene su propio timeout y fail mode: sin reintentos largos por defecto.
    retry: { retries: 0 },
    ...connection,
  });
  return new EmailRulesClient({
    ...policy,
    request: (path, init) => http.request(path, init),
  });
}
