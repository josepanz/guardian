// Fuente `ldap`: bind de servicio + búsqueda + bind del usuario (`ldapts`). Patrón: strategy.
// Seguridad:
//  - el filtro se arma con `EqualityFilter` (escapa el valor: sin inyección LDAP);
//  - contraseña vacía JAMÁS se manda (un bind con contraseña vacía es anónimo y "funciona");
//  - la búsqueda debe devolver exactamente UNA entrada;
//  - destino en la allowlist de salida y bajo circuit breaker; timeouts explícitos;
//  - el error del servidor LDAP no sale: solo `ok:false` y un código estable al log;
//  - el usuario se vincula por un id estable (`entryUUID` por defecto) y se aprovisiona por JIT.
// Config (`IdentitySource.config`): url, baseDn, bindDn?, loginAttribute ("mail"), subjectAttribute
// ("entryUUID"), emailAttribute ("mail"), nameAttribute ("cn"), startTls?. Secreto: bind password.
import { Inject, Injectable, Logger } from "@nestjs/common";
import type { IdentitySource as IdentitySourceRow } from "@prisma/client";
import { Client, EqualityFilter, type Entry } from "ldapts";
import { APP_CONFIG, type AppConfig } from "../../../core/config";
import { ExternalUserResolver } from "../../jit/external-user-resolver.service";
import { IdentityMappingService } from "../../jit/identity-mapping.service";
import { OutboundError, OutboundService } from "../../outbound/outbound.service";
import type { IdentitySource, PasswordCredentials, SourceAuthResult } from "../identity-source";
import { MAX_PASSWORD_LENGTH } from "../internal-identity.source";
import { SourceSecretService } from "../source-secret.service";
import { asConfig, cfgBool, cfgString } from "../source-config";

const FAIL: SourceAuthResult = { ok: false };

function first(value: unknown): string | undefined {
  const v: unknown = Array.isArray(value) ? value[0] : value;
  if (typeof v === "string") return v === "" ? undefined : v;
  return v instanceof Uint8Array ? Buffer.from(v).toString("hex") : undefined;
}

@Injectable()
export class LdapIdentitySource implements IdentitySource {
  readonly kind = "ldap";
  private readonly logger = new Logger(LdapIdentitySource.name);

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly outbound: OutboundService,
    private readonly secrets: SourceSecretService,
    private readonly resolver: ExternalUserResolver,
    private readonly mapping: IdentityMappingService,
  ) {}

  async authenticate(c: PasswordCredentials, source: IdentitySourceRow): Promise<SourceAuthResult> {
    if (c.password === "" || c.password.length > MAX_PASSWORD_LENGTH || c.email === "") return FAIL;
    const cfg = asConfig(source.config);
    const url = cfgString(cfg, "url");
    const baseDn = cfgString(cfg, "baseDn");
    if (url === undefined || baseDn === undefined) return FAIL;
    try {
      const target = new URL(url);
      if (target.protocol !== "ldap:" && target.protocol !== "ldaps:") return FAIL;
      if (
        this.config.isProduction &&
        target.protocol === "ldap:" &&
        cfgBool(cfg, "startTls") !== true
      ) {
        return FAIL; // sin TLS no se mandan contraseñas en producción
      }
      this.outbound.assertUrlAllowed(target);
      this.outbound.assertDestinationShape(target);
      await this.outbound.assertResolvedAllowed(target.hostname);
      return await this.outbound.guarded(
        { tenant: source.tenantId, purpose: "ldap" },
        OutboundService.destinationOf(target),
        () => this.run(c, source, url, baseDn),
      );
    } catch (e) {
      this.logger.warn(
        `LDAP no disponible o rechazado (${e instanceof OutboundError ? e.code : "ERROR"})`,
      );
      return FAIL;
    }
  }

  /** Valores de los atributos pedidos para el mapeo (los binarios se descartan). */
  private attributesOf(entry: Entry, names: readonly string[]): Record<string, string[]> {
    const out: Record<string, string[]> = {};
    for (const name of names) {
      const key = Object.keys(entry).find((k) => k.toLowerCase() === name.toLowerCase());
      const raw: unknown = key === undefined ? undefined : entry[key];
      const list = Array.isArray(raw) ? (raw as unknown[]) : [raw];
      const values = list.filter((v): v is string => typeof v === "string");
      if (values.length > 0) out[name] = values;
    }
    return out;
  }

  private newClient(url: string, startTls: boolean): { client: Client; startTls: boolean } {
    const timeout = this.config.outbound.timeoutMs;
    return { client: new Client({ url, timeout, connectTimeout: timeout }), startTls };
  }

  private async run(
    c: PasswordCredentials,
    source: IdentitySourceRow,
    url: string,
    baseDn: string,
  ): Promise<SourceAuthResult> {
    const cfg = asConfig(source.config);
    const startTls = cfgBool(cfg, "startTls") === true;
    const loginAttribute = cfgString(cfg, "loginAttribute") ?? "mail";
    const subjectAttribute = cfgString(cfg, "subjectAttribute") ?? "entryUUID";
    const emailAttribute = cfgString(cfg, "emailAttribute") ?? "mail";
    const nameAttribute = cfgString(cfg, "nameAttribute") ?? "cn";
    const bindDn = cfgString(cfg, "bindDn");
    const email = c.email.trim().toLowerCase();
    // Además de los básicos, se piden los atributos que usan las reglas `map` de la fuente.
    const mapAttributes = await this.mapping.attributeNames(source);

    const search = this.newClient(url, startTls).client;
    let entry: Entry;
    try {
      if (startTls) await search.startTLS({});
      if (bindDn !== undefined) {
        const bindPassword = this.secrets.open(source);
        if (bindPassword === undefined) return FAIL; // fuente mal configurada: fallo cerrado
        await search.bind(bindDn, bindPassword);
      }
      const { searchEntries } = await search.search(baseDn, {
        scope: "sub",
        filter: new EqualityFilter({ attribute: loginAttribute, value: email }),
        attributes: [
          ...new Set([subjectAttribute, emailAttribute, nameAttribute, ...mapAttributes]),
        ],
        sizeLimit: 2,
      });
      const [only] = searchEntries;
      if (searchEntries.length !== 1 || only === undefined) return FAIL; // ninguna o ambigua
      entry = only;
    } finally {
      await search.unbind().catch(() => undefined);
    }
    const dn = entry.dn;

    const userClient = this.newClient(url, startTls).client;
    try {
      if (startTls) await userClient.startTLS({});
      await userClient.bind(dn, c.password);
    } catch {
      return FAIL; // credenciales inválidas
    } finally {
      await userClient.unbind().catch(() => undefined);
    }
    const user = await this.resolver.resolve(source, {
      subject: first(entry[subjectAttribute]) ?? dn,
      email: first(entry[emailAttribute]) ?? email,
      emailVerified: true,
      displayName: first(entry[nameAttribute]),
      attributes: this.attributesOf(entry, mapAttributes),
    });
    return user === null ? FAIL : { ok: true, user, amr: ["pwd"] };
  }
}
