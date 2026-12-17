// Cliente de las reglas de email de guardian (`POST /v1/email-rules/evaluate`). Patrón: facade con
// política de resiliencia — modo (`off` | `shadow` | `enforce`), `failMode` (`closed` | `open`), caché
// LRU con TTL distinto para allow (300 s) y deny (60 s), stale-if-error, single-flight por
// (ruleset, email) y timeout. Es agnóstico del transporte: recibe `request(path, init)` (por ejemplo
// `GuardianClient.request` de `@josepanz/guardian-client`, que ya autentica con M2M).
//
// Seguridad: `assertAllowed` falla con un error GENÉRICO (`EMAIL_NOT_ALLOWED`, 422) que no revela la
// regla ni el motivo; el email NUNCA se escribe en los logs (solo ruleset, decisión, motivo y regla).
// En `shadow` se evalúa y se registra, pero nada se bloquea (ni siquiera por una falla del servicio).
import { GuardianError } from "./errors.js";

export type EmailRulesMode = "off" | "shadow" | "enforce";
export type EmailRulesFailMode = "closed" | "open";
export type EmailRulesReason =
  | "rule"
  | "default"
  | "malformed"
  | "ruleset-suspended"
  | "alias-not-allowed"
  | "off"
  | "unavailable";
/** Mecanismo que decidió (oleada 16a); ausente si el servidor es anterior o no hubo respuesta. */
export type EmailRulesMatchedBy =
  "alias-policy" | "rule" | "default" | "malformed" | "ruleset-suspended";
/** De dónde salió la decisión. */
export type EmailRulesSource = "remote" | "cache" | "stale" | "fail-mode" | "off";

export interface EmailRulesDecision {
  /** Lo que dijo el servicio (o el fail mode si no se pudo consultar). */
  readonly decision: "allow" | "deny";
  readonly reason: EmailRulesReason;
  /** Qué mecanismo decidió: política de alias, regla, default, dirección malformada o ruleset suspendido. */
  readonly matchedBy?: EmailRulesMatchedBy;
  /** Id público de la regla que decidió (solo para diagnóstico interno; no mostrar al usuario final). */
  readonly ruleId?: string;
  /** Forma canónica del email (sin `+etiqueta`), tal como la calculó el servicio. Contiene PII: no loguear. */
  readonly canonicalEmail?: string;
  /** Versión del ruleset con la que se decidió (0 si no hubo respuesta). */
  readonly version: number;
  readonly source: EmailRulesSource;
  /** Lo que debe hacer la aplicación: en `enforce`, `decision === "allow"`; en `shadow` y `off`, siempre `true`. */
  readonly allowed: boolean;
}

export interface EmailRulesLogEvent {
  readonly event: "shadow" | "error" | "stale";
  readonly ruleset: string;
  readonly decision?: "allow" | "deny";
  readonly reason?: EmailRulesReason;
  readonly matchedBy?: EmailRulesMatchedBy;
  readonly ruleId?: string;
  readonly source: EmailRulesSource;
  /** Código del error (sin mensajes ni contenido de la respuesta). */
  readonly error?: string;
}

export type EmailRulesRequest = (
  path: string,
  init: { method: "POST"; headers: Record<string, string>; body: string },
) => Promise<Response>;

export interface EmailRulesClientOptions {
  /** Transporte autenticado (p. ej. `(p, i) => guardianClient.request(p, i)`). */
  readonly request: EmailRulesRequest;
  /** Default `enforce`. */
  readonly mode?: EmailRulesMode;
  /** Qué hacer si el servicio no responde y no hay caché: `closed` (default) bloquea; `open` permite. */
  readonly failMode?: EmailRulesFailMode;
  /** TTL máximo de un allow en caché, segundos (default 300). */
  readonly allowTtlSeconds?: number;
  /** TTL máximo de un deny en caché, segundos (default 60). */
  readonly denyTtlSeconds?: number;
  /** Cuánto después de vencer se puede servir una entrada si el servicio falla (default 3600). 0 = nunca. */
  readonly staleIfErrorSeconds?: number;
  readonly maxEntries?: number;
  /** Timeout de cada consulta, ms (default 2000). */
  readonly timeoutMs?: number;
  /** Reloj en ms (pruebas). */
  readonly now?: () => number;
  /** Observabilidad (`shadow`, errores, stale). Nunca recibe el email. */
  readonly log?: (event: EmailRulesLogEvent) => void;
}

/** El email no está permitido. Genérico a propósito: no dice qué regla ni por qué. */
export class EmailNotAllowedError extends GuardianError {
  readonly status = 422;

  constructor() {
    super("EMAIL_NOT_ALLOWED");
    this.name = "EmailNotAllowedError";
  }
}

interface Entry {
  readonly value: Omit<EmailRulesDecision, "source" | "allowed">;
  readonly freshUntil: number;
  readonly staleUntil: number;
}

interface Remote {
  readonly decision: "allow" | "deny";
  readonly reason: EmailRulesReason;
  readonly matchedBy?: EmailRulesMatchedBy;
  readonly canonicalEmail?: string;
  readonly ruleId?: string;
  readonly version: number;
  readonly cacheTtl?: number;
}

const REASONS = new Set(["rule", "default", "malformed", "ruleset-suspended", "alias-not-allowed"]);
const MATCHED_BY = new Set(["alias-policy", "rule", "default", "malformed", "ruleset-suspended"]);
const RULESET = /^[a-z0-9]+(-[a-z0-9]+)*$/;

function parse(body: unknown): Remote | undefined {
  if (typeof body !== "object" || body === null) return undefined;
  const b = body as Record<string, unknown>;
  if (b.decision !== "allow" && b.decision !== "deny") return undefined;
  if (typeof b.reason !== "string" || !REASONS.has(b.reason)) return undefined;
  if (typeof b.version !== "number" || !Number.isInteger(b.version) || b.version < 0) {
    return undefined;
  }
  return {
    decision: b.decision,
    reason: b.reason as EmailRulesReason,
    version: b.version,
    ...(typeof b.matchedBy === "string" && MATCHED_BY.has(b.matchedBy)
      ? { matchedBy: b.matchedBy as EmailRulesMatchedBy }
      : {}),
    ...(typeof b.canonicalEmail === "string" ? { canonicalEmail: b.canonicalEmail } : {}),
    ...(typeof b.ruleId === "string" ? { ruleId: b.ruleId } : {}),
    ...(typeof b.cacheTtl === "number" && b.cacheTtl > 0 ? { cacheTtl: b.cacheTtl } : {}),
  };
}

export class EmailRulesClient {
  readonly #request: EmailRulesRequest;
  readonly #mode: EmailRulesMode;
  readonly #failMode: EmailRulesFailMode;
  readonly #allowTtl: number;
  readonly #denyTtl: number;
  readonly #staleTtl: number;
  readonly #max: number;
  readonly #timeout: number;
  readonly #now: () => number;
  readonly #log: ((e: EmailRulesLogEvent) => void) | undefined;
  readonly #cache = new Map<string, Entry>();
  readonly #versions = new Map<string, number>();
  readonly #inflight = new Map<string, Promise<Remote>>();

  constructor(o: EmailRulesClientOptions) {
    this.#request = o.request;
    this.#mode = o.mode ?? "enforce";
    this.#failMode = o.failMode ?? "closed";
    this.#allowTtl = o.allowTtlSeconds ?? 300;
    this.#denyTtl = o.denyTtlSeconds ?? 60;
    this.#staleTtl = o.staleIfErrorSeconds ?? 3600;
    this.#max = o.maxEntries ?? 10_000;
    this.#timeout = o.timeoutMs ?? 2000;
    this.#now = o.now ?? Date.now;
    this.#log = o.log;
    if (
      this.#allowTtl < 0 ||
      this.#denyTtl < 0 ||
      this.#staleTtl < 0 ||
      this.#max < 1 ||
      this.#timeout <= 0
    ) {
      throw new GuardianError("INVALID_PARAMS");
    }
  }

  get mode(): EmailRulesMode {
    return this.#mode;
  }

  /**
   * Evalúa `email` contra el ruleset. Nunca lanza por una falla del servicio: aplica `failMode`
   * (salvo `shadow`, que nunca bloquea). Lanza `INVALID_PARAMS` si el código de ruleset es inválido.
   */
  async evaluate(ruleset: string, email: string): Promise<EmailRulesDecision> {
    if (!RULESET.test(ruleset) || ruleset.length > 64) throw new GuardianError("INVALID_PARAMS");
    if (this.#mode === "off") {
      return { decision: "allow", reason: "off", version: 0, source: "off", allowed: true };
    }
    const key = `${ruleset}\u0000${email.trim()}`;
    const hit = this.#cache.get(key);
    const now = this.#now();
    if (hit !== undefined && now < hit.freshUntil) {
      this.#cache.delete(key);
      this.#cache.set(key, hit); // LRU
      return this.#finish(ruleset, hit.value, "cache");
    }
    try {
      const remote = await this.#single(key, ruleset, email);
      return this.#finish(ruleset, remote, "remote");
    } catch (e) {
      const code = e instanceof GuardianError ? e.code : "EMAIL_RULES_UNAVAILABLE";
      if (hit !== undefined && this.#now() < hit.staleUntil) {
        this.#log?.({ event: "stale", ruleset, source: "stale", error: code });
        return this.#finish(ruleset, hit.value, "stale");
      }
      this.#log?.({ event: "error", ruleset, source: "fail-mode", error: code });
      const open = this.#failMode === "open";
      return {
        decision: open ? "allow" : "deny",
        reason: "unavailable",
        version: 0,
        source: "fail-mode",
        allowed: this.#mode === "shadow" || open,
      };
    }
  }

  /** Lanza `EmailNotAllowedError` (422 genérico) si la aplicación no debe aceptar el email. */
  async assertAllowed(ruleset: string, email: string): Promise<EmailRulesDecision> {
    const result = await this.evaluate(ruleset, email);
    if (!result.allowed) throw new EmailNotAllowedError();
    return result;
  }

  /** Descarta la caché (p. ej. tras cambiar un ruleset conocido). */
  clear(): void {
    this.#cache.clear();
    this.#versions.clear();
  }

  #finish(
    ruleset: string,
    value: Omit<EmailRulesDecision, "source" | "allowed">,
    source: EmailRulesSource,
  ): EmailRulesDecision {
    const allowed = this.#mode === "shadow" ? true : value.decision === "allow";
    if (this.#mode === "shadow") {
      this.#log?.({
        event: "shadow",
        ruleset,
        decision: value.decision,
        reason: value.reason,
        ...(value.matchedBy === undefined ? {} : { matchedBy: value.matchedBy }),
        ...(value.ruleId === undefined ? {} : { ruleId: value.ruleId }),
        source,
      });
    }
    return {
      decision: value.decision,
      reason: value.reason,
      ...(value.matchedBy === undefined ? {} : { matchedBy: value.matchedBy }),
      ...(value.canonicalEmail === undefined ? {} : { canonicalEmail: value.canonicalEmail }),
      ...(value.ruleId === undefined ? {} : { ruleId: value.ruleId }),
      version: value.version,
      source,
      allowed,
    };
  }

  /** Single-flight: consultas simultáneas por el mismo (ruleset, email) comparten una sola llamada. */
  #single(key: string, ruleset: string, email: string): Promise<Remote> {
    const running = this.#inflight.get(key);
    if (running !== undefined) return running;
    const p = this.#fetch(ruleset, email)
      .then((r) => {
        this.#store(key, ruleset, r);
        return r;
      })
      .finally(() => {
        this.#inflight.delete(key);
      });
    this.#inflight.set(key, p);
    return p;
  }

  async #fetch(ruleset: string, email: string): Promise<Remote> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        reject(new GuardianError("EMAIL_RULES_TIMEOUT"));
      }, this.#timeout);
    });
    try {
      const res = await Promise.race([
        this.#request("/v1/email-rules/evaluate", {
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify({ ruleset, email }),
        }),
        timeout,
      ]);
      if (!res.ok) {
        await res.body?.cancel();
        throw new GuardianError(`EMAIL_RULES_HTTP_${String(res.status)}`);
      }
      const parsed = parse(await Promise.race([res.json(), timeout]));
      if (parsed === undefined) throw new GuardianError("EMAIL_RULES_BAD_RESPONSE");
      return parsed;
    } catch (e) {
      if (e instanceof GuardianError) throw e;
      throw new GuardianError("EMAIL_RULES_UNAVAILABLE", { cause: e });
    } finally {
      clearTimeout(timer);
    }
  }

  #store(key: string, ruleset: string, r: Remote): void {
    // Una versión más nueva del ruleset invalida lo cacheado con la anterior.
    const seen = this.#versions.get(ruleset);
    if (seen !== undefined && r.version > seen) {
      for (const k of this.#cache.keys())
        if (k.startsWith(`${ruleset}\u0000`)) this.#cache.delete(k);
    }
    if (seen === undefined || r.version >= seen) this.#versions.set(ruleset, r.version);
    // `ruleset-suspended` es el interruptor de emergencia: se cachea poco para que se note al reactivar.
    const own = r.decision === "allow" ? this.#allowTtl : this.#denyTtl;
    const ttl = Math.min(own, r.cacheTtl ?? own);
    if (ttl <= 0) return;
    const now = this.#now();
    this.#cache.delete(key);
    this.#cache.set(key, {
      value: {
        decision: r.decision,
        reason: r.reason,
        ...(r.matchedBy === undefined ? {} : { matchedBy: r.matchedBy }),
        ...(r.canonicalEmail === undefined ? {} : { canonicalEmail: r.canonicalEmail }),
        ...(r.ruleId === undefined ? {} : { ruleId: r.ruleId }),
        version: r.version,
      },
      freshUntil: now + ttl * 1000,
      staleUntil: now + (ttl + this.#staleTtl) * 1000,
    });
    while (this.#cache.size > this.#max) {
      const oldest = this.#cache.keys().next();
      if (oldest.done) break;
      this.#cache.delete(oldest.value);
    }
  }
}
