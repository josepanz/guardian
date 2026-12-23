// Nivel 3 de "Extender guardian" (docs/guide/15-extender-guardian.md): un servicio con su PROPIA base
// mantiene una tabla espejo de las personas y sus membresías a partir de los webhooks firmados de
// guardian. Reglas del patrón:
//  - la firma GRS-1 se verifica ANTES de leer el cuerpo (`verifyWebhook`), con anti-replay de nonce;
//  - es idempotente por `id` de evento (la entrega es "al menos una vez") y tolera el desorden: cada
//    fila guarda la `sequence` del último evento aplicado y un evento más viejo no la pisa;
//  - se correlaciona por el `id` público de la persona (el `sub` de sus tokens); nunca se guarda ni se
//    pide nada que guardian no haya emitido;
//  - un fallo al procesar libera el `id` (`hook.release()`) y responde 500: el emisor reintenta.
import express, { type Express } from "express";
import {
  GuardianError,
  MemoryNonceStore,
  MemoryWebhookEventStore,
  verifyWebhook,
  type GrsKeyResolver,
  type NonceStore,
  type WebhookEvent,
  type WebhookEventStore,
} from "@josepanz/guardian-core";

/** Fila espejo de una persona. `attributes` son los atributos extensibles declarados por el tenant. */
export interface MirrorUser {
  readonly id: string;
  readonly tenant: string;
  readonly email: string | null;
  readonly displayName: string | null;
  readonly status: string;
  readonly deleted: boolean;
  readonly attributes: Readonly<Record<string, unknown>>;
  /** `sequence` del último evento aplicado: un evento con una menor no la pisa. */
  readonly lastSequence: number;
}

export interface MirrorMembership {
  readonly userId: string;
  readonly tenant: string;
  readonly attributes: Readonly<Record<string, unknown>>;
  readonly lastSequence: number;
}

/**
 * Tabla espejo. Cada método aplica "el último gana por `sequence`" de forma ATÓMICA (en SQL:
 * `INSERT ... ON CONFLICT (id) DO UPDATE ... WHERE mirror_user.last_sequence < EXCLUDED.last_sequence`).
 */
export interface MirrorStore {
  upsertUser(
    user: Partial<MirrorUser> & Pick<MirrorUser, "id" | "tenant" | "lastSequence">,
  ): Promise<void>;
  upsertMembership(m: MirrorMembership): Promise<void>;
  removeMembership(tenant: string, userId: string, sequence: number): Promise<void>;
}

/** Implementación en memoria (la de la prueba); la versión PostgreSQL está en la guía, capítulo 15. */
export class MemoryMirror implements MirrorStore {
  readonly users = new Map<string, MirrorUser>();
  readonly memberships = new Map<string, MirrorMembership>();
  /** Bajas de membresía ya vistas (evita que un `added` viejo resucite una baja más nueva). */
  readonly #removedAt = new Map<string, number>();

  upsertUser(
    u: Partial<MirrorUser> & Pick<MirrorUser, "id" | "tenant" | "lastSequence">,
  ): Promise<void> {
    const current = this.users.get(u.id);
    if (current !== undefined && current.lastSequence >= u.lastSequence) return Promise.resolve();
    const merged: MirrorUser = {
      id: u.id,
      tenant: u.tenant,
      email: u.email ?? current?.email ?? null,
      displayName: u.displayName ?? current?.displayName ?? null,
      status: u.status ?? current?.status ?? "active",
      deleted: u.deleted ?? current?.deleted ?? false,
      attributes: u.attributes ?? current?.attributes ?? {},
      lastSequence: u.lastSequence,
    };
    this.users.set(u.id, merged);
    return Promise.resolve();
  }

  upsertMembership(m: MirrorMembership): Promise<void> {
    const key = `${m.tenant}:${m.userId}`;
    const current = this.memberships.get(key);
    const removed = this.#removedAt.get(key) ?? 0;
    if ((current?.lastSequence ?? 0) >= m.lastSequence || removed >= m.lastSequence) {
      return Promise.resolve();
    }
    this.memberships.set(key, m);
    return Promise.resolve();
  }

  removeMembership(tenant: string, userId: string, sequence: number): Promise<void> {
    const key = `${tenant}:${userId}`;
    if ((this.#removedAt.get(key) ?? 0) >= sequence) return Promise.resolve();
    this.#removedAt.set(key, sequence);
    const current = this.memberships.get(key);
    if (current !== undefined && current.lastSequence < sequence) this.memberships.delete(key);
    return Promise.resolve();
  }
}

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const text = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);

/** Atributos que llegan en `data.attributes`: solo un objeto plano (lo demás se ignora). */
const attributesOf = (v: unknown): Readonly<Record<string, unknown>> | undefined =>
  isRecord(v) ? { ...v } : undefined;

/** Aplica UN evento ya verificado a la tabla espejo. Los tipos que no se usan se ignoran sin error. */
export async function applyEvent(mirror: MirrorStore, event: WebhookEvent): Promise<void> {
  const { data, tenant, sequence } = event;
  const attributes = attributesOf(data.attributes);
  const status = text(data.status);
  const id = text(data.id) ?? text(data.userId);
  if (id === undefined) return;
  switch (event.type) {
    case "user.created":
      await mirror.upsertUser({
        id,
        tenant,
        email: text(data.email) ?? null,
        displayName: text(data.displayName) ?? null,
        status: status ?? "active",
        deleted: false,
        ...(attributes === undefined ? {} : { attributes }),
        lastSequence: sequence,
      });
      return;
    case "user.updated": {
      await mirror.upsertUser({
        id,
        tenant,
        ...(status === undefined ? {} : { status }),
        ...(attributes === undefined ? {} : { attributes }),
        lastSequence: sequence,
      });
      return;
    }
    case "user.disabled":
    case "user.enabled":
      await mirror.upsertUser({
        id,
        tenant,
        status: event.type === "user.disabled" ? "disabled" : "active",
        lastSequence: sequence,
      });
      return;
    case "user.deleted":
      await mirror.upsertUser({
        id,
        tenant,
        deleted: true,
        status: "disabled",
        lastSequence: sequence,
      });
      return;
    case "user.restored":
      await mirror.upsertUser({
        id,
        tenant,
        deleted: false,
        status: text(data.status) ?? "disabled",
        lastSequence: sequence,
      });
      return;
    case "membership.changed": {
      const change = text(data.change);
      if (change === "removed") {
        await mirror.removeMembership(tenant, id, sequence);
      } else if (change === "added" || change === "updated") {
        await mirror.upsertMembership({
          userId: id,
          tenant,
          attributes: attributes ?? {},
          lastSequence: sequence,
        });
      }
      return;
    }
    default:
      return; // otros eventos: 2xx igual
  }
}

export interface MirrorReceiverOptions {
  readonly mirror: MirrorStore;
  /** Clave de firma por `kid` (`v<n>.<endpointId>`); devolvé las dos al rotar. */
  readonly keys: GrsKeyResolver;
  /** Producción: anti-replay compartido (Redis). */
  readonly nonceStore?: NonceStore;
  /** Producción: tabla con `UNIQUE(event_id)` o Redis `SET NX`. */
  readonly events?: WebhookEventStore;
  readonly path?: string;
  /** Segundos Unix (para pruebas). */
  readonly now?: () => number;
}

/**
 * App Express con el receptor: `POST <path>` (por defecto `/hooks/guardian`). En producción va detrás
 * del proxy o gateway con rate limit por IP; la firma GRS-1 y el tope de cuerpo cortan antes de tocar
 * la base cualquier petición que no venga de guardian.
 */
export function createMirrorReceiver(o: MirrorReceiverOptions): Express {
  const path = o.path ?? "/hooks/guardian";
  const nonces = o.nonceStore ?? new MemoryNonceStore(() => Math.floor(Date.now() / 1000));
  const events = o.events ?? new MemoryWebhookEventStore();
  const app = express();
  app.post(path, express.raw({ type: "application/json", limit: "256kb" }), async (req, res) => {
    let hook;
    try {
      hook = await verifyWebhook({
        target: req.originalUrl,
        headers: req.headers,
        body: req.body as Buffer,
        keys: o.keys,
        nonceStore: nonces,
        events,
        ...(o.now === undefined ? {} : { now: o.now() }),
      });
    } catch (e) {
      const code = e instanceof GuardianError ? e.code : "ERROR";
      // 401 a los de firma, 400 al sobre, 503 si el store no responde (que el emisor reintente).
      res
        .status(code === "STORE_UNAVAILABLE" ? 503 : code.startsWith("WEBHOOK_") ? 400 : 401)
        .end();
      return;
    }
    if (hook.duplicate) {
      res.status(204).end(); // ya procesado: 2xx, nunca 409
      return;
    }
    try {
      await applyEvent(o.mirror, hook.event);
      res.status(204).end();
    } catch {
      await hook.release(); // que el reintento vuelva a entrar
      res.status(500).end();
    }
  });
  return app;
}

/** DDL de la tabla espejo en PostgreSQL (en TU base, no en la de guardian). */
export const MIRROR_SQL = `
CREATE TABLE mirror_user (
  id            TEXT PRIMARY KEY,           -- id público de guardian (el sub de los tokens)
  tenant        TEXT NOT NULL,
  email         TEXT,
  display_name  TEXT,
  status        TEXT NOT NULL DEFAULT 'active',
  deleted       BOOLEAN NOT NULL DEFAULT false,
  attributes    JSONB NOT NULL DEFAULT '{}'::jsonb,
  last_sequence BIGINT NOT NULL
);
CREATE TABLE mirror_membership (
  tenant        TEXT NOT NULL,
  user_id       TEXT NOT NULL,
  attributes    JSONB NOT NULL DEFAULT '{}'::jsonb,
  last_sequence BIGINT NOT NULL,
  PRIMARY KEY (tenant, user_id)
);
-- Un evento más viejo no pisa a uno más nuevo (el orden de entrega no está garantizado):
--   INSERT INTO mirror_user (...) VALUES (...)
--   ON CONFLICT (id) DO UPDATE SET ... WHERE mirror_user.last_sequence < EXCLUDED.last_sequence;
`;
