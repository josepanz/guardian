# 14. Eventos de negocio (webhooks)

guardian avisa a tu sistema de lo que pasa con las personas usuarias (alta, baja, bloqueo, cambio de contraseña, MFA, roles) llamando a un endpoint tuyo, **firmado**, con **reintentos** y un **identificador de evento estable** para que lo proceses una sola vez. Este capítulo es el contrato completo: lo que guardian garantiza, lo que tu receptor debe hacer y cómo validar sin librerías propias.

Lo que se configura (URL, eventos, reintentos, clave de firma) está en [4b §19](04b-api-administracion.md); la pantalla, en [6](06-pantallas.md); las variables del despachador, en [3.12.1](03-configuracion.md); la operación, en [12](12-operacion.md).

## 14.1 Garantías, de un vistazo

| Tema             | Garantía de guardian                                                                                                      | Qué hace tu receptor                                                        |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| Entrega          | **Al menos una vez**: el mismo evento puede llegar más de una vez (reintento, reentrega manual).                          | Deduplicar por `id` del evento                                              |
| Atomicidad       | El evento se guarda en la **misma transacción** que el cambio (outbox): si el cambio se confirma, el aviso existe.        | Nada                                                                        |
| Autenticidad     | Cada intento va firmado con GRS-1 (HMAC-SHA256) con una clave por endpoint, nonce nuevo y marca de tiempo.                | Verificar la firma **antes** de leer el cuerpo                              |
| Reintentos       | Solo ante fallos transitorios, con espera creciente (ver 14.5). Agotados, queda en **dead-letter** y se puede reentregar. | Responder 2xx cuando lo guardó; 5xx o 429 para pedir que se reintente       |
| Orden            | **No garantizado.**                                                                                                       | Usar `occurredAt` y `sequence`; no suponer que `user.created` llega primero |
| Datos personales | Solo ids públicos y los datos mínimos de la tabla 14.3 (el correo viaja únicamente en `user.created`).                    | Tratar el cuerpo como dato personal                                         |
| Secretos         | El cuerpo **nunca** lleva hashes de contraseña, secretos, tokens ni códigos.                                              | Nada                                                                        |

## 14.2 Cómo viaja un evento

```mermaid
sequenceDiagram
    participant D as Operación de dominio
    participant DB as PostgreSQL
    participant W as Despachador
    participant R as Tu receptor
    D->>DB: cambio y evento en la misma transacción
    Note over DB: webhook_event y una webhook_delivery por endpoint suscripto
    loop cada WEBHOOKS_DISPATCH_INTERVAL_MS
        W->>DB: reclama entregas vencidas (lease)
        W->>R: POST firmado, intento n
        alt 2xx
            R-->>W: 204
            W->>DB: delivered
        else transitorio (red, 408, 425, 429, 5xx)
            R-->>W: 503
            W->>DB: pending con próximo intento (backoff)
        else permanente (4xx) o reintentos agotados
            R-->>W: 404
            W->>DB: failed (dead-letter)
        end
    end
```

El evento se **suscribe al escribirlo**: solo los endpoints `active` y no borrados en ese momento reciben una entrega. Si no hay ninguno suscripto, no se escribe nada. Un endpoint pausado o inhabilitado **no recibe eventos nuevos**; las entregas que ya estaban pendientes esperan (se revisan cada minuto, sin gastar intentos) hasta que se reactive o se purguen. Un endpoint borrado descarta sus pendientes (`discarded`).

## 14.3 El cuerpo y el catálogo

El cuerpo es JSON (`Content-Type: application/json`) con este sobre; **ningún campo se omite**:

```json
{
  "id": "0198f3c4-6b0e-7c11-9d2a-5f3e1a7b9c01",
  "type": "user.created",
  "version": 1,
  "occurredAt": "2026-12-20T14:03:11.482Z",
  "sequence": 1042,
  "tenant": "k3Zp9mQx2LwTn8VbYd4Rs",
  "data": {
    "id": "Hq7yXc2VnT0aPbLm9RkWe",
    "email": "ana@example.com",
    "displayName": "Ana",
    "status": "active",
    "emailVerified": false,
    "origin": "admin"
  }
}
```

| Campo        | Significado                                                                                                                                             |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `id`         | UUID del evento. **Estable** en todos los intentos y reentregas. Es la clave de deduplicación.                                                          |
| `type`       | Uno de la tabla siguiente (o `webhook.test`).                                                                                                           |
| `version`    | Versión del esquema de `data` de ese `type`. Agregar campos opcionales no la sube; quitar o cambiar uno, sí.                                            |
| `occurredAt` | Momento del cambio (ISO 8601, UTC).                                                                                                                     |
| `sequence`   | Número de emisión, creciente pero **con huecos** (otros tenants y eventos sin suscriptores lo consumen). Sirve para ordenar, no para detectar pérdidas. |
| `tenant`     | `publicId` del tenant.                                                                                                                                  |
| `data`       | Cuerpo propio del evento (tabla siguiente). `id` es el `publicId` del usuario.                                                                          |

**Catálogo cerrado (versión 1).** El alta y la edición del webhook rechazan (**422** `WEBHOOK_INVALID`, razones `events`, `events.unknown`, `events.duplicate`) todo lo que no esté aquí. Los comodines `user.*` y `role.*` suscriben toda la familia, incluidos los tipos que se agreguen más adelante. `GET /v1/admin/tenants/:t/webhooks/events` devuelve este catálogo (lo usa la pantalla).

| Evento                  | Cuándo se emite                                                                                                                                                                   | `data`                                                                                                                                                                                                         | Datos personales       |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------- |
| `user.created`          | Alta por administración (`origin: "admin"`), importación masiva (`"import"`), autoregistro (`"self_registration"`) o JIT (`"jit"`)                                                | `id`, `email`, `displayName`, `status`, `emailVerified`, `origin`, `attributes`                                                                                                                                | `email`, `displayName` |
| `user.updated`          | Un administrador, la propia persona (`/v1/me/attributes`) o una regla `map` cambian `displayName`, `status` o los atributos extensibles                                           | `id`, `changes` (lista: `displayName`, `status`), `status`                                                                                                                                                     | no                     |
| `user.deleted`          | Borrado lógico por administración                                                                                                                                                 | `id`                                                                                                                                                                                                           | no                     |
| `user.disabled`         | El usuario pasa a `disabled`: un administrador lo deshabilita (`reason: "admin"`) o lo borra estando activo (`"deleted"`). Se emite **además** de `user.updated` / `user.deleted` | `id`, `reason`, `at` (ISO 8601)                                                                                                                                                                                | no                     |
| `user.enabled`          | Un administrador vuelve a `active` un usuario `disabled` (`reason: "admin"`). Se emite **además** de `user.updated`                                                               | `id`, `reason`, `at` (ISO 8601)                                                                                                                                                                                | no                     |
| `user.restored`         | Restauración (vuelve `disabled`)                                                                                                                                                  | `id`, `status`                                                                                                                                                                                                 | no                     |
| `user.locked`           | El login supera `LOGIN_MAX_FAILED_ATTEMPTS` y la cuenta se bloquea (una vez por bloqueo)                                                                                          | `id`, `lockedUntil` (ISO 8601)                                                                                                                                                                                 | no                     |
| `user.unlocked`         | Se quita un bloqueo vigente: hoy, al confirmar un reset de contraseña (`reason: "password_reset"`)                                                                                | `id`, `reason`                                                                                                                                                                                                 | no                     |
| `user.email_verified`   | La persona confirma su correo (activa la cuenta pendiente)                                                                                                                        | `id`, `status`                                                                                                                                                                                                 | no                     |
| `user.password_changed` | Reset por enlace (`via: "reset"`) o cambio desde "Mi cuenta" (`via: "self_service"`)                                                                                              | `id`, `via`                                                                                                                                                                                                    | no                     |
| `user.mfa_enrolled`     | Se activa un factor MFA (`factor`: `totp`, `email`, `sms` o `webauthn`)                                                                                                           | `id`, `factor`                                                                                                                                                                                                 | no                     |
| `user.mfa_removed`      | La persona elimina un factor desde "Mi cuenta"                                                                                                                                    | `id`, `factor`                                                                                                                                                                                                 | no                     |
| `user.roles_changed`    | Se asigna o quita un rol (`change`: `assigned`, `unassigned`) o se quitan todos al sacarla del tenant (`all_removed`); también por JIT                                            | `id`, `change`, `roleId`, `roleName` (`null` con `all_removed`)                                                                                                                                                | no                     |
| `role.changed`          | Un rol se crea, edita (nombre, descripción, estado, privilegiado, permisos o su política MFA por rol del tenant), borra o restaura                                                | `id` (público del rol), `name`, `change` (`created`, `updated`, `deleted`, `restored`), `attributes` (atributos extensibles del rol), `permissions` (claves resultantes; `[]` si `deleted` o `restored`), `at` | no                     |
| `membership.changed`    | Una persona se suma a un tenant (`added`), se quita (`removed`) o cambian los atributos de su membresía (`updated`)                                                               | `userId` (público de la persona), `change`, `attributes` (atributos extensibles de la membresía; `{}` si `removed`), `at`                                                                                      | sí (los `pii`)         |
| `consent.accepted`      | La persona acepta la versión vigente de un documento legal obligatorio: en el login (`terms`) o al crear la cuenta (una fila y un evento por documento, en la misma transacción)  | `id`, `documentType` (`terms` o `privacy`), `documentId`, `version`, `acceptedAt` (ISO 8601)                                                                                                                   | no                     |
| `session.revoked`       | Se revoca una sesión, por **cualquier** camino (tabla de motivos abajo), en la misma transacción que la revocación                                                                | `sessionId`, `userId`, `clientId` (solo si la sesión tiene cliente), `reason`, `at` (ISO 8601)                                                                                                                 | no                     |
| `webhook.test`          | Lo envía el botón "Enviar prueba" (solo a ese endpoint, sin importar su suscripción)                                                                                              | `message`                                                                                                                                                                                                      | no                     |

`consent.accepted` (oleada 19d) lleva `id` = el `publicId` de la persona (y es el `subject` del evento), `documentId` = el id público del documento legal (el mismo de la API de administración, [4b.23](04b-api-administracion.md#23-documentos-legales-y-aceptación-de-términos-por-tenant-oleada-19d)) y la versión aceptada: **sin correo ni nombre** (para eso consultás la API de administración con el permiso `legal:users`). No tiene comodín de familia: se suscribe por su nombre exacto. Es el evento para sincronizar el consentimiento legal con un CRM o un archivo de cumplimiento.

`user.disabled` y `user.enabled` (oleada 21a) son eventos propios, no alias: se emiten **además** de `user.updated` (que sigue llevando `changes: ["status"]`), una sola vez por cambio real de estado (repetir `disabled` sobre un usuario ya deshabilitado no emite). Hoy el estado solo lo cambia la administración (editar o borrar); por eso `reason` es `admin` o `deleted`. Restaurar un usuario lo deja `disabled` pero no emite `user.disabled` (ya lo estaba; ver `user.restored`). El comodín `user.*` los cubre.

`role.changed` (oleada 21a) avisa de que **lo que un rol concede cambió**, sin decir a quién: lleva el `publicId` del rol, el nombre, el tipo de cambio y la lista **resultante** de claves de permiso. **No hay usuarios ni datos personales**. Crear, editar y reemplazar permisos emiten `created` / `updated`; borrar, `deleted` (con `permissions: []`: el borrado quita asignaciones y permisos); restaurar, `restored` (con `permissions: []`: restaurar no repone nada). La política MFA por rol vive en `settings.mfa.roles` del tenant (clave: nombre del rol): al cambiarla por `PATCH /v1/admin/tenants/:t`, cada rol cuya política difiere emite `updated`. El comodín `role.*` los cubre.

`membership.changed` (oleada 22) cubre la **membresía** de una persona en un tenant (la que se gestiona en `.../memberships`): `added`, `updated` (cambiaron sus atributos extensibles) o `removed`. El `subject` es el `publicId` de la persona. No se emite al crear a la persona en su tenant de origen (para eso está `user.created`). Lo cubre el comodín `membership.*`.

**Atributos extensibles en los eventos** (oleada 22). `user.created`, `user.updated`, `role.changed` y `membership.changed` llevan `attributes`: **solo las claves declaradas** por el tenant, con su valor validado. No existe un filtro por endpoint: **los campos marcados `pii` viajan igual**, así que el receptor debe tratar `attributes` como dato personal (columna "Datos personales" de la tabla). Ver [15.2.7](15-extender-guardian.md).

Ejemplo de `role.changed`:

```json
{
  "id": "4c1f0e9a-7d2b-4b1e-9a55-3f6d2b8e7c10",
  "type": "role.changed",
  "version": 1,
  "occurredAt": "2027-01-05T14:03:22.114Z",
  "sequence": 413,
  "tenant": "t-demo",
  "data": {
    "id": "Rk9pQe3rWl1uVn5xTb0yA",
    "name": "soporte",
    "change": "updated",
    "permissions": ["roles:read", "users:read"],
    "at": "2027-01-05T14:03:22.114Z"
  }
}
```

Y de `user.disabled`:

```json
{
  "id": "7a2d9c41-0b5e-4f3a-8c17-5e9d1a6b2f33",
  "type": "user.disabled",
  "version": 1,
  "occurredAt": "2027-01-05T14:03:22.114Z",
  "sequence": 414,
  "tenant": "t-demo",
  "data": { "id": "Hq7yXc2VnT0aPbLm9RkWe", "reason": "admin", "at": "2027-01-05T14:03:22.114Z" }
}
```

### Resincronizar permisos en una app consumidora

Los tokens ya emitidos conservan los permisos con los que nacieron hasta que vencen: tu app no se entera sola de un cambio. La receta recomendada, de menor a mayor costo:

| Evento recibido      | Qué hacer en tu app                                                                                                                                                                                                   |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `user.disabled`      | Cortá el acceso ya: marcá al usuario (`id`) como deshabilitado, cerrá sus sesiones propias y rechazá sus tokens aunque no hayan vencido (lista de denegación por `sub` hasta el vencimiento máximo del access token). |
| `user.enabled`       | Quitá la marca; el usuario deberá iniciar sesión de nuevo.                                                                                                                                                            |
| `session.revoked`    | Cerrá la sesión propia asociada a `sessionId` (o a `userId` + `clientId`).                                                                                                                                            |
| `user.roles_changed` | Invalidá la caché de permisos del usuario `id` y, si ya no debería tener acceso, cerrá su sesión para que el próximo login traiga el token nuevo.                                                                     |
| `role.changed`       | Invalidá la caché de permisos **de todos los usuarios con ese rol** (`name`/`id`) y, si guardás una copia de los permisos del rol, reemplazala por `permissions`.                                                     |

Reglas prácticas: tratá todo evento como **pista, no como verdad** (puede llegar tarde o desordenado, ver [14.6](#146-idempotencia-y-orden)); ante la duda, consultá el estado actual por la API de administración (`GET .../users/:id`, `GET .../roles/:id`) y aplicá "último gana" por `occurredAt`. Si tu app valida los tokens con las claves públicas y no guarda estado, acortá la vida del access token y usá estos eventos solo para cortar sesiones.

`session.revoked` (oleada 20a) avisa a tu sistema de que una sesión dejó de valer: es el evento para cerrar la sesión propia de tu aplicación o alertar de un cierre inesperado. Lleva `sessionId` (el `sid` público de los tokens), `userId` (el `publicId` de la persona, también el `subject` del evento), `clientId` (el `client_id` del protocolo, si la sesión nació en un cliente) y `reason`. **No hay `id` ni datos personales**, y nunca IP, user-agent ni tokens. Se emite **una vez por sesión** realmente revocada: revocar otra vez una sesión que ya estaba revocada no genera un evento nuevo. No hay comodín de familia: se suscribe por su nombre exacto.

| `reason`             | Camino que revocó la sesión                                                                                                                                 |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `user`               | La persona, desde "Mi cuenta": cierra una sesión o "cerrar las demás" (`DELETE /v1/me/sessions/:id`, `revoke-others`)                                       |
| `admin`              | Un administrador desactiva o borra al usuario (se revocan todas sus sesiones)                                                                               |
| `logout`             | Cierre de sesión: RP-initiated (`GET /oauth2/logout`), logout BFF o de la interacción de login                                                              |
| `reuse_detected`     | Reuso de un código de autorización ya canjeado o de un refresh token ya rotado (se revoca la sesión entera)                                                 |
| `password_changed`   | Cambio de contraseña desde "Mi cuenta" (revoca las otras) o reset por enlace (revoca todas)                                                                 |
| `token_revoked`      | El cliente revoca un refresh token por RFC 7009 (`POST /oauth2/revoke`): cae la sesión ligada                                                               |
| `consent_denied`     | La persona deniega el consentimiento o los términos en la pantalla de consentimiento                                                                        |
| `federation_revoked` | Apple avisó (notificación server-to-server) que la persona revocó el consentimiento o borró su cuenta: se desvincula la identidad y caen todas sus sesiones |

Ejemplo del cuerpo recibido:

```json
{
  "id": "0b6f6a35-6d41-4cf4-9c52-0e3f8b6e2a11",
  "type": "session.revoked",
  "version": 1,
  "occurredAt": "2027-01-05T14:03:22.114Z",
  "sequence": 412,
  "tenant": "t-demo",
  "data": {
    "sessionId": "Zk3pQe8rWl1uVn5xTb0yA",
    "userId": "Hq7yXc2VnT0aPbLm9RkWe",
    "clientId": "app-web",
    "reason": "reuse_detected",
    "at": "2027-01-05T14:03:22.114Z"
  }
}
```

Alcance: el evento cubre las sesiones OAuth (las del `sid` de los tokens). Las cookies de sesión de navegador del login (SSO) se revocan junto con ellas en el logout y en el cambio de contraseña, pero no generan un evento aparte. La expiración natural de una sesión tampoco es una revocación y no emite nada.

## 14.4 Cabeceras y firma

Cada intento es un `POST` a la URL del endpoint con estas cabeceras:

| Cabecera                    | Valor                                                                                    |
| --------------------------- | ---------------------------------------------------------------------------------------- |
| `Content-Type`              | `application/json`                                                                       |
| `Guardian-Event-Id`         | El `id` del evento (igual al del cuerpo)                                                 |
| `Guardian-Event-Type`       | El `type` del evento (igual al del cuerpo)                                               |
| `Guardian-Delivery-Attempt` | Número de intento de **esta entrega**: 1, 2, 3... (una reentrega vuelve a 1)             |
| `Authorization`             | Firma GRS-1: `GRS1-HMAC-SHA256 kid=<kid>,ts=<s>,nonce=<b64u>,headers=<lista>,sig=<b64u>` |

La firma **cubre** `host`, `content-type`, las tres `Guardian-*` y el hash SHA-256 del cuerpo, así que nadie puede reetiquetar un evento en tránsito. Cada intento usa un nonce nuevo (un reintento nunca es un replay). El `kid` es `v<versión de master key>.<endpointId>` (o `...g<n>` si rotaste la clave) y la clave HMAC es la que se mostró **una sola vez** al crear o rotar el webhook. Detalles de GRS-1: [5](05-flujos.md) y `spec/GRS-1.md`.

Tu receptor debe, en este orden: (1) verificar la firma y el reloj (±300 s) y consumir el nonce; (2) comprobar que las `Guardian-*` están firmadas y coinciden con el cuerpo; (3) deduplicar por `id`; (4) procesar; (5) responder rápido.

## 14.5 Respuestas, reintentos y tiempos

| Tu respuesta                                            | Qué hace guardian                                                                                                        |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `2xx` (o `3xx`: no se siguen redirecciones)             | `delivered`. Fin.                                                                                                        |
| `408`, `425`, `429`, `5xx`, timeout o red               | Reintenta con espera creciente. Respeta `Retry-After` (acotado por `backoffMaxMs`).                                      |
| Otro `4xx` (400, 401, 403, 404, 410, 422...)            | **Permanente**: `failed` sin reintentar. Corregí el receptor y **reentregá**.                                            |
| Host fuera de `OUTBOUND_ALLOWED_HOSTS`                  | `failed` (`HOST_NOT_ALLOWED`): no sale nunca a un host no permitido.                                                     |
| Destino con IP no pública (loopback, privada, metadata) | `failed` (`DESTINATION_NOT_ALLOWED`): anti-SSRF por IP ([12.12](12-operacion.md#1212-salida-a-la-red-anti-ssrf-por-ip)). |
| Circuito abierto hacia tu host                          | No gasta intento: se revisa cuando el circuito se enfría (`OUTBOUND_BREAKER_COOLDOWN_SECONDS`).                          |

El tiempo de espera tras el intento `n` es `min(backoffMaxMs, backoffBaseMs × 2^(n-1))` con "equal jitter" (entre la mitad y el total). Con los valores por defecto del webhook (`backoffBaseMs` 500, `backoffMaxMs` 30000, `maxRetries` 5):

| Intento | Espera hasta el siguiente (aprox.)      |
| ------- | --------------------------------------- |
| 1       | 0,25 a 0,5 s                            |
| 2       | 0,5 a 1 s                               |
| 3       | 1 a 2 s                                 |
| 4       | 2 a 4 s                                 |
| 5       | 4 a 8 s                                 |
| 6       | agotado: `failed` (`RETRIES_EXHAUSTED`) |

Hay `maxRetries + 1` intentos en total. El despachador mira la cola cada `WEBHOOKS_DISPATCH_INTERVAL_MS` (5 s por defecto), así que esa es la **resolución** real: una espera de 0,5 s se cumple en el siguiente ciclo. Si tu receptor puede estar caído por horas, subí `backoffBaseMs`/`backoffMaxMs`/`maxRetries` del webhook (máximos 60000, 300000 y 10) o contá con la **reentrega** (14.7); el historial se conserva `WEBHOOKS_RETENTION_DAYS` (30 por defecto).

## 14.6 Idempotencia y orden

- **Deduplicá por `id`.** Es el mismo en todos los intentos y en las reentregas. Lo más robusto es una tabla con `UNIQUE(event_id)` insertada **en la misma transacción** que tu cambio: si el insert falla por duplicado, ya lo procesaste, respondé 2xx.
- **Respondé 2xx también a un duplicado** (no 409): para guardian un 4xx es un fallo permanente.
- **No supongas orden.** Dos eventos del mismo usuario pueden llegar al revés (un reintento del primero puede cruzarse con el segundo). Aplicá "último gana" por `occurredAt` (o `sequence`) o consultá el estado actual a guardian cuando importe.
- Una entrega puede llegar **después de varios minutos** de ocurrido el cambio; `occurredAt` es el momento real.
- Si tu procesamiento falla tras reservar el `id`, liberalo (`release()` en el helper) o respondé 5xx para que el reintento entre de nuevo.

## 14.7 Reentrega, prueba y dead-letter

- **Dead-letter**: una entrega `failed` queda en el historial (`GET .../webhooks/:id/deliveries?status=failed`) con el último estado HTTP y un **código estable** del fallo (`HTTP_404`, `TIMEOUT`, `NETWORK`, `RETRIES_EXHAUSTED`, `HOST_NOT_ALLOWED`...), nunca el texto de tu respuesta.
- **Reentregar** (`POST .../deliveries/:deliveryId/redeliver`, `webhooks:update`): crea una entrega **nueva del mismo evento** (mismo `id`) con el contador de intentos en cero. Tu deduplicación decide qué hacer si ya lo procesó. Requiere el endpoint `active` (409 si no).
- **Enviar prueba** (`POST .../webhooks/:id/test`): un evento `webhook.test` solo a ese endpoint, para verificar URL, allowlist y firma. Requiere el endpoint `active`.
- Ver el detalle (`GET .../deliveries/:deliveryId`) muestra metadatos y el cuerpo del evento (lo que recibe tu endpoint), **nunca** la firma ni las cabeceras. Reentregar y probar quedan auditados (`WEBHOOK_REDELIVERED`, `WEBHOOK_TEST_SENT`).

## 14.8 Receptor en Node con el helper

`verifyWebhook` (en `@josepanz/guardian-core`) hace los pasos 1 a 3 de 14.4. Necesita el **cuerpo crudo** (`express.raw`), las dos claves mientras rotás y un almacén de nonces compartido en producción (`RedisNonceStore`).

```ts
import express from "express";
import {
  MemoryNonceStore,
  MemoryWebhookEventStore,
  GuardianError,
  b64uDecode,
  verifyWebhook,
} from "@josepanz/guardian-core";

// La clave se muestra UNA vez al crear o rotar el webhook; guardala como secreto.
const KEYS = new Map<string, Uint8Array>([
  [
    process.env.GUARDIAN_WEBHOOK_KID ?? "v1.wh_demo",
    b64uDecode(process.env.GUARDIAN_WEBHOOK_KEY ?? ""),
  ],
]);
const nonces = new MemoryNonceStore(() => Math.floor(Date.now() / 1000)); // producción: RedisNonceStore
const events = new MemoryWebhookEventStore(); // producción: tabla con UNIQUE(event_id) o Redis SET NX

const app = express();
app.post(
  "/hooks/guardian",
  express.raw({ type: "application/json", limit: "256kb" }),
  async (req, res) => {
    try {
      const hook = await verifyWebhook({
        target: req.originalUrl,
        headers: req.headers,
        body: req.body as Buffer,
        keys: (kid) => {
          const key = KEYS.get(kid);
          return key === undefined ? undefined : { alg: "hmac", key };
        },
        nonceStore: nonces,
        events,
      });
      if (hook.duplicate) {
        res.status(204).end(); // ya procesado: 2xx, no 409
        return;
      }
      try {
        switch (hook.event.type) {
          case "user.created":
            // crear o vincular la cuenta local por hook.event.data.id
            break;
          case "user.deleted":
            // desactivar la cuenta local
            break;
          default:
            break; // tipos que no usás: respondé 2xx igual
        }
        res.status(204).end();
      } catch {
        await hook.release(); // que el reintento vuelva a entrar
        res.status(500).end();
      }
    } catch (e) {
      const code = e instanceof GuardianError ? e.code : "ERROR";
      res
        .status(code === "STORE_UNAVAILABLE" ? 503 : code.startsWith("WEBHOOK_") ? 400 : 401)
        .end();
    }
  },
);
app.listen(3000);
```

Con Nest o cualquier otro framework es lo mismo: lo único que importa es pasar los **bytes crudos** del cuerpo (si lo parseás a objeto y lo volvés a serializar, la firma no coincide).

## 14.9 Receptor en Node sin librerías (solo `node:crypto`)

Para validar desde cualquier backend sin depender de `@josepanz/guardian-*`: GRS-1 con HMAC es un HMAC-SHA256 sobre un texto canónico. Este receptor mínimo asume lo que garantiza el alta del webhook (la URL **no lleva query**) y una ruta sin caracteres escapados; si tu ruta tiene `%`, normalizá según `spec/GRS-1.md` §2.

```ts
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";

const KEY = Buffer.from(process.env.GUARDIAN_WEBHOOK_KEY ?? "", "base64url");
const KID = process.env.GUARDIAN_WEBHOOK_KID ?? "v1.wh_demo";
const REQUIRED = [
  "host",
  "content-type",
  "guardian-event-id",
  "guardian-event-type",
  "guardian-delivery-attempt",
];
const seenNonces = new Map<string, number>(); // producción: Redis SET NX con TTL de 600 s
const seenEvents = new Set<string>(); // producción: tabla con UNIQUE(event_id)

/** Devuelve el motivo del rechazo o `undefined` si la firma es válida. */
function check(
  method: string,
  path: string,
  headers: Record<string, string | undefined>,
  body: Buffer,
): string | undefined {
  const auth = headers.authorization ?? "";
  const m = /^GRS1-HMAC-SHA256 kid=([^,]+),ts=(\d+),nonce=([^,]+),headers=([^,]+),sig=(.+)$/.exec(
    auth,
  );
  if (m === null) return "AUTHORIZATION";
  const [, kid = "", ts = "0", nonce = "", list = "", sig = ""] = m;
  const names = list.split(";");
  if (kid !== KID || !REQUIRED.every((n) => names.includes(n))) return "KID_OR_HEADERS";
  if (Math.abs(Date.now() / 1000 - Number(ts)) > 300) return "CLOCK";
  const lines = names.map((n) => `${n}:${(headers[n] ?? "").trim()}`);
  const canonical = [
    "GRS1",
    method,
    path,
    "",
    lines.join("\n"),
    ts,
    nonce,
    createHash("sha256").update(body).digest("hex"),
  ].join("\n");
  const expected = createHmac("sha256", KEY).update(canonical, "utf8").digest();
  const given = Buffer.from(sig, "base64url");
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) return "SIGNATURE";
  // anti-replay: el nonce solo se consume DESPUÉS de verificar la firma
  const now = Date.now() / 1000;
  for (const [k, exp] of seenNonces) if (exp < now) seenNonces.delete(k);
  if (seenNonces.has(`${kid}:${nonce}`)) return "REPLAY";
  seenNonces.set(`${kid}:${nonce}`, now + 600);
  return undefined;
}

createServer((req, res) => {
  const chunks: Buffer[] = [];
  req.on("data", (c: Buffer) => chunks.push(c));
  req.on("end", () => {
    const body = Buffer.concat(chunks);
    const headers: Record<string, string | undefined> = {};
    for (const [k, v] of Object.entries(req.headers))
      headers[k] = Array.isArray(v) ? v.join(",") : v;
    const bad = check(req.method ?? "", (req.url ?? "/").split("?")[0] ?? "/", headers, body);
    if (bad !== undefined) {
      res.writeHead(401).end();
      return;
    }
    const event = JSON.parse(body.toString("utf8")) as { id: string; type: string };
    if (
      event.id !== headers["guardian-event-id"] ||
      event.type !== headers["guardian-event-type"]
    ) {
      res.writeHead(400).end();
      return;
    }
    if (!seenEvents.has(event.id)) {
      seenEvents.add(event.id);
      // procesar event.type y event.data
    }
    res.writeHead(204).end();
  });
}).listen(3000);
```

## 14.10 Receptor en Java con `WebhookVerifier`

En Java usá `WebhookVerifier` (`io.github.josepanz.guardian.core.webhook`, core, Java 8): hace lo mismo que `verifyWebhook` de Node y en el mismo orden (firma GRS-1 y reloj, cabeceras `Guardian-Event-*` **firmadas** y coherentes con el cuerpo, forma del sobre, deduplicación por `id`). La comparación de la firma es en tiempo constante y una firma inválida **no** consume el nonce. Sus pruebas usan una entrega firmada por el código Node (`signRequest`), así que lo que firma guardian es lo que verifica la librería. Para producción pasale un `NonceStore` y un `WebhookEventStore` compartidos entre réplicas (Redis `SET NX` o una tabla con `UNIQUE(event_id)`); `MemoryNonceStore` y `MemoryWebhookEventStore` son por proceso.

```java
import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.grs.Grs1Key;
import io.github.josepanz.guardian.core.grs.MemoryNonceStore;
import io.github.josepanz.guardian.core.webhook.MemoryWebhookEventStore;
import io.github.josepanz.guardian.core.webhook.VerifiedWebhook;
import io.github.josepanz.guardian.core.webhook.WebhookVerifier;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class GuardianWebhookServlet extends HttpServlet {
  private final WebhookVerifier verifier;

  public GuardianWebhookServlet() {
    byte[] key = Base64.getUrlDecoder().decode(System.getenv("GUARDIAN_WEBHOOK_KEY"));
    Map<String, Grs1Key> keys = new HashMap<String, Grs1Key>();
    keys.put(System.getenv("GUARDIAN_WEBHOOK_KID"), Grs1Key.hmac(key)); // al rotar, registrá las dos
    this.verifier =
        new WebhookVerifier(
            keys,
            300,
            new MemoryNonceStore(), // producción: un NonceStore compartido
            new MemoryWebhookEventStore(), // producción: un WebhookEventStore compartido
            WebhookVerifier.DEFAULT_DEDUPE_TTL_SECONDS);
  }

  @Override
  protected void doPost(HttpServletRequest req, HttpServletResponse res) throws IOException {
    byte[] body = readAll(req.getInputStream()); // bytes CRUDOS: la firma cubre su hash
    List<String[]> headers = new ArrayList<String[]>();
    for (Enumeration<String> names = req.getHeaderNames(); names.hasMoreElements(); ) {
      String name = names.nextElement();
      headers.add(new String[] {name, req.getHeader(name)});
    }
    VerifiedWebhook event;
    try {
      event =
          verifier.verify(
              "POST", req.getRequestURI(), headers, body, System.currentTimeMillis() / 1000L);
    } catch (GuardianException e) {
      String code = e.getCode();
      res.setStatus(
          "STORE_UNAVAILABLE".equals(code)
              ? 503
              : code.startsWith("WEBHOOK_BAD") || "WEBHOOK_EVENT_MISMATCH".equals(code) ? 400 : 401);
      return;
    }
    if (!event.duplicate()) {
      try {
        // procesar event.type(), event.data()...
      } catch (RuntimeException e) {
        event.release(); // que el reintento del emisor vuelva a entrar
        res.setStatus(500);
        return;
      }
    }
    res.setStatus(204); // un duplicado también responde 2xx
  }

  private static byte[] readAll(InputStream in) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] buffer = new byte[4096];
    for (int n = in.read(buffer); n >= 0; n = in.read(buffer)) {
      out.write(buffer, 0, n);
    }
    return out.toByteArray();
  }
}
```

Los códigos de `GuardianException.getCode()` son los de GRS-1 (`MISSING_AUTHORIZATION`, `UNKNOWN_KID`, `TS_OUT_OF_SKEW`, `INVALID_SIGNATURE`, `REPLAYED_NONCE`...) más `WEBHOOK_HEADERS_NOT_SIGNED`, `WEBHOOK_BAD_BODY`, `WEBHOOK_EVENT_MISMATCH` y `STORE_UNAVAILABLE`: **401** a los de firma, **400** a los del cuerpo, **503** ante el store. `VerifiedWebhook` expone `id()`, `type()`, `version()`, `occurredAt()`, `sequence()`, `tenant()`, `data()` (mapa inmutable), `attempt()`, `duplicate()` y `release()`. Si no querés la librería, el receptor sin dependencias en [14.9](#149-receptor-en-node-sin-librerías-solo-nodecrypto) (Node) y en [PHP](10-modos-de-integracion.md#1089-php-solo-openssl-sin-librerías) usa el mismo texto canónico.

## 14.11 Rotar la clave del webhook sin perder eventos

`POST .../webhooks/:id/rotate-secret` sube la generación y las entregas **siguientes** se firman con la clave nueva (`kid` termina en `.g<n>`). No hay gracia del lado de guardian: registrá **las dos claves** en tu receptor (el `keys` de `verifyWebhook`, o el mapa `kid -> clave` del verificador Java) antes de rotar, rotá y retirá la vieja cuando el historial de entregas pendientes (`status=pending`) esté vacío. Restaurar un webhook también rota la clave.

## 14.12 Operación y seguridad

- **Qué mirar**: entregas `failed` (dead-letter) y la antigüedad de la entrega `pending` más vieja; consultas y umbrales en [12.2](12-operacion.md). Las mismas señales salen como métricas OpenTelemetry (`guardian.webhook.deliveries`, `guardian.webhook.attempts`, `guardian.webhook.attempt.duration`, `guardian.webhook.pending`, `guardian.webhook.oldest_pending_age`; tabla y alertas en [12](12-operacion.md)), sin endpoint ni URL en las etiquetas. El estado HTTP y la fecha de la última entrega de cada endpoint se ven en la lista de webhooks.
- **Réplicas**: cada entrega se reclama con un lease (compare-and-set sobre estado, intentos, próximo intento y `locked_until`): dos réplicas no entregan lo mismo a la vez. Un proceso caído suelta el lease al vencer (60 s) y otra réplica retoma; por eso la entrega es "al menos una vez".
- **Despacho dedicado**: `WEBHOOKS_DISPATCH_ENABLED=false` en los pods de API y `true` en uno o más pods dedicados. Los eventos se escriben igual desde todos.
- **Retención**: `WEBHOOKS_RETENTION_DAYS` (30). La purga borra entregas más viejas (sea cual sea su estado) y luego los eventos sin entregas.
- **Datos personales**: el correo y el nombre de `user.created` viajan al receptor y quedan en `webhook_event.payload` hasta la purga. La tabla es operativa (sin trigger de auditoría de datos) y su contenido no incluye hashes, secretos ni tokens. Si tu política exige no copiar el correo, suscribite a los demás eventos y consultá la persona por `id`.
- **Puntos sin transacción**: `user.mfa_enrolled` y `user.mfa_removed` se escriben **justo después** del cambio (el factor se activa en un paso previo): si la base falla en ese instante, el aviso se pierde sin afectar la operación. El resto se escribe en la misma transacción.
