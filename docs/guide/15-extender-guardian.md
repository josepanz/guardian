# 15. Extender guardian sin tocar su código

Tu sistema casi siempre necesita **datos propios** sobre las personas, los roles o los clientes: el área de la persona, el centro de costo de una membresía, la criticidad de una API. Este capítulo explica cómo agregarlos **sin modificar el esquema de guardian ni su código**, en tres niveles, y cuándo conviene cada uno.

Lo que se configura por API está en [4b §25](04b-api-administracion.md#25-atributos-extensibles-por-tenant-oleada-22); la API de la propia persona, en [4a §8](04a-api-publica.md); las pantallas, en [6](06-pantallas.md); la operación del rol de solo lectura, en [12.13](12-operacion.md); los avisos firmados, en [14](14-eventos-webhooks.md).

## 15.1 Tres niveles, de un vistazo

| Nivel                         | Para qué                                                                        | Dónde viven tus datos                              | ¿Tocás código de guardian? | Esfuerzo |
| ----------------------------- | ------------------------------------------------------------------------------- | -------------------------------------------------- | -------------------------- | -------- |
| **1. Atributos extensibles**  | Campos simples (texto, número, fecha, opción, lista) que viajan con la entidad  | En la fila de guardian, columna `attributes` JSONB | No: se declaran por API    | Bajo     |
| **2. Misma base**             | Tus propias tablas que se **relacionan** con las de guardian, con consultas SQL | En **tu** esquema, en la misma base                | No                         | Medio    |
| **3. Base o servicio aparte** | Un sistema independiente que **sincroniza** lo que necesita de guardian         | En **tu** base o servicio                          | No                         | Medio    |

```mermaid
flowchart TD
    A[Necesito un dato propio sobre una entidad de guardian] --> B{Es un campo simple de la propia entidad}
    B -- Si --> C[Nivel 1 atributo extensible]
    B -- No --> D{Mi sistema comparte la base con guardian}
    D -- Si --> E[Nivel 2 mis tablas en mi esquema y vistas guardian_api]
    D -- No --> F[Nivel 3 webhooks firmados y consultas M2M]
    C --> G{Lo necesito en el token}
    G -- Si --> H[Declarar claim y scope en el campo]
    G -- No --> I[Leerlo por API o vistas]
```

Se combinan: lo habitual es un par de atributos en el nivel 1 (los que el token o la consola deben conocer) y el resto de tu modelo en el nivel 2 o 3, **correlacionado por el identificador público de la persona** (el `sub` de sus tokens).

## 15.2 Nivel 1: atributos extensibles con esquema por tenant

### 15.2.1 Qué se puede extender y qué no

| Entidad (`entity`) | Tabla               | Dónde se editan los valores                                                         |
| ------------------ | ------------------- | ----------------------------------------------------------------------------------- |
| `user`             | `user`              | `.../users` (administración), `/v1/me/attributes` (la propia persona), alta pública |
| `tenant`           | `tenant`            | `PATCH /v1/admin/tenants/:tenantId`                                                 |
| `membership`       | `tenant_membership` | `PUT` y `PATCH .../memberships/:userId`                                             |
| `client`           | `client`            | `.../clients` (clientes OAuth)                                                      |
| `role`             | `role`              | `.../roles`                                                                         |
| `resource`         | `resource_server`   | `.../resources` (APIs)                                                              |

**Quedan cerradas** las tablas internas: sesiones, tokens, claves, auditoría, factores MFA, OTP, credenciales. Ahí no hay atributos ni se podrán agregar.

Cada entidad lleva una columna `attributes JSONB NOT NULL DEFAULT '{}'`. **Lo que se guarda lo decide el esquema que declarás por tenant** (las definiciones): una clave que no declaraste no entra, y un valor del tipo equivocado tampoco.

### 15.2.2 Definir un campo

Hace falta `attributes:write` (el rol `admin` de cada tenant trae `attributes:*`). Un ejemplo completo, un campo de texto obligatorio que además sale en el access token:

```bash
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/attribute-definitions" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "entity": "user",
    "key": "department",
    "label": { "es": "Área", "en": "Department", "pt": "Área" },
    "type": "string",
    "required": true,
    "maxLength": 40,
    "pattern": "[a-z][a-z-]*",
    "editableBy": "admin",
    "pii": false,
    "claim": { "name": "dept", "scope": "profile" }
  }'
```

| Propiedad      | Regla                                                                                                                                                                                                                                                        |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `entity`       | `user`, `tenant`, `membership`, `client`, `role` o `resource`. **Inmutable**.                                                                                                                                                                                |
| `key`          | `^[a-z][a-z0-9_]{0,39}$`. Prohibidas `__proto__`, `constructor`, `prototype` y los nombres estructurales (`id`, `public_id`, `tenant`, `tenant_id`, `attributes`, `ext`, `sub`, `iss`, `aud`, `roles`, `permissions`, `scope`, `amr`, `acr`). **Inmutable**. |
| `label`        | `{ es, en, pt }`, las tres obligatorias, hasta 80 caracteres sin control. Es lo que ven las pantallas.                                                                                                                                                       |
| `type`         | `string`, `number`, `integer`, `boolean`, `date` (`YYYY-MM-DD`), `enum` o `string_list`. **Inmutable**.                                                                                                                                                      |
| `required`     | Se exige al crear la entidad (y no se puede borrar el valor después).                                                                                                                                                                                        |
| `defaultValue` | Opcional; debe cumplir el tipo. Se aplica al crear.                                                                                                                                                                                                          |
| `maxLength`    | 1 a 1000, solo `string` y `string_list` (en la lista, por ítem).                                                                                                                                                                                             |
| `min`, `max`   | Solo `number` e `integer`; `min <= max`.                                                                                                                                                                                                                     |
| `pattern`      | Solo textos. **RE2** (tiempo lineal, sin retrocesos, lookaround ni backreferences) sobre el valor **completo**. Una expresión que no compila es 422.                                                                                                         |
| `options`      | Solo `enum`: de 1 a 50 textos distintos de hasta 100 caracteres.                                                                                                                                                                                             |
| `editableBy`   | `admin` (por defecto) o `self` (la propia persona; **solo `user`**).                                                                                                                                                                                         |
| `pii`          | Dato personal: sale enmascarado (`***`) en la auditoría de datos y en el CSV de la consola.                                                                                                                                                                  |
| `claim`        | `{ name, scope }` opcional: ver 15.2.5. El `name` debe estar en `GUARDIAN_MAPPED_CLAIMS_ALLOWED`.                                                                                                                                                            |

Tope de **50 campos por entidad y tenant**. Las definiciones tienen borrado lógico (`DELETE`), `POST .../:id/restore` y auditoría; la clave de un campo borrado se puede reutilizar (restaurar choca con **409** si otra definición viva ya la ocupa). Los valores guardados de un campo borrado **no se muestran ni se validan** (siguen en la fila por si se restaura).

### 15.2.3 Escribir valores

Los valores viajan dentro de los endpoints que ya existen de cada entidad, en el campo `attributes`:

```bash
# alta con atributos
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/users" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"email":"ana@example.com","attributes":{"department":"ventas"}}'

# parche: un campo con null se borra (salvo que sea obligatorio)
curl -sS -X PATCH "$ISSUER/v1/admin/tenants/$T/users/$USER" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"attributes":{"department":"compras","cost_center":null}}'
```

La validación es **estricta y del lado del servidor**; un valor inválido es **422** con `code: "ATTRIBUTES_INVALID"` y razones cerradas **por campo** (nombres de campo, nunca valores):

| Razón                  | Significa                                                                                            |
| ---------------------- | ---------------------------------------------------------------------------------------------------- |
| `<clave>.unknown`      | La clave no está declarada (o es una de las prohibidas)                                              |
| `<clave>.type`         | El valor no tiene el tipo declarado (o trae caracteres de control o sustitutos UTF-16 sueltos)       |
| `<clave>.required`     | Falta un campo obligatorio (o se intentó borrar)                                                     |
| `<clave>.maxLength`    | Texto más largo que el máximo (nunca más de 1000)                                                    |
| `<clave>.min` / `.max` | Fuera de rango                                                                                       |
| `<clave>.pattern`      | No cumple la expresión                                                                               |
| `<clave>.option`       | No es una de las opciones del `enum`                                                                 |
| `<clave>.items`        | Lista con más de 50 ítems                                                                            |
| `<clave>.readonly`     | La propia persona intentó editar un campo que no es `editableBy: self`                               |
| `attributes.tooLarge`  | La fila serializada pasa de **4 KiB**                                                                |
| `attributes.tooMany`   | Más de 50 claves en el parche                                                                        |
| `attributes.key`       | Una clave con forma no presentable (no se repite en el mensaje: evita inyección en logs y pantallas) |
| `attributes.type`      | `attributes` no es un objeto                                                                         |

Solo se aceptan **valores planos** (texto, número, booleano, fecha, opción) o **listas de textos**: un objeto anidado, una lista de objetos o una lista mixta dan `type`.

**Filtrar** personas por un atributo declarado: `GET .../users?attrKey=department&attrValue=ventas`. La clave debe estar declarada (si no, 422) y el valor se convierte al tipo del campo; en las listas, "contiene". La consulta es **parametrizada** (la clave nunca se interpola en SQL).

**Importación masiva** (`POST .../users/import`): cada fila acepta `attributes`; una fila con atributos inválidos se rechaza con `reason: "attributes_invalid"` y `fields` con las razones por campo. Ver [4b §5.0](04b-api-administracion.md).

**Consola.** La pantalla "Atributos" define los campos y muestra una **vista previa** del formulario; en cada entidad, el formulario se genera desde el esquema. La exportación CSV de personas agrega una columna por atributo (los `pii` salen `***`) y la importación acepta CSV con columnas `attr.<clave>`. Ver [6](06-pantallas.md).

### 15.2.4 Que la propia persona los edite

Un campo `editableBy: self` aparece en **Mi cuenta** y se edita con `PATCH /v1/me/attributes` (solo ese campo; los demás son de la administración: `<clave>.readonly`). Si además es `required`, el **alta pública** lo pide (`GET /v1/tenants/:slug/register-fields` lista los campos y `POST .../register` acepta `attributes`; falta uno: 422 `pais.required`, igual exista o no el correo). Ver [4a §8](04a-api-publica.md).

### 15.2.5 Leerlo en el token

Un campo con `claim: { name, scope }` viaja en el **access token** (y en `/userinfo`) **solo** si se cumplen las tres condiciones:

1. el nombre del claim está en la allowlist del servidor (`GUARDIAN_MAPPED_CLAIMS_ALLOWED`, vacía por defecto);
2. el cliente pidió el `scope` del campo (y el token lo trae);
3. la persona tiene valor, y ese valor sigue cumpliendo el tipo.

**El namespace es el claim `ext`.** Los atributos **nunca** salen como claims de primer nivel: van en un objeto `ext` que ningún claim estándar puede ocupar (`ext` es un nombre reservado) ni pisar. Así un atributo llamado `sub`, `roles` o `permissions` no puede alterar lo que firma guardian.

```bash
# 1) allowlist: variable de entorno del auth-server (cap. 3)
GUARDIAN_MAPPED_CLAIMS_ALLOWED=dept,level
# 2) el campo del ejemplo 15.2.2 ya declara claim { name: "dept", scope: "profile" }
# 3) el cliente pide el scope en el flujo normal: authorize con scope="openid profile" (cap. 5)
```

El access token decodificado:

```json
{
  "iss": "https://auth.example.com",
  "sub": "Hq7yXc2VnT0aPbLm9RkWe",
  "scope": "openid profile",
  "ext": { "dept": "ventas" }
}
```

El `id_token` **no** lleva atributos (no conoce el scope pedido): usá `/userinfo` o el access token. En tu API:

```ts
import { principalAttributes, attributeAs } from "@josepanz/guardian-core";
import type { Principal } from "@josepanz/guardian-core";

export function departmentOf(principal: Principal): string | undefined {
  // Solo valores planos o listas de textos, objeto sin prototipo; el resto se descarta
  return attributeAs.string(principalAttributes(principal), "dept");
}
```

En Java, `principal.stringAttribute("dept")`; en React, `sessionAttributes(session)` ([8](08-librerias-java.md), [9](09-librerias-node.md)). **No pongas datos personales en el token** salvo que sea imprescindible: un token se guarda y se copia; preferí leerlos por API o por las vistas del nivel 2.

### 15.2.6 Desde una federación (`set_attribute`)

Las reglas `map` de una fuente externa (LDAP, OIDC) pueden **escribir un atributo del usuario**: `action: "set_attribute"`, `target` = clave del atributo, `claimValue` = valor. Se valida contra la definición `user` (si el campo no existe o el valor no cumple, la regla es 422; y si algo no cumple en el login, **no se guarda**). Se aplica en cada login, solo agrega o cambia lo que las reglas deciden y **no borra** lo demás. Ver [4b §6.2](04b-api-administracion.md).

### 15.2.7 Webhooks, auditoría y datos personales

- `user.created`, `user.updated` y `role.changed` llevan `attributes`; `membership.changed` es el evento nuevo de la membresía (`added`, `updated`, `removed`). Detalle en [14](14-eventos-webhooks.md). **No hay filtro por endpoint:** los atributos marcados `pii` viajan igual; el receptor los trata como dato personal.
- La **auditoría de datos** (`data_audit_log`) registra el cambio de `attributes` en el diff (columna cambiada, antes y después), pero el valor de los campos `pii` queda como `***` (se enmascara aunque la definición se borre después).
- Un dato personal no se escribe en los logs de la aplicación: los eventos de seguridad registran **quién y qué**, nunca valores.

### 15.2.8 Qué riesgos tiene un JSONB y cómo se cierran

La pregunta habitual: _¿un campo JSONB es más peligroso que una columna `text`?_ **No por sí mismo**: un `text` también guarda cualquier cadena y el riesgo real está en **cómo se usa el dato después**. Lo que el JSONB agrega es la posibilidad de estructura libre (anidamiento, claves arbitrarias, tamaño sin límite). Esos riesgos extra se cierran así:

| Riesgo                                                  | Cómo se cierra                                                                                                                                                     |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Claves arbitrarias o inesperadas                        | Solo se aceptan claves **declaradas** por el tenant; las demás son 422                                                                                             |
| Contaminación de prototipo (`__proto__`, `constructor`) | Claves prohibidas, regex de clave, y fusiones sin herencia de prototipo; las librerías de lectura devuelven objetos sin prototipo                                  |
| Objetos anidados, listas de objetos, JSON enorme        | Solo valores planos o listas de textos; tope de 50 campos, 4 KiB por fila, 1000 caracteres por texto, 50 ítems por lista; `CHECK` en la base (objeto JSON y 8 KiB) |
| Inyección SQL por la clave o el valor                   | Las consultas son **parametrizadas** (`path` de Prisma); la clave del filtro se valida contra las definiciones antes de usarse; los valores nunca se concatenan    |
| ReDoS en `pattern`                                      | RE2 (tiempo lineal), expresión limitada a 256 caracteres, falla cerrado si no compila                                                                              |
| XSS al mostrarlo                                        | Las pantallas muestran etiquetas y valores **siempre como texto** (nunca HTML); CSP estricta sin estilos en línea                                                  |
| Inyección de fórmulas en el CSV                         | Las celdas que empiezan con `=`, `+`, `-`, `@`, tab o CR se neutralizan con `'`; la importación deshace solo esa marca                                             |
| Pisar claims del token                                  | Solo bajo `ext`, solo con allowlist y scope, y `ext` es un claim reservado                                                                                         |
| Escalada: que un atributo dé permisos                   | Los atributos **no participan** en la autorización de guardian (roles y permisos van aparte); no los uses como permisos sin validar                                |
| Fuga de datos personales                                | `pii`: enmascarado en la auditoría de datos y el CSV; nunca en logs; no recomendado en tokens                                                                      |
| Caracteres que rompen el almacenamiento (`\u0000`)      | Se rechazan los de control y los sustitutos UTF-16 sueltos (PostgreSQL no los admite en JSONB)                                                                     |

## 15.3 Nivel 2: misma base, contrato de lectura estable

Si tu sistema comparte servidor y base con guardian, **no leas las tablas internas** (cambian entre versiones y mezclan secretos). guardian publica un esquema de **solo lectura con vistas versionadas**: `guardian_api`.

| Vista            | Contiene (columnas estables y no sensibles)                                                                                                                                                      |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `users_v1`       | `id`, `public_id`, `tenant_id`, `tenant_public_id`, `email`, `email_verified`, `display_name`, `status`, `attributes`, `created_at`, `updated_at`, `deleted_at`                                  |
| `tenants_v1`     | `id`, `public_id`, `slug`, `name`, `status`, `attributes`, `created_at`, `updated_at`, `deleted_at`                                                                                              |
| `memberships_v1` | `tenant_id`, `tenant_public_id`, `user_id`, `user_public_id`, `attributes`, `created_at`                                                                                                         |
| `roles_v1`       | `id`, `public_id`, `tenant_id`, `tenant_public_id`, `name`, `description`, `status`, `is_system`, `attributes`, `created_at`, `updated_at`, `deleted_at`                                         |
| `user_roles_v1`  | `user_id`, `user_public_id`, `role_id`, `role_public_id`, `tenant_id`, `expires_at`, `created_at`                                                                                                |
| `clients_v1`     | `id`, `public_id`, `tenant_id`, `tenant_public_id`, `client_id`, `name`, `type`, `application_type`, `status`, `attributes`, `created_at`, `updated_at`, `deleted_at` (**sin** secretos ni URIs) |
| `resources_v1`   | `id`, `public_id`, `tenant_id`, `tenant_public_id`, `identifier`, `name`, `description`, `status`, `attributes`, `created_at`, `updated_at`, `deleted_at`                                        |

**Nunca** hay hashes de contraseña, secretos de cliente, TOTP, tokens, claves ni material criptográfico. El contrato `v1` **no cambia** de forma incompatible: si hiciera falta, saldrán vistas `v2` junto a las `v1`. Las vistas incluyen las filas borradas lógicamente (`deleted_at`): filtralas en tu consulta. Los `attributes` incluyen los campos `pii`: tratalos como datos personales.

El rol **`guardian_reader`** (sin login) tiene `USAGE` sobre `guardian_api` y `SELECT` **solo** sobre esas vistas: no puede leer las tablas internas, ni escribir, ni crear objetos. Cómo darle login o concederlo a tu usuario está en [12.13](12-operacion.md).

```sql
-- Personas del área de ventas con su rol, desde tu servicio
SELECT u.public_id, u.email, u.attributes ->> 'department' AS area, r.name AS rol
FROM guardian_api.users_v1 u
JOIN guardian_api.user_roles_v1 ur ON ur.user_id = u.id
JOIN guardian_api.roles_v1 r ON r.id = ur.role_id AND r.deleted_at IS NULL
WHERE u.deleted_at IS NULL
  AND u.attributes ->> 'department' = 'ventas';
```

**Reglas del nivel 2:**

1. **Tus tablas viven en TU esquema** (`mi_app`), nunca en el de guardian ni en `guardian_api`.
2. **Correlacioná por `public_id`** de la persona (el `sub` de sus tokens) o por `id` (UUID). El `public_id` es estable y es el que viaja en tokens y webhooks.
3. La clave foránea hacia las tablas de guardian es **opcional** y conviene `ON DELETE CASCADE` o `SET NULL`: la purga física de una persona la borra en guardian y tu fila debe seguirla. Una FK exige permiso sobre la tabla real (no sobre la vista): si el usuario de tu app no tiene `REFERENCES`, usá una columna con el `public_id` y verificá con una tarea periódica.
4. **Nunca escribas en tablas de guardian** ni en las vistas (son de solo lectura). Lo que necesites guardar de una persona va a tu tabla o a un atributo extensible.

```sql
CREATE SCHEMA mi_app;
CREATE TABLE mi_app.perfil (
  user_public_id TEXT PRIMARY KEY,        -- el sub de los tokens
  talle          TEXT,
  preferencias   JSONB NOT NULL DEFAULT '{}'::jsonb
);
-- Personas de guardian sin perfil todavía:
SELECT u.public_id FROM guardian_api.users_v1 u
LEFT JOIN mi_app.perfil p ON p.user_public_id = u.public_id
WHERE u.deleted_at IS NULL AND p.user_public_id IS NULL;
```

## 15.4 Nivel 3: base o servicio separado

Cuando tu sistema vive en **otra base o en otro servicio**, no hay SQL compartido: se **sincroniza por eventos** y se **consulta por API**.

```mermaid
sequenceDiagram
    participant G as guardian
    participant R as Tu receptor
    participant M as Tu base y tabla espejo
    participant A as API de guardian
    G->>R: POST firmado GRS-1 con user.created o membership.changed
    R->>R: verifica firma, replay y duplicado por id de evento
    R->>M: aplica el cambio si su sequence es mayor
    R-->>G: 204
    Note over R,M: si falla, 500 y el id se libera para el reintento
    R->>A: GET con cliente M2M de permisos minimos si necesita mas datos
```

El patrón:

1. **Correlación por `sub`**: tu tabla espejo se indexa por el `id` público de la persona.
2. **Webhooks firmados e idempotentes** por `id` de evento ([14](14-eventos-webhooks.md)): la entrega es "al menos una vez" y **sin orden garantizado**, así que cada fila guarda la `sequence` del último evento aplicado y un evento más viejo no la pisa.
3. **Consultas con un cliente M2M de permisos mínimos** (un cliente `client_credentials` con solo `users:read`, por ejemplo), nunca con una cuenta de administración.
4. **Claims mínimos en el token**: lo que tu API necesite decidir rápido; el resto, de tu espejo.

Un receptor completo y **ejecutable** (con su prueba, que firma entregas reales) está en [`node/docs-examples/examples/mirror-receiver.ts`](../../node/docs-examples/examples/mirror-receiver.ts). Lo esencial:

```ts
import express from "express";
import {
  MemoryNonceStore,
  MemoryWebhookEventStore,
  GuardianError,
  b64uDecode,
  verifyWebhook,
} from "@josepanz/guardian-core";

const KEYS = new Map<string, Uint8Array>([
  [
    process.env.GUARDIAN_WEBHOOK_KID ?? "v1.wh_demo",
    b64uDecode(process.env.GUARDIAN_WEBHOOK_KEY ?? ""),
  ],
]);
const nonces = new MemoryNonceStore(() => Math.floor(Date.now() / 1000)); // producción: Redis
const events = new MemoryWebhookEventStore(); // producción: tabla con UNIQUE(event_id)

/** Tu tabla espejo: aplica "el último gana por sequence" de forma atómica (ver el SQL abajo). */
declare function upsertUser(row: {
  id: string;
  email?: string;
  attributes?: Record<string, unknown>;
  status?: string;
  sequence: number;
}): Promise<void>;
declare function removeMembership(tenant: string, userId: string, sequence: number): Promise<void>;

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
        res.status(204).end();
        return;
      }
      const { type, data, sequence, tenant } = hook.event;
      try {
        if (type === "user.created" || type === "user.updated") {
          await upsertUser({
            id: String(data.id),
            ...(typeof data.email === "string" ? { email: data.email } : {}),
            ...(typeof data.attributes === "object" && data.attributes !== null
              ? { attributes: data.attributes as Record<string, unknown> }
              : {}),
            ...(typeof data.status === "string" ? { status: data.status } : {}),
            sequence,
          });
        } else if (type === "membership.changed" && data.change === "removed") {
          await removeMembership(tenant, String(data.userId), sequence);
        }
        res.status(204).end();
      } catch {
        await hook.release(); // que el reintento del emisor vuelva a entrar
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
```

La tabla espejo en PostgreSQL, con el "último gana por `sequence`":

```sql
CREATE TABLE mirror_user (
  id            TEXT PRIMARY KEY,
  tenant        TEXT NOT NULL,
  email         TEXT,
  status        TEXT NOT NULL DEFAULT 'active',
  attributes    JSONB NOT NULL DEFAULT '{}'::jsonb,
  last_sequence BIGINT NOT NULL
);
INSERT INTO mirror_user (id, tenant, email, attributes, last_sequence)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (id) DO UPDATE
  SET email = COALESCE(EXCLUDED.email, mirror_user.email),
      attributes = EXCLUDED.attributes,
      last_sequence = EXCLUDED.last_sequence
  WHERE mirror_user.last_sequence < EXCLUDED.last_sequence;
```

Un webhook **no reemplaza** una consulta de reconciliación: ante un hueco largo (tu receptor estuvo caído más que la retención del outbox, `WEBHOOKS_RETENTION_DAYS`), resincronizá leyendo la lista de personas por API con tu cliente M2M.

## 15.5 Cuándo usar cuál

| Si necesitás…                                                    | Usá                            | Por qué                                                                   |
| ---------------------------------------------------------------- | ------------------------------ | ------------------------------------------------------------------------- |
| Un par de campos simples de la persona, el rol o el cliente      | Nivel 1                        | Se declara por API, valida el servidor, lo ve la consola                  |
| Que el dato **viaje en el token** (decisiones rápidas en tu API) | Nivel 1 con `claim`            | Solo bajo `ext`, con allowlist y scope                                    |
| Que la propia persona lo complete (perfil, registro)             | Nivel 1 con `editableBy: self` | Mi cuenta y el alta ya lo generan                                         |
| Tablas propias con relaciones, joins y reportes                  | Nivel 2                        | SQL contra un contrato estable, sin tocar guardian                        |
| Datos que cambian a menudo o son voluminosos                     | Nivel 2 o 3 (tu tabla)         | No inflan la fila de guardian ni su auditoría                             |
| Otro sistema, otra base, otro equipo                             | Nivel 3                        | Sin acoplamiento de base; sincronización firmada y reconciliación por API |
| Valores que dan **permisos**                                     | Roles y permisos de guardian   | Los atributos no participan en la autorización                            |

## 15.6 Qué hace guardian por vos y qué queda de tu lado

| guardian                                                      | Tu sistema                                                                    |
| ------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| Valida claves, tipos y topes; rechaza lo no declarado         | Declarar solo lo que necesitás y marcar `pii` donde corresponda               |
| Emite claims solo bajo `ext`, con allowlist y scope           | Pedir el scope correcto y validar el valor al usarlo                          |
| Publica vistas de solo lectura versionadas y un rol sin login | Crear tus tablas en tu esquema y dar login al rol (o concederlo a tu usuario) |
| Firma los webhooks, reintenta y da un `id` estable            | Verificar la firma, deduplicar por `id` y tolerar el desorden con `sequence`  |
| Audita los cambios de atributos y enmascara los `pii`         | Proteger tu copia (espejo, vistas, logs) con la misma regla                   |
