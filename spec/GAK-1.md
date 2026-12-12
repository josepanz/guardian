# GAK-1 — Formato de API key derivada y rotable

Versión del formato: `1`. Vectores: `spec/vectors/gak1.json`. Depende de GKD-1 (convenciones y derivación).

MUST, SHOULD y MAY según RFC 2119 / RFC 8174.

## 1. Alcance

Define el formato textual de una API key, cómo se deriva el secreto sin guardarlo, el modo importado, la validación en capas, la rotación por generaciones y la revocación. La variante asimétrica (GAK-1A) queda fuera del formato: el cliente registra una clave pública ES256 (Ed25519 opcional) y autentica con `private_key_jwt` (RFC 7523) o con GRS-1 asimétrico.

## 2. Formato

```
key    = prefix "_" env "_" kid "_" secret "_" check
prefix = [a-z]{2,8}        configurable (default "gdn"); permite reglas de secret-scanning
env    = [a-z0-9]{2,8}     p. ej. live, test, dev
kid    = b62(12 bytes aleatorios)                       17 caracteres
secret = b62(HMAC-SHA256(SK("apikey", v, ["tenant:"+t, "client:"+c, "gen:"+g]),
                         "gak1" ‖ LP(kid) ‖ LP(env)))  43 caracteres
check  = b62(CRC32(prefix "_" env "_" kid "_" secret)) 6 caracteres
```

- `kid` se genera con CSPRNG; `b62` rellena con `0` a la izquierda hasta 17 caracteres.
- El HMAC de 32 bytes se codifica como entero big-endian en 43 caracteres b62 (62^43 > 2^256).
- `CRC32` es el polinomio IEEE 802.3 (el de zlib/`java.util.zip.CRC32`), sobre los bytes ASCII de `prefix_env_kid_secret`, y su valor de 32 bits se codifica en 6 caracteres b62. Es solo un detector de typos: MUST NOT usarse como control de seguridad.
- `"gak1"` son 4 bytes ASCII sin LP; `kid` y `env` entran con LP.
- `t`, `c` son identificadores de tenant y cliente (segmentos GKD-1, ver §3.3 de GKD-1; el valor MUST ser no vacío). `g` es la generación, un entero ≥ 1 en decimal canónico.
- Como `prefix`, `env`, `kid`, `secret` y `check` no contienen `_`, el parseo es `split("_")` y MUST resultar en exactamente 5 partes.

## 3. Modos

### 3.1 Modo derivado (default)

El secreto no se guarda. La base de datos guarda `kid`, `tenantId`, `clientId`, `masterKeyVersion`, `generation`, `env`, `hint` (últimos 4 caracteres), `status`, `scopes`, `expiresAt`, `allowedIps` y `graceUntil`. El secreto se recalcula en cada validación.

### 3.2 Modo importado

Para keys generadas por un tercero. Se guarda

```
lookup = HMAC-SHA256(SK("apikey-lookup", v, []), credential)      credential = bytes UTF-8 de la credencial completa presentada
```

(un hash con clave, "peppered"; un SHA-256 simple MUST NOT usarse). Se compara `lookup` en tiempo constante. Las keys importadas no usan el formato de §2 y no tienen generaciones derivadas.

## 4. Validación en capas

Una implementación MUST validar en este orden, de la más barata a la más cara, y detenerse en el primer fallo:

1. **Formato** (§2). Error `BAD_FORMAT`. También es `BAD_FORMAT` si el valor de `kid` o de `secret` no cabe en 96 o 256 bits.
2. **CRC.** Se recalcula y se compara en tiempo constante. Error `BAD_CRC`. Esta capa descarta typos sin tocar la base de datos.
3. **Prefijo** distinto del configurado: `PREFIX_MISMATCH`.
4. **env** distinto del registrado: `ENV_MISMATCH`.
5. **Lookup de `kid`** (con caché LRU). No existe: `KID_NOT_FOUND`.
6. **Estado.** `revoked`: `KEY_REVOKED`. Cualquier estado distinto de `active`: `KEY_INACTIVE`.
7. **Expiración.** Si `expiresAt` existe y `now >= expiresAt`: `KEY_EXPIRED`.
8. **Versión de la master key** `retired`: `VERSION_RETIRED` (`active` y `verify-only` validan).
9. **Recalcular y comparar** el `secret` en tiempo constante:
   - Si coincide con la generación actual `g`: válida.
   - Si `g > 1` y `graceUntil` está definido, también se calcula la generación `g − 1`. Si coincide: válida solo si `now < graceUntil` (estricto); si no, `GENERATION_EXPIRED`.
   - En cualquier otro caso: `INVALID_SECRET`. La generación `g − 2` y anteriores nunca se aceptan.

Las dos derivaciones (`g` y `g − 1`) SHOULD calcularse siempre que `graceUntil` exista, para no filtrar por tiempo cuál coincidió.

Hacia el exterior, todos los rechazos de 1 a 9 MUST responder igual (HTTP 401 genérico, sin distinguir el motivo). Los códigos sirven para logs y métricas internas, sin incluir la key.

## 5. Rotación y revocación

- **Rotación sin downtime:** `generation++` y `graceUntil = ahora + gracia`. La gracia es configurable de 0 a 30 días (default 24 h). Con gracia 0, `graceUntil = ahora` y la generación anterior queda rechazada de inmediato.
- **Revocación inmediata:** `status = revoked` y push a los validadores por SSE (`/v1/credentials/revocations/stream`) más polling de respaldo.
- La caché positiva de un validador MUST ser de 60 segundos como máximo, y MUST NOT servir una key revocada por stale-if-error. Esto cierra la ventana de 900 + 300 s del diseño anterior.

## 6. Consideraciones de seguridad

- **Entropía:** el secreto tiene 256 bits (salida de HMAC); `kid` tiene 96 bits aleatorios y no es secreto.
- **El secreto solo se muestra una vez**, en el alta o la rotación. Después solo se conoce el `hint`.
- **Compromiso de la DB:** en modo derivado no hay secretos en reposo; en modo importado solo hay HMAC con clave, inútil sin `ROOT`.
- **Compromiso de `ROOT_v`:** permite recalcular todas las keys de esa versión; rotar la master key invalida la derivación entera (ver GKD-1 §3.5).
- **Secret scanning:** un prefijo propio y el CRC permiten reglas con baja tasa de falsos positivos (regla gitleaks para `[a-z]{2,8}_[a-z0-9]{2,8}_[0-9A-Za-z]{17}_[0-9A-Za-z]{43}_[0-9A-Za-z]{6}`).
- **Tiempo constante:** CRC, secreto y lookup se comparan con `timingSafeEqual`/`MessageDigest.isEqual`.
- **Logs:** nunca se registra la key completa; se registra `kid` y el `hint`.
- **Enumeración:** `KID_NOT_FOUND` y `INVALID_SECRET` MUST ser indistinguibles desde fuera.

## 7. Decisiones sobre ambigüedades

- El modo importado hashea la credencial completa en UTF-8 (el WORKPLAN dice "secret"; una key externa no tiene estructura conocida).
- `graceUntil` ausente equivale a "sin gracia": `g − 1` no se acepta y no se distingue de un secreto falso (`INVALID_SECRET`).
- La generación es ≥ 1; `gen:0` no se emite.

## 8. Vectores

`gak1.json`: `gak1-generate` (derivación completa: `sk_hex`, `kid`, `secret`, `crc`, `key`), `gak1-parse` (formato y CRC, incluidos typos, CRC inválido, partes de más o de menos), `gak1-lookup` (modo importado) y `gak1-validate` (registro + key + `now`: generación vigente, `g − 1` dentro y fuera de la gracia, borde exacto de `graceUntil`, revocada, expirada, versión retirada, secreto falso con CRC válido).
