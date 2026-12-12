# GKB-1 — Key block con atributos ligados, KCV y huellas

Versión del formato: `gkb1`. Vectores: `spec/vectors/gkb1.json`. Depende de GKD-1.

MUST, SHOULD y MAY según RFC 2119 / RFC 8174.

## 1. Alcance

Toda clave que guardian guarda o exporta viaja envuelta en un bloque cuyo header autenticado declara qué puede hacerse con ella. Toma la idea de los key blocks de los HSM, generalizada y sin funciones de pago (nada de PIN, DUKPT, ZPK ni TR-31 de pagos). Define además el KCV (Key Check Value) y la huella de claves públicas.

## 2. Construcción

```
header = "GKB1" ‖ LP(alg) ‖ LP(usage) ‖ LP(mode) ‖ LP(exportability) ‖ LP(dec(v)) ‖ LP(kid) ‖ LP(notAfter)
KBPK   = SK("kek", v, ["ctx:gkb1"])
block  = "gkb1." b64u(header) "." b64u(IV) "." b64u(AES-256-GCM(KBPK, IV, keyBytes, AAD = header))
```

`IV` son 12 bytes aleatorios (CSPRNG; fijo solo en vectores). `"GKB1"` son 4 bytes ASCII sin LP. El header completo es el AAD: cualquier cambio de un byte invalida el tag.

### 2.1 Atributos

| Campo           | Valores                                                                     |
| --------------- | --------------------------------------------------------------------------- |
| `alg`           | `aes-256`, `hmac-sha256`, `ec-p256`, `ed25519`, `raw`                       |
| `usage`         | `sign`, `verify`, `encrypt`, `decrypt`, `wrap`, `unwrap`, `derive`, `mac`   |
| `mode`          | `both`, `generate-only`, `verify-only`                                      |
| `exportability` | `none`, `trusted`, `any`                                                    |
| `v`             | versión de la master key (GKD-1 §3.2)                                       |
| `kid`           | identificador de la clave: no vacío, sin caracteres de control, ≤ 128 bytes |
| `notAfter`      | vacío (sin vencimiento) o `YYYY-MM-DDTHH:MM:SSZ` en UTC, fecha válida       |

Las listas son cerradas y las mismas en Node y Java; un valor fuera de lista es `INVALID_ALG`, `INVALID_USAGE`, `INVALID_MODE`, `INVALID_EXPORTABILITY`, `INVALID_KID` o `INVALID_NOT_AFTER` según el campo (`INVALID_VERSION` para `v`).

**Consistencia:** `usage` generador (`sign`, `encrypt`, `wrap`, `derive`) con `mode = verify-only`, o `usage` verificador (`verify`, `decrypt`, `unwrap`) con `mode = generate-only`, es `INCONSISTENT_ATTRIBUTES`. `mac` admite cualquier modo.

**Largo de clave:** `aes-256`, `ec-p256` (escalar) y `ed25519` (semilla) MUST medir 32 bytes; `hmac-sha256` entre 32 y 128; `raw` entre 1 y 1024. Si no: `INVALID_KEY_LENGTH`.

## 3. Envolver y desenvolver

**Envolver:** solo con una versión `active` (`VERSION_NOT_ACTIVE`; desconocida `UNKNOWN_VERSION`). Se valida el header (2.1) antes de cifrar.

**Desenvolver:**

1. `block` con 4 partes y primera `gkb1` (`BAD_FORMAT`); `b64u` estricto.
2. El header MUST parsearse sin bytes sobrantes ni longitudes que excedan el buffer, con el prefijo `GKB1`; si no, `BAD_HEADER`. Se validan los atributos (2.1).
3. `IV` de 12 bytes y ciphertext de al menos 17 bytes (`BAD_FORMAT`).
4. Estado de `v`: `retired` `VERSION_RETIRED`; desconocida `UNKNOWN_VERSION`.
5. Descifrar con AAD = bytes del header recibidos: `DECRYPT_FAILED` si el tag no verifica. Luego comprobar el largo de la clave.

## 4. Enforcement de uso

Quien desenvuelve una clave MUST hacer cumplir su header antes de cada operación. Orden de verificación:

1. `notAfter` no vacío y `now > notAfter`: `EXPIRED` (el instante exacto todavía es válido).
2. Operación `export`: con `exportability = none` siempre `EXPORT_DENIED`; con `trusted` solo si el destino es de confianza (`EXPORT_DENIED` si no); con `any` se permite.
3. Operación desconocida: `INVALID_OPERATION`. La operación corresponde a un único `usage`: `sign`, `verify`, `encrypt`, `decrypt`, `wrap`, `unwrap`, `derive`; `mac-generate` y `mac-verify` corresponden a `mac`. Si no coincide: `USAGE_VIOLATION`.
4. Dirección: las operaciones generadoras (`sign`, `encrypt`, `wrap`, `derive`, `mac-generate`) con `mode = verify-only`, o las verificadoras (`verify`, `decrypt`, `unwrap`, `mac-verify`) con `mode = generate-only`, son `MODE_VIOLATION`.

Cada rechazo MUST lanzar un error y registrarse en la auditoría (`audit-chain`) con actor, `kid`, KCV y motivo. Los eventos de generate, import, export, rotate y destroy de claves se auditan siempre.

## 5. KCV y huellas

- **KCV (claves simétricas):** `kcv = hex(HMAC-SHA256(key, "gkb1-kcv"))[0..6]`, es decir, los **6 primeros caracteres hexadecimales** (3 bytes) en minúscula. La clave se usa como clave HMAC y `"gkb1-kcv"` son 8 bytes ASCII. No se usa AES-ECB de ceros.
- **Huella de claves públicas:** thumbprint JWK de RFC 7638: SHA-256 de la JSON canónica de los miembros requeridos en orden lexicográfico y sin espacios, en `b64u`. EC P-256: `{"crv":"P-256","kty":"EC","x":…,"y":…}`. Ed25519: `{"crv":"Ed25519","kty":"OKP","x":…}`. Miembros extra se ignoran; otro `kty`/`crv`: `UNSUPPORTED_KEY`.
- El KCV y la huella se muestran en importaciones y ceremonias para verificar sin exponer la clave. Un KCV de 24 bits solo detecta errores de transcripción: no es un control de integridad ni de seguridad.

## 6. Consideraciones de seguridad

- **Atributos ligados:** el header es AAD, de modo que un atacante con acceso de escritura a la base no puede convertir una clave `verify-only` en `sign`, ni quitarle la restricción de exportación.
- **El enforcement es obligatorio:** sin él, el header es decorativo. Las implementaciones MUST centralizar el desenvolvimiento en un único componente.
- **KBPK única** (`ctx:gkb1`) separada de las KEK de GEE-1 (`ctx:<tabla>.<columna>`).
- **Fecha de vencimiento** es de control, no de seguridad criptográfica: el reloj del verificador la decide.
- **KCV con HMAC** no revela nada útil de la clave (a diferencia de AES-ECB de ceros, que sirve de oráculo de comparación).
- **Higiene:** `fill(0)`/`Arrays.fill` de la clave desenvuelta tras usarla; en Java, `byte[]`/`char[]`; `toString`/`toJSON` enmascarados.

## 7. Decisiones sobre ambigüedades

- El plan no detalla la semántica de `mode` frente a `usage`: se define como dirección (generar/verificar), con las reglas de consistencia de 2.1. Para `usage = mac`, `mode` es el único que distingue generar de verificar.
- `hex(...)[0..6]` se interpreta como 6 caracteres hex (3 bytes), no 6 bytes.
- `alg` es una lista cerrada propia (`raw` cubre material sin algoritmo asociado).
- `export` con destino `trusted` requiere que el llamador afirme que el destino es de confianza; cómo se establece esa confianza es política de despliegue, no de este formato.

## 8. Vectores

`gkb1.json`: `gkb1-wrap` (header + bloque con IV fijo, cada alg/usage, unicode en `kid`, `notAfter`, rechazos de atributos, consistencia y largo), `gkb1-unwrap` (round trip, versión `verify-only`, ciphertext y header alterados, bytes de más, versión retirada), `gkb1-check-use` (conformidad, `MODE_VIOLATION`, `USAGE_VIOLATION`, exportability, `notAfter` en el borde), `gkb1-kcv` y `gkb1-thumbprint`.
