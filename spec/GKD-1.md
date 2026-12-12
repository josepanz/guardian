# GKD-1 — Derivación jerárquica de claves desde una master key

Versión del formato: `1`. Vectores: `spec/vectors/gkd1.json` y `spec/vectors/hkdf.json`.

Las palabras MUST, MUST NOT, SHOULD, SHOULD NOT y MAY se interpretan como en RFC 2119 y RFC 8174.

## 1. Alcance

GKD-1 deriva todas las claves simétricas de guardian a partir de una master key versionada (`ROOT_v`). Cada clave derivada sirve para un único propósito, un único tenant/cliente y una única versión. Corrige el diseño anterior (salt vacío, una sola clave para AES y para HKDF, derivación sin contexto).

Todos los demás algoritmos (GAK-1, GRS-1, GEE-1, GCT-1, GKB-1, OTP, TOKENS) dependen de esta spec y reutilizan las convenciones de la sección 2.

## 2. Convenciones comunes (aplican a toda `spec/`)

| Símbolo          | Definición                                                                                                                                                                                                                                  |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `LP(x)`          | `uint16` big-endian con la cantidad de bytes de `x`, seguido de los bytes UTF-8 de `x`. Si `x` ocupa más de 65535 bytes la implementación MUST rechazar (`LP_TOO_LONG`).                                                                    |
| `dec(v)`         | Representación decimal canónica de la versión `v` (sin ceros a la izquierda, sin signo).                                                                                                                                                    |
| `b64u`           | base64url (RFC 4648 §5) sin padding. El decodificador MUST ser estricto: solo el alfabeto `A-Za-z0-9_-`, sin `=`, y MUST rechazar formas no canónicas (bits sobrantes distintos de cero). Error: `BAD_ENCODING`.                            |
| `b62`            | Alfabeto `0-9A-Za-z` (en ese orden, valores 0 a 61). El valor es el entero big-endian de los bytes de entrada; el largo de salida es fijo y se rellena con `0` a la izquierda. Si el valor no cabe en el largo, MUST rechazar.              |
| `HKDF`           | HKDF-SHA256 (RFC 5869). `HKDF-Extract(salt, ikm) = HMAC-SHA256(salt, ikm)`; con salt vacío se usa `HashLen` bytes de cero. `L` MUST ser como máximo 255 × 32 = 8160 (si no, `HKDF_LENGTH`).                                                 |
| Concatenación    | `‖` es la concatenación de bytes. Los literales ASCII (`"gkd1"`) se codifican como bytes sin prefijo de longitud.                                                                                                                           |
| Separadores      | Todo `info`, AAD o mensaje de MAC se arma solo con `LP`. Están prohibidos separadores como `\|` o `:` entre campos. La única excepción son los formatos textuales con puntos de GEE-1/GCT-1/GKB-1/SSS-1 y el canonical de GRS-1 (ver allí). |
| Tiempo           | Instantes como enteros en segundos Unix (UTC). Las comparaciones de límites están definidas en cada spec (`<` o `<=`) y son parte del contrato.                                                                                             |
| Tiempo constante | Toda comparación de MAC, hash, tag o token MUST ser en tiempo constante (`crypto.timingSafeEqual`, `MessageDigest.isEqual`).                                                                                                                |
| Aleatoriedad     | IV, kid, nonce, coeficientes y códigos MUST salir de un CSPRNG. Los vectores inyectan valores fijos; el código de producción MUST NOT aceptar aleatoriedad inyectada.                                                                       |
| Errores          | Cada spec define códigos de error en `MAYUSCULAS_CON_GUION_BAJO`. Una implementación MAY usar excepciones distintas, pero MUST poder reportar el código del vector. Hacia el exterior los errores son genéricos (ver cada spec).            |

## 3. Construcción

```
ROOT_v   = master key de la versión v (>= 32 bytes). NUNCA se usa directamente como clave de AES, HMAC ni nada más.
salt     = SHA-256("guardian/gkd/1")                         (32 bytes; ASCII sin LP)
PRK_v    = HKDF-Extract(salt, ROOT_v)

K(purpose, v)  = HKDF-Expand(PRK_v, info = "gkd1" ‖ LP("purpose") ‖ LP(purpose) ‖ LP(dec(v)), L = 32)
child(K, seg)  = HKDF-Expand(K,     info = "gkd1" ‖ LP("child")   ‖ LP(seg),                  L = 32)
SK(purpose, v, [s1..sn]) = child(...child(K(purpose, v), s1)..., sn)       (con n = 0 resulta K(purpose, v))
```

- `"gkd1"` son los 4 bytes ASCII `67 6b 64 31`; `"purpose"` y `"child"` entran como `LP("purpose")` y `LP("child")`.
- `child` toma como PRK la clave `K` anterior (no se hace Extract intermedio).

### 3.1 Propósitos (lista cerrada)

`kek`, `apikey`, `apikey-lookup`, `refresh`, `captcha`, `csrf`, `otp`, `webhook`, `session`, `audit-chain`.

- Una implementación MUST rechazar cualquier otro valor (`UNKNOWN_PURPOSE`). La lista es idéntica en Node y Java.
- Agregar un propósito exige actualizar esta spec, los vectores y las dos implementaciones en el mismo cambio.

### 3.2 Versión

`v` es un entero entre 1 y 2^32 − 1. Cualquier otro valor MUST rechazarse (`INVALID_VERSION`).

### 3.3 Segmentos

Cada segmento tiene la forma `tipo:valor`:

- `tipo` MUST cumplir `[a-z][a-z0-9-]{0,31}`.
- `valor` MUST tener al menos un carácter y MUST NOT contener caracteres de control Unicode (categoría `Cc`). Puede contener `:`.
- El segmento completo MUST ocupar como máximo 255 bytes en UTF-8.
- No se normaliza Unicode: se usan los bytes UTF-8 tal como llegan. Quien arma el segmento SHOULD normalizar a NFC antes de derivar y MUST hacerlo siempre igual (dos NFC/NFD distintos derivan claves distintas).
- Un segmento vacío, sin `tipo:` o con valor vacío (`tenant:`) MUST rechazarse (`INVALID_SEGMENT`).

Segmentos usados por las demás specs: `tenant:`, `client:`, `gen:`, `ctx:`, `site:`, `endpoint:`, `scope:`.

### 3.4 Delegación de subárbol

Quien posee `SK(purpose, v, [s1..sk])` puede derivar cualquier `SK(purpose, v, [s1..sk, s(k+1)..sn])` aplicando `child`, sin conocer `ROOT_v` ni las claves de otros subárboles. Un tenant aislado o un nodo de borde puede validar localmente con la clave de su subárbol.

### 3.5 Estados de versión y rotación

Cada versión `v` tiene un estado:

| Estado        | Emitir/firmar                        | Validar/descifrar                 |
| ------------- | ------------------------------------ | --------------------------------- |
| `active`      | permitido                            | permitido                         |
| `verify-only` | MUST rechazar (`VERSION_NOT_ACTIVE`) | permitido                         |
| `retired`     | MUST rechazar (`VERSION_RETIRED`)    | MUST rechazar (`VERSION_RETIRED`) |

- Solo una versión SHOULD estar `active` a la vez.
- Un job retira una versión `verify-only` cuando ya no tiene credenciales vivas; pasar a `retired` es irreversible.

### 3.6 Fuentes de `ROOT_v` (`MasterKeyProvider`)

`env` (solo desarrollo, con warning al arrancar), `file`, `vault`, `aws-kms`, `gcp-kms`, `azure-kv`. Con KMS se guarda `ROOT_v` envuelta y se desenvuelve al arrancar. `pkcs11` se declara pero responde `NotImplemented` hasta la etapa de HSM. La spec no impone el medio de almacenamiento, solo que `ROOT_v` tenga como mínimo 32 bytes de entropía.

## 4. Rechazos obligatorios

| Código               | Condición                                        |
| -------------------- | ------------------------------------------------ |
| `ROOT_TOO_SHORT`     | `ROOT_v` con menos de 32 bytes.                  |
| `UNKNOWN_PURPOSE`    | `purpose` fuera de la lista cerrada.             |
| `INVALID_VERSION`    | `v` no entero, menor que 1 o mayor que 2^32 − 1. |
| `INVALID_SEGMENT`    | Segmento que no cumple 3.3.                      |
| `VERSION_NOT_ACTIVE` | Emitir con una versión `verify-only`.            |
| `VERSION_RETIRED`    | Cualquier operación con una versión `retired`.   |
| `HKDF_LENGTH`        | `L` mayor que 8160.                              |

## 5. Consideraciones de seguridad

- **Separación de dominios.** `info` incluye siempre un marcador (`purpose` o `child`), el propósito y la versión, y se codifica con LP: dos entradas distintas nunca producen el mismo `info`. Reutilizar una clave derivada para dos propósitos es un defecto.
- **Salt de dominio.** El salt fijo `SHA-256("guardian/gkd/1")` separa GKD-1 de cualquier otro uso de la misma `ROOT` y evita el salt vacío del diseño anterior. No es secreto.
- **La ROOT no se usa directo.** Solo entra a `HKDF-Extract`. Una implementación MUST NOT usar `ROOT_v` como clave de AES, HMAC ni como IKM de otra construcción.
- **Entropía.** HKDF no añade entropía: si `ROOT_v` es débil, todo lo derivado lo es. Las claves de la ceremonia (GKB-1, SSS-1) son aleatorias de 32 bytes o más.
- **Compromiso de un subárbol.** Revela ese subárbol y sus descendientes, no los hermanos ni la `ROOT`. Esto es lo que habilita la delegación.
- **Higiene.** Las claves derivadas SHOULD borrarse (`fill(0)` / `Arrays.fill`) al terminar, y MUST NOT aparecer en logs, excepciones ni `toString`/`toJSON`.
- **Rotación.** Subir `v` cambia todas las claves derivadas. Las credenciales emitidas con la versión anterior siguen válidas mientras esa versión esté `verify-only`.

## 6. Decisiones sobre ambigüedades

- El canonical de `info` usa `LP("purpose")` y `LP("child")` como marcadores de campo, no los literales sueltos.
- Las versiones se restringen a 1..2^32 − 1 para que `dec(v)` sea idéntico en Node (`number`) y Java (`long`).
- No se normaliza Unicode dentro de la derivación; es responsabilidad del llamador (ver 3.3).

## 7. Vectores

`gkd1.json` cubre: PRK, `K` para cada propósito, segmentos con unicode y con `:`, orden de segmentos, delegación de subárbol (`gkd1-child`), política de estados (`gkd1-version-policy`) y los rechazos de la sección 4.

`hkdf.json` contiene los casos 1 a 3 de RFC 5869 como prueba de sanidad de la primitiva (una implementación que falle ahí no debe seguir con el resto). Operaciones: `hkdf`, `hkdf-extract`, `gkd1-prk`, `gkd1-derive`, `gkd1-child`, `gkd1-all-purposes`, `gkd1-version-policy`.
