# OTP — HOTP, TOTP, OTP por email/SMS y códigos de recuperación

Vectores: `spec/vectors/otp.json`. Depende de GKD-1 (propósito `otp`) y GEE-1 (cifrado del secreto TOTP).

MUST, SHOULD y MAY según RFC 2119 / RFC 8174.

## 1. HOTP (RFC 4226)

```
HOTP(K, C) = Truncate(HMAC-H(K, C))  mod 10^digits,   C = contador de 8 bytes big-endian
Truncate   : offset = últimos 4 bits del último byte del MAC; P = 4 bytes desde offset con el bit alto en 0 (& 0x7FFFFFFF)
```

- `H` ∈ {SHA-1, SHA-256, SHA-512} (`SHA1`, `SHA256`, `SHA512`). Otro: `INVALID_PARAMS`.
- `digits` ∈ {6, 8}. Otro: `INVALID_PARAMS`. El código se rellena con ceros a la izquierda hasta `digits` caracteres.
- El secreto MUST medir al menos 16 bytes (128 bits); SHOULD medir 20 (SHA-1), 32 (SHA-256) o 64 (SHA-512) bytes, como en RFC 6238.
- Contador negativo: `INVALID_PARAMS`.

## 2. TOTP (RFC 6238)

`TOTP(K, t) = HOTP(K, floor((t − T0) / X))` con `T0 = 0` y `X = 30` por defecto (`period` configurable ≥ 1). `t` en segundos Unix.

### 2.1 Validación

Entradas: código presentado, `now`, `window` (default 1), `lastUsedStep` (último paso aceptado de ese factor, o ninguno).

1. El código MUST cumplir `[0-9]{digits}`; si no, `INVALID_CODE_FORMAT`.
2. Se calcula el paso actual `s = floor(now / period)` y se comparan los candidatos `s − window .. s + window` (sin pasos negativos) **todos**, en tiempo constante, sin salir en el primer acierto.
3. Ningún candidato coincide: `INVALID_CODE`.
4. El paso coincidente `m` MUST ser mayor que `lastUsedStep`: si `m <= lastUsedStep`, `REPLAYED_STEP`. Si es válido se persiste `lastUsedStep = m` de forma atómica con la aceptación (un mismo paso no se acepta dos veces, incluso entre procesos).
5. Se acepta ±1 paso por defecto; ampliar la ventana reduce la seguridad.

El secreto TOTP se guarda cifrado con GEE-1 (`context = "mfa_factor.secret"`, `recordId` = id del factor). El enrolamiento entrega el secreto una sola vez (QR / `otpauth://`).

## 3. OTP por email y SMS

- **Código:** `digits` entre 6 y 8 (default 6), generado con CSPRNG de forma uniforme: se toman enteros `u32` de 4 bytes big-endian y se descartan los `r >= floor(2^32 / 10^d) · 10^d` (rejection sampling, sin sesgo de módulo). El primero aceptado da `r mod 10^d`, relleno con ceros.
- **Almacenamiento:** nunca el código en claro: `hash = b64u(HMAC-SHA256(SK("otp", v, []), LP(challengeId) ‖ LP(code)))`. `challengeId` es un identificador único, no adivinable, del desafío.
- **Política:** TTL 300 s (`expires_at = emitido + 300`), 5 intentos como máximo, cooldown entre reenvíos (default 60 s) y un solo uso.
- **Verificación** (en este orden): ya consumido `ALREADY_USED`; `attempts >= max_attempts` `TOO_MANY_ATTEMPTS` (aun con el código correcto); `now >= expires_at` `EXPIRED`; el hash recalculado no coincide en tiempo constante `INVALID_CODE` (el llamador incrementa `attempts`). Un código correcto se marca consumido de forma atómica.
- **Reenvío:** `now − last_sent_at < cooldown` es `COOLDOWN_ACTIVE`. Un reenvío invalida el desafío anterior y emite uno nuevo con otro `challengeId`.
- El destinatario se enmascara en logs y en el ledger de notificaciones.

## 4. Códigos de recuperación

- Se generan 10 códigos de un solo uso por usuario. Cada código son 10 bytes aleatorios; cada byte aporta el símbolo `ALFABETO[b & 31]` con `ALFABETO = 0123456789ABCDEFGHJKMNPQRSTVWXYZ` (32 símbolos: sin I, L, O ni U). Se muestra como `XXXXX-XXXXX` (50 bits).
- **Normalización** al presentarlo: se quitan `-` y espacios, se pasa a mayúscula y MUST cumplir `[0-9A-HJKMNP-TV-Z]{10}`; si no, `INVALID_CODE_FORMAT`.
- **Almacenamiento:** Argon2id (RFC 9106) con `m = 19456 KiB`, `t = 2`, `p = 1`, sal de 16 bytes aleatoria por código y salida de 32 bytes, sobre los 10 símbolos normalizados en ASCII; se guarda el string PHC `$argon2id$v=19$m=19456,t=2,p=1$<sal b64>$<hash b64>` (base64 estándar sin padding). Se compara en tiempo constante.
- Se muestran una sola vez; cada uno se consume al usarse; regenerar invalida todos los anteriores.
- Un código de recuperación NO cuenta como segundo factor para pasos de `acr` altos salvo que la política del tenant lo indique.

## 5. WebAuthn

La ceremonia (challenge, origen, rpId, firma y contador) la verifica `@simplewebauthn/server` en el auth-server; no es un algoritmo propio de guardian y no tiene vectores. Política fijada:

- Verificación de usuario obligatoria (`userVerification: required`), attestation `none` y credenciales descubribles preferidas (passkeys).
- Cada credencial es un factor (`MfaFactor`): id de credencial único, clave pública COSE, contador de firmas y transportes. El contador solo avanza (un contador que no avanza rechaza la autenticación), con una actualización condicional atómica.
- El challenge se guarda en la interacción de login, vence a los 5 minutos y se consume una sola vez.
- Una autenticación WebAuthn aporta `amr = hwk` y `mfa`; el `acr` resultante es el de mayor garantía (ver `TOKENS.md` §1.2).

## 6. Consideraciones de seguridad

- **Fuerza bruta:** TOTP de 6 dígitos tiene 10^6 valores; el límite de intentos y el rate limit por cuenta e IP del servidor son obligatorios, no opcionales.
- **Replay:** `lastUsedStep` evita reutilizar un código válido dentro de su ventana (phishing en tiempo real).
- **Secreto TOTP:** cifrado en reposo, mostrado una vez, nunca logueado. Dos factores del mismo usuario no comparten secreto.
- **Códigos por email/SMS:** son un factor débil (intercepción, SIM swap); la política de MFA por tenant y rol puede limitarlos. El TTL corto y el hash con clave reducen el daño de una filtración de la base.
- **Sin sesgo:** el rejection sampling evita favorecer ciertos códigos.
- **Tiempo constante** en toda comparación de códigos y hashes.
- **Enumeración:** las respuestas hacia el exterior no distinguen `INVALID_CODE`, `EXPIRED` ni `TOO_MANY_ATTEMPTS` más de lo necesario para la UX; los detalles van al log interno sin el código.

## 7. Decisiones sobre ambigüedades

- El plan escribe `HMAC(SK("otp"), challengeId ‖ code)`: se fija `SK("otp", v, [])` (sin segmentos) y ambos campos con LP.
- 7 dígitos no es un valor permitido para HOTP/TOTP (el plan dice 6 u 8); en email/SMS se permite 6 a 8.
- Formato del código de recuperación y del hash PHC: definidos aquí (el plan solo dice "10 códigos de un solo uso, Argon2id").
- Un paso candidato que coincide pero es `<= lastUsedStep` se rechaza como `REPLAYED_STEP` aunque otro paso candidato también hubiese coincidido (no ocurre en la práctica salvo colisiones de 10^-6).

## 8. Vectores

`otp.json`:

- `hotp`: los 10 valores del Apéndice D de RFC 4226 (SHA-1, 6 dígitos) y rechazos.
- `totp`: el Apéndice B de RFC 6238 completo (SHA-1, SHA-256 y SHA-512; T = 59, 1111111109, 1111111111, 1234567890, 2000000000 y 20000000000; 8 dígitos) más variantes de 6 dígitos y de periodo.
- `totp-validate`: ventana ±1, fuera de ventana, replay por `lastUsedStep`, formato.
- `otp-hash`, `otp-generate-code` (con el rechazo por sesgo), `otp-check`, `otp-resend`.
- `recovery-generate`, `recovery-normalize` y `recovery-hash` (Argon2id con sal fija solo en vectores).
