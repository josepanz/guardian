# 3. Configuración

Este capítulo lista **todas** las variables de entorno que lee guardian, con su default, rango y efecto, y aclara qué se configura por panel o API en lugar de entorno. La fuente de verdad es el código: `node/apps/auth-server/src/core/config/` (`env.schema.ts`, `mfa-notify.schema.ts`, `captcha.schema.ts`, `login-limits.ts`) y `deploy/docker/nginx/` para las imágenes de UI.

Ver también: [instalación](01-instalacion.md), [base de datos](02-base-de-datos.md), [operación](12-operacion.md) y [theming](07-theming.md).

## 3.1 Cómo se valida la configuración

El auth-server valida el entorno **una sola vez al arrancar** (Joi, `parseEnv`). Si algo es inválido, el proceso termina con un `ConfigError` que lista los **nombres** de las variables inválidas, nunca sus valores (fail-fast, falla cerrado). Las variables desconocidas se ignoran.

Convenciones:

- Booleanos: `true` / `false`.
- Listas: separadas por coma (`a,b,c`), con espacios tolerados.
- "Prod" en la última columna indica la regla en `NODE_ENV=production`.
- Los valores marcados como **secreto** no deben ir en un ConfigMap: usá un Secret de Kubernetes o un gestor de secretos.

```mermaid
flowchart LR
  A[Proceso arranca] --> B[applyLegacyEnv: DATABASE_URL y REDIS_URL como fallback]
  B --> C[Joi: tipos, rangos y defaults]
  C -->|inválido| X[ConfigError: lista nombres, sale con error]
  C --> D[Reglas cruzadas: provider de master key, https en prod, CIDR, origenes]
  D -->|problemas| X
  D --> E[AppConfig tipada + warnings de arranque]
  E --> F[Servidor listo]
```

## 3.2 Precedencia

Para lo que es configurable en ambos lados, rige **base de datos → entorno → default**: el valor guardado por API gana; si no hay o no valida, rige la variable de entorno (que sigue siendo el default).

```mermaid
flowchart TD
  Q[Valor efectivo de loginPolicy] --> DB{¿hay valor guardado y valida?}
  DB -->|sí| V1[Usa el de la base]
  DB -->|no| ENV{¿variable de entorno definida?}
  ENV -->|sí| V2[Usa la variable]
  ENV -->|no| V3[Default del env.schema]
```

La configuración de base se cachea con TTL corto (30 s) y se invalida en el cambio; con Redis la invalidación es compartida, sin Redis es memoria por pod (otra réplica puede ver el valor viejo hasta 30 s).

## 3.3 Núcleo, red y base de datos

| Variable                | Default                 | Rango / valores                              | Efecto                                                                                                                                                                                                                                                                                                                                                                                                                                                    | Prod                             |
| ----------------------- | ----------------------- | -------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------- |
| `NODE_ENV`              | `development`           | `development`, `test`, `production`          | Activa las reglas de producción (https, provider de master key, HSTS).                                                                                                                                                                                                                                                                                                                                                                                    | `production`                     |
| `LOG_LEVEL`             | `info`                  | `debug`, `info`, `warn`, `error`             | Nivel del log JSON estructurado (sin PII ni secretos).                                                                                                                                                                                                                                                                                                                                                                                                    | `info` o `warn`                  |
| `HOST`                  | `0.0.0.0`               | texto                                        | Interfaz de escucha.                                                                                                                                                                                                                                                                                                                                                                                                                                      | -                                |
| `PORT`                  | `3000`                  | puerto válido (1-65535)                      | Puerto HTTP.                                                                                                                                                                                                                                                                                                                                                                                                                                              | -                                |
| `ISSUER_URL`            | `http://localhost:3000` | URL http(s) sin query ni fragmento           | Claim `iss` y base de los endpoints publicados. Se normaliza sin `/` final.                                                                                                                                                                                                                                                                                                                                                                               | **Obligatoria**, https           |
| `GUARDIAN_DATABASE_URL` | (obligatoria)           | URL `postgres://` o `postgresql://`          | Conexión a PostgreSQL (secreto). Esquema y usuario: [02-base-de-datos.md](02-base-de-datos.md).                                                                                                                                                                                                                                                                                                                                                           | Obligatoria                      |
| `DATABASE_URL`          | -                       | igual que la anterior                        | **Deprecada**: fallback si `GUARDIAN_DATABASE_URL` falta o está vacía. Emite warning de deprecación al arrancar.                                                                                                                                                                                                                                                                                                                                          | Migrar a la propia               |
| `GUARDIAN_REDIS_URL`    | vacío                   | URL `redis://` o `rediss://`, o vacío        | Redis para rate limit, caché y SSE compartidos entre réplicas (secreto). Sin Redis: memoria por pod, con warning.                                                                                                                                                                                                                                                                                                                                         | Recomendada con más de 1 réplica |
| `REDIS_URL`             | -                       | igual que la anterior                        | **Deprecada**: fallback de `GUARDIAN_REDIS_URL`, con warning.                                                                                                                                                                                                                                                                                                                                                                                             | Migrar a la propia               |
| `BODY_LIMIT_BYTES`      | `102400`                | 1024 a 10485760                              | Tamaño máximo del cuerpo de un request. Para importar reglas de email por CSV (hasta 1 MiB) o usuarios por JSON (hasta 1000 filas, [4b.5.0](04b-api-administracion.md#50-importación-masiva-de-usuarios-con-hashes-heredados-oleada-20a)) subilo (p. ej. `2097152`). Aparte del tamaño, un JSON con más de 32 niveles de anidamiento o con un carácter NUL (`\u0000`), y una URL con `%00`, responden `400` antes de llegar a la validación ni a la base. | -                                |
| `TRUSTED_PROXIES`       | vacío                   | lista de IP o CIDR (IPv4 e IPv6)             | Proxies de los que se acepta `X-Forwarded-For` para la IP real (rate limit, `allowedIps`). Vacío: no se confía en ninguno. Rangos por plataforma: [3.20](#320-trusted_proxies-por-plataforma-de-dónde-sacar-los-rangos).                                                                                                                                                                                                                                  | Definirla si hay ingress         |
| `CORS_ALLOWED_ORIGINS`  | vacío                   | lista de `esquema://host[:puerto]`, sin path | Orígenes CORS permitidos. Vacío rechaza todo origen cruzado (warning).                                                                                                                                                                                                                                                                                                                                                                                    | Lista exacta, sin comodines      |
| `THROTTLE_TTL_SECONDS`  | `60`                    | 1 a 3600                                     | Ventana del rate limit general.                                                                                                                                                                                                                                                                                                                                                                                                                           | -                                |
| `THROTTLE_LIMIT`        | `120`                   | 1 a 100000                                   | Requests por ventana y por IP, en endpoints generales.                                                                                                                                                                                                                                                                                                                                                                                                    | -                                |
| `FORM_THROTTLE_LIMIT`   | `10`                    | 1 a 10000                                    | Límite más estricto para formularios de autenticación.                                                                                                                                                                                                                                                                                                                                                                                                    | -                                |

## 3.4 UIs hospedadas y OAuth

| Variable                       | Default                                      | Rango / valores                       | Efecto                                                                                         | Prod                            |
| ------------------------------ | -------------------------------------------- | ------------------------------------- | ---------------------------------------------------------------------------------------------- | ------------------------------- |
| `LOGIN_UI_URL`                 | `http://localhost:5174`                      | URL http(s) sin query ni fragmento    | Dónde redirige `/oauth2/authorize` para las pantallas de login. Base de los enlaces de email.  | **Obligatoria**, https          |
| `ADMIN_CONSOLE_URL`            | `http://localhost:5175` (solo fuera de prod) | solo origen (sin path/query), o vacío | Origen de la admin-console (BFF same-origin) para redirect y CORS.                             | https; sin valor no hay consola |
| `INTERACTION_TTL_SECONDS`      | `600`                                        | 60 a 3600                             | Vida de la interacción de login pendiente.                                                     | -                               |
| `AUTH_CODE_TTL_SECONDS`        | `60`                                         | 10 a 300                              | Vida del authorization code.                                                                   | -                               |
| `DEVICE_CODE_TTL_SECONDS`      | `900`                                        | 60 a 1800                             | Device grant (RFC 8628): vida del `device_code` y del `user_code` (`expires_in`).              | -                               |
| `DEVICE_POLL_INTERVAL_SECONDS` | `5`                                          | 1 a 60                                | Device grant: intervalo mínimo de polling (`interval`); cada `slow_down` lo sube 5 s.          | -                               |
| `PAR_TTL_SECONDS`              | `90`                                         | 10 a 600                              | Vida del `request_uri` de PAR (RFC 9126).                                                      | -                               |
| `DPOP_MAX_AGE_SECONDS`         | `60`                                         | 10 a 300                              | Antigüedad máxima aceptada de una prueba DPoP.                                                 | -                               |
| `CLIENT_ASSERTION_MAX_SECONDS` | `300`                                        | 30 a 600                              | Vida máxima de un `client_assertion` (`private_key_jwt`).                                      | -                               |
| `COOKIE_SAME_SITE`             | `Strict`                                     | `Strict`, `Lax`                       | `SameSite` de las cookies de sesión. `Lax` solo si la UI vive en otro sitio.                   | `Strict` si es posible          |
| `SSO_ENABLED`                  | `true`                                       | boolean                               | Sesión de navegador (SSO). Apagada: `prompt=none` siempre responde `login_required` (warning). | -                               |
| `SSO_TTL_SECONDS`              | `28800`                                      | 300 a 2592000                         | Vida de la sesión SSO.                                                                         | -                               |
| `ADMIN_API_AUDIENCE`           | `<ISSUER_URL>/v1/admin`                      | texto, hasta 512                      | Audiencia esperada para la API de administración.                                              | -                               |
| `SELF_API_AUDIENCE`            | `<ISSUER_URL>/v1/me`                         | texto, hasta 512                      | Audiencia de la API de autoservicio.                                                           | -                               |
| `CLIENT_API_AUDIENCE`          | `<ISSUER_URL>/v1/client`                     | texto, hasta 512                      | Audiencia de la API cliente (M2M).                                                             | -                               |

## 3.5 Master key y firma de tokens

Hay cuatro providers de master key (`MASTER_KEY_PROVIDER`). El bootstrap está en [01-instalacion.md](01-instalacion.md) y la jerarquía KEK, ROOT y claves derivadas en [SECURITY-MODEL](../SECURITY-MODEL.md).

| Provider | Dónde están las ROOT                  | Variables que exige                        | Prod                                                                                      |
| -------- | ------------------------------------- | ------------------------------------------ | ----------------------------------------------------------------------------------------- |
| `env`    | Variables `GUARDIAN_ROOT_V<n>`        | al menos una `GUARDIAN_ROOT_V<n>`          | Prohibido salvo `MASTER_KEY_ALLOW_ENV_IN_PRODUCTION=true`                                 |
| `file`   | Archivos montados                     | `MASTER_KEY_FILES`                         | Permitido                                                                                 |
| `pkcs11` | HSM (**roadmap**, sin implementación) | -                                          | El arranque falla con `MASTER_KEY_PROVIDER=pkcs11 no está implementado todavía`           |
| `db`     | Base, cifradas con una KEK externa    | `GUARDIAN_KEK_FILES` o `GUARDIAN_KEK_V<n>` | KEK en variables prohibida salvo `MASTER_KEY_ALLOW_ENV_IN_PRODUCTION=true`; usar archivos |

| Variable                             | Default                                         | Rango / valores                                                       | Efecto                                                                                                                                                          | Prod                                         |
| ------------------------------------ | ----------------------------------------------- | --------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------- |
| `MASTER_KEY_PROVIDER`                | `env`                                           | `env`, `file`, `pkcs11`, `db`                                         | Elige el provider.                                                                                                                                              | `file` o `db`                                |
| `MASTER_KEY_ALLOW_ENV_IN_PRODUCTION` | `false`                                         | boolean                                                               | Permite `env` (y la KEK en variables del provider `db`) en producción. Solo para entornos de prueba o transitorios.                                             | `false`                                      |
| `GUARDIAN_ROOT_V<n>`                 | -                                               | hex de 64 o más caracteres; `n` entero >= 1 sin ceros a la izquierda  | ROOT de la versión `n` (provider `env`). Secreto. Ejemplo: `GUARDIAN_ROOT_V1`.                                                                                  | No usar                                      |
| `GUARDIAN_ROOT_STATES`               | mayor versión `active`, las demás `verify-only` | `1:verify-only,2:active` (estados `active`, `verify-only`, `retired`) | Estado por versión para el provider `env`. Solo desarrollo (warning).                                                                                           | No usar                                      |
| `MASTER_KEY_FILES`                   | vacío                                           | `1:/ruta/a,2:/ruta/b`                                                 | Archivo por versión (provider `file`). Formato inválido hace fallar el arranque.                                                                                | Obligatoria con `file`                       |
| `GUARDIAN_KEK_V<n>`                  | -                                               | hex de exactamente 64 caracteres                                      | KEK de la versión `n` (provider `db`). Secreto. Solo desarrollo.                                                                                                | Prohibida (salvo override)                   |
| `GUARDIAN_KEK_FILES`                 | vacío                                           | `1:/ruta/a,2:/ruta/b`                                                 | Archivo de KEK por versión (provider `db`). Montá el archivo desde un Secret; la KEK nunca va en la base.                                                       | Obligatoria con `db` (o `GUARDIAN_KEK_V<n>`) |
| `GUARDIAN_MASTER_KEY_BOOTSTRAP`      | `false`                                         | boolean                                                               | Con provider `db` y base sin ninguna versión, crea la v1 en el primer arranque. Apagarla después (warning mientras esté en `true`). Sin ella, base vacía falla. | `true` solo en el primer arranque            |
| `MASTER_KEY_RELOAD_SECONDS`          | `30`                                            | 5 a 3600                                                              | Cada cuánto el servidor relee estados de versiones (retiros, rotaciones).                                                                                       | -                                            |
| `SIGNING_ALG`                        | `ES256`                                         | `ES256`, `RS256`                                                      | Algoritmo de las claves de firma de tokens.                                                                                                                     | `ES256`                                      |
| `SIGNING_ROTATION_ENABLED`           | `true`                                          | boolean                                                               | Rotación automática de claves de firma. Apagada: warning.                                                                                                       | `true`                                       |
| `SIGNING_KEY_ROTATION_DAYS`          | `30`                                            | 1 a 365                                                               | Edad a la que se rota la clave de firma.                                                                                                                        | -                                            |
| `SIGNING_ROTATION_CHECK_SECONDS`     | `3600`                                          | 60 a 86400                                                            | Frecuencia del chequeo de rotación.                                                                                                                             | -                                            |
| `ACCESS_TOKEN_MAX_TTL_SECONDS`       | `900`                                           | 300 a 900                                                             | Tope de vida del access token (el cliente puede pedir menos, nunca más).                                                                                        | -                                            |
| `CLOCK_SKEW_SECONDS`                 | `60`                                            | 0 a 300                                                               | Tolerancia de reloj al validar `exp`, `nbf`, `iat`.                                                                                                             | -                                            |
| `JWKS_CACHE_SECONDS`                 | `300`                                           | 0 a 86400                                                             | `Cache-Control: max-age` de `/.well-known/jwks.json`.                                                                                                           | -                                            |

## 3.6 Política de login (default de entorno)

Estos valores son el **default**; se pueden sobrescribir por API (ver 3.14). Los rangos son los mismos para entorno y API (`LOGIN_LIMITS`).

| Variable                       | Default | Rango      | Efecto                                                                      |
| ------------------------------ | ------- | ---------- | --------------------------------------------------------------------------- |
| `LOGIN_MAX_FAILED_ATTEMPTS`    | `5`     | 3 a 50     | Fallos consecutivos de una cuenta antes del bloqueo.                        |
| `LOGIN_LOCKOUT_SECONDS`        | `30`    | 5 a 3600   | Bloqueo inicial de la cuenta; crece con backoff exponencial.                |
| `LOGIN_LOCKOUT_MAX_SECONDS`    | `3600`  | 30 a 86400 | Tope del backoff de la cuenta.                                              |
| `LOGIN_IP_MAX_FAILED_ATTEMPTS` | `20`    | 3 a 1000   | Fallos desde una IP dentro de la ventana antes de bloquearla.               |
| `LOGIN_IP_LOCKOUT_SECONDS`     | `60`    | 5 a 3600   | Bloqueo inicial por IP.                                                     |
| `LOGIN_IP_LOCKOUT_MAX_SECONDS` | `3600`  | 30 a 86400 | Tope del backoff por IP.                                                    |
| `LOGIN_IP_WINDOW_SECONDS`      | `900`   | 60 a 86400 | Ventana de conteo de fallos por IP (solo entorno; no se configura por API). |

## 3.7 Contraseñas y tokens de usuario

> **`PASSWORD_EXPIRY_WARNING_DAYS`: aviso, no bloqueo.** Con `PASSWORD_MAX_AGE_DAYS=90` y `PASSWORD_EXPIRY_WARNING_DAYS=14`, desde el día 76 de una contraseña cada login exitoso muestra un aviso con "Cambiar ahora" y "Más tarde" ("Más tarde" continúa el flujo OAuth) y "Mi cuenta" muestra un banner con los días restantes. El aviso se calcula **después** de autenticar (nunca antes: no revela estado de cuenta a quien no se autenticó) y solo para cuentas con contraseña local: las federadas, LDAP y de verificador remoto no aplican. No agrega bloqueo en dos etapas: el bloqueo al vencer sigue siendo el de siempre (login rechazado; se resuelve con el reset).

| Variable                         | Default                                | Rango / valores | Efecto                                                                                                                                                                                                           | Prod              |
| -------------------------------- | -------------------------------------- | --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------- |
| `PASSWORD_MAX_AGE_DAYS`          | `0`                                    | 0 a 3650        | Vencimiento de contraseñas en días. `0`: no vencen.                                                                                                                                                              | Según política    |
| `PASSWORD_EXPIRY_WARNING_DAYS`   | `0`                                    | 0 a 365         | Avisa (sin bloquear) a quien se autentica cuando a su contraseña le quedan esos días o menos. `0`: sin aviso. Solo rige con `PASSWORD_MAX_AGE_DAYS` > 0 (si no, se ignora y el arranque lo advierte). Ver abajo. | -                 |
| `LEGACY_HASH_MAX_CONCURRENCY`    | `2`                                    | 1 a 16          | Verificaciones simultáneas de hashes heredados importados (bcrypt/PBKDF2/scrypt) en todo el proceso. Acota CPU y memoria frente a ráfagas de login contra cuentas importadas.                                    | -                 |
| `LEGACY_HASH_MAX_WAIT_MS`        | `2000`                                 | 0 a 30000       | Espera máxima de un login por un cupo de verificación heredada; vencida, responde el error genérico de login sin sumar un fallo a la cuenta.                                                                     | -                 |
| `HIBP_ENABLED`                   | `false`                                | boolean         | Rechaza contraseñas filtradas consultando un servicio externo con k-anonymity (warning al activarla).                                                                                                            | -                 |
| `HIBP_API_URL`                   | `https://api.pwnedpasswords.com/range` | URL http(s)     | Endpoint del servicio de rangos.                                                                                                                                                                                 | https obligatorio |
| `EMAIL_VERIFICATION_TTL_SECONDS` | `86400`                                | 300 a 604800    | Vida del enlace de verificación de email.                                                                                                                                                                        | -                 |
| `PASSWORD_RESET_TTL_SECONDS`     | `1800`                                 | 300 a 86400     | Vida del enlace de reseteo de contraseña.                                                                                                                                                                        | -                 |

## 3.8 MFA y WebAuthn

| Variable               | Default                    | Rango / valores               | Efecto                                                                                                                                           |
| ---------------------- | -------------------------- | ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `MFA_DEFAULT_MODE`     | `optional`                 | `required`, `optional`, `off` | Política MFA por defecto (**opcional**: obligatoria solo si se configura); el tenant, sus roles y cada cliente OAuth la afinan por API (3.14.1). |
| `MFA_ISSUER_NAME`      | `guardian`                 | hasta 64                      | Nombre del emisor que ve el usuario en su app TOTP.                                                                                              |
| `WEBAUTHN_RP_ID`       | hostname de `LOGIN_UI_URL` | dominio, hasta 253            | Relying Party ID de passkeys. Cambiarlo invalida las passkeys registradas.                                                                       |
| `WEBAUTHN_RP_NAME`     | `guardian`                 | hasta 64                      | Nombre visible de la RP.                                                                                                                         |
| `WEBAUTHN_ORIGINS`     | origen de `LOGIN_UI_URL`   | lista de orígenes, hasta 2048 | Orígenes aceptados en las ceremonias WebAuthn.                                                                                                   |
| `OTP_COOLDOWN_SECONDS` | `60`                       | 5 a 3600                      | Espera mínima entre reenvíos de OTP por SMS o email.                                                                                             |

## 3.9 Notificaciones (default de entorno)

Si en la base hay proveedores activos del canal, ganan sobre estas variables (ver 3.14). Un proveedor solo se arma si tiene su configuración mínima. **`NOTIFY_EMAIL_FROM` es obligatoria** si hay `SMTP_HOST`, `SES_REGION` o `SENDGRID_API_KEY`.

| Variable                       | Default     | Rango / valores                                              | Efecto                                                                                                                                                |
| ------------------------------ | ----------- | ------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `NOTIFY_SMS_PROVIDERS`         | sin definir | lista de `twilio`, `infobip`, `aws-sns`, `console`, o `none` | Cadena de failover de SMS, en orden. Un nombre desconocido falla el arranque. **`none`** apaga el canal (ver abajo); no se combina con otros nombres. |
| `NOTIFY_EMAIL_PROVIDERS`       | sin definir | lista de `smtp`, `ses`, `sendgrid`, `console`                | Cadena de failover de email, en orden. **`none` no se admite** (falla el arranque).                                                                   |
| `NOTIFY_DEFAULT_PHONE_PREFIX`  | sin definir | `+` y 1 a 4 dígitos (`^\+[1-9][0-9]{0,3}$`)                  | Prefijo que se antepone a teléfonos sin código de país. Sin valor no se asume ninguno.                                                                |
| `NOTIFY_DEFAULT_LOCALE`        | `es`        | `es`, `en`, `pt`                                             | Idioma por defecto de plantillas.                                                                                                                     |
| `NOTIFY_EMAIL_FROM`            | sin definir | hasta 254                                                    | Remitente de los emails.                                                                                                                              |
| `NOTIFY_PROVIDER_TIMEOUT_MS`   | `5000`      | 500 a 30000                                                  | Timeout por intento a un proveedor.                                                                                                                   |
| `NOTIFY_BREAKER_ERROR_PERCENT` | `50`        | 1 a 100                                                      | Circuit breaker: porcentaje de error que abre el circuito.                                                                                            |
| `NOTIFY_BREAKER_VOLUME`        | `5`         | 1 a 1000                                                     | Circuit breaker: mínimo de requests antes de evaluar.                                                                                                 |
| `NOTIFY_BREAKER_RESET_MS`      | `30000`     | 100 a 3600000                                                | Circuit breaker: espera antes de reintentar un proveedor abierto.                                                                                     |
| `TWILIO_ACCOUNT_SID`           | sin definir | hasta 64                                                     | Twilio (requiere las tres: SID, token y `TWILIO_FROM`).                                                                                               |
| `TWILIO_AUTH_TOKEN`            | sin definir | hasta 128                                                    | Secreto de Twilio.                                                                                                                                    |
| `TWILIO_FROM`                  | sin definir | hasta 32                                                     | Remitente de Twilio.                                                                                                                                  |
| `INFOBIP_BASE_URL`             | sin definir | URL válida                                                   | Infobip (requiere base URL y API key).                                                                                                                |
| `INFOBIP_API_KEY`              | sin definir | hasta 256                                                    | Secreto de Infobip.                                                                                                                                   |
| `INFOBIP_FROM`                 | sin definir | hasta 32                                                     | Remitente de Infobip.                                                                                                                                 |
| `AWS_SNS_REGION`               | sin definir | hasta 32                                                     | Región de AWS SNS (credenciales por la cadena estándar del SDK).                                                                                      |
| `AWS_SNS_SENDER_ID`            | sin definir | hasta 11                                                     | Sender ID alfanumérico de SNS.                                                                                                                        |
| `SMTP_HOST`                    | sin definir | hasta 253                                                    | Servidor SMTP.                                                                                                                                        |
| `SMTP_PORT`                    | `587`       | puerto válido                                                | Puerto SMTP.                                                                                                                                          |
| `SMTP_SECURE`                  | `false`     | boolean                                                      | TLS implícito (típico en el puerto 465).                                                                                                              |
| `SMTP_USER`                    | sin definir | hasta 254                                                    | Usuario SMTP.                                                                                                                                         |
| `SMTP_PASSWORD`                | sin definir | hasta 256                                                    | Secreto SMTP.                                                                                                                                         |
| `SES_REGION`                   | sin definir | hasta 32                                                     | Región de Amazon SES (credenciales por la cadena estándar del SDK).                                                                                   |
| `SENDGRID_API_KEY`             | sin definir | hasta 256                                                    | Secreto de SendGrid.                                                                                                                                  |

En producción, sin ningún proveedor real configurado (ni en base ni en entorno) el canal falla cerrado; `console` es solo para desarrollo.

**El proveedor `console` en desarrollo y demo.** Fuera de producción escribe en el log el destinatario **enmascarado** (`a***@example.com`), el asunto y el **contenido del mensaje**: el código OTP, el enlace de verificación de correo o el de reinicio de contraseña. Sirve para probar los flujos sin un servidor de correo (buscá la línea `template=… channel=… to=…` en el log). En producción el proveedor no se registra (el arranque falla si la cadena lo pide) y, si por error se construyera con la configuración de producción, solo registra plantilla y destinatario enmascarado, nunca códigos ni enlaces.

### Apagar el SMS a propósito: `NOTIFY_SMS_PROVIDERS=none`

Un despliegue chico (free-tier, una app que no usa SMS) no necesita un proveedor de SMS. Con `NOTIFY_SMS_PROVIDERS=none` el canal queda **apagado a propósito**: el arranque en producción no exige proveedor de SMS (se registra una sola vez `canal sms apagado (NOTIFY_SMS_PROVIDERS=none)`) y el factor `sms` deja de existir para todos:

- **Fallo cerrado y sin filtrar configuración.** El factor `sms` se quita de los factores efectivos (`allowedFactors`) de cualquier usuario, tenant, rol o cliente: no se ofrece en el login ni en «Mi cuenta», no se puede enrolar ni verificar y no se envía ningún OTP por SMS. Es el mismo camino que un factor que la política no admite, con la misma respuesta genérica. Si una política solo permite `sms`, no queda ningún factor: con `mode: required` el usuario queda en «enrolar» sin factor disponible (se corrige la política o se configura un proveedor).
- **`none` gana sobre la base.** Si en `admin-notification-providers` hay proveedores de SMS activos, **se ignoran** (el arranque lo avisa con un warning). Para volver a usar SMS hay que quitar `none` de la variable y reiniciar: así un apagado explícito no se reactiva por una fila de la base.
- **No se combina:** `none,twilio` falla el arranque con un error claro.
- **El email no se puede apagar** (`NOTIFY_EMAIL_PROVIDERS=none` falla el arranque): sirve a la verificación de correo y al restablecimiento de contraseña. En producción sigue siendo obligatorio al menos un proveedor de email, por entorno o en la base.

## 3.10 Captcha

| Variable                         | Default | Rango       | Efecto                                                          |
| -------------------------------- | ------- | ----------- | --------------------------------------------------------------- |
| `CAPTCHA_TOKEN_TTL_SECONDS`      | `300`   | 30 a 600    | Vida del token GCT-1 emitido al resolver el desafío.            |
| `CAPTCHA_CHALLENGE_TTL_SECONDS`  | `180`   | 30 a 600    | Vida de un desafío pendiente.                                   |
| `CAPTCHA_SECRET_GRACE_SECONDS`   | `86400` | 0 a 2592000 | Gracia del secreto de sitio anterior tras rotarlo.              |
| `CAPTCHA_SITEKEY_GRACE_SECONDS`  | `86400` | 0 a 2592000 | Gracia de la sitekey anterior tras rotarla.                     |
| `CAPTCHA_FAILURE_WINDOW_SECONDS` | `900`   | 60 a 86400  | Ventana de fallos recientes que alimenta la escalera de riesgo. |
| `CAPTCHA_METRICS_RETENTION_DAYS` | `30`    | 1 a 365     | Retención de métricas por hora.                                 |
| `CAPTCHA_EVENTS_RETENTION_DAYS`  | `30`    | 1 a 365     | Retención del log de eventos por sitio (`captcha_event`).       |
| `CAPTCHA_ISSUE_RATE_LIMIT`       | `30`    | 1 a 100000  | Límite de pedidos de desafío (rate limit del endpoint).         |
| `CAPTCHA_REDEEM_RATE_LIMIT`      | `60`    | 1 a 100000  | Límite de resoluciones de desafío.                              |
| `CAPTCHA_SITEVERIFY_RATE_LIMIT`  | `300`   | 1 a 100000  | Límite de llamadas a `siteverify`.                              |

La oleada 16b **no agrega variables de entorno**: lo nuevo es por sitio (panel o `PATCH`, [4b §8](04b-api-administracion.md)) y convive con estas. Las gracias `CAPTCHA_SECRET_GRACE_SECONDS` y `CAPTCHA_SITEKEY_GRACE_SECONDS` son el **default** de cada rotación: se pueden pisar con `graceHours` (0 a 168) al rotar. `CAPTCHA_ISSUE_RATE_LIMIT`, `CAPTCHA_REDEEM_RATE_LIMIT` y `CAPTCHA_SITEVERIFY_RATE_LIMIT` siguen rigiendo siempre; el `rateLimit` de un sitio es un límite **adicional** por sitio e IP (sin configurar, no cambia nada). `CAPTCHA_EVENTS_RETENTION_DAYS` es el tope global de retención de eventos: la `events.retentionDays` de un sitio solo puede acortarla.

## 3.11 Purga, auditoría de datos y retención

| Variable                                      | Default  | Rango / valores | Efecto                                                                                                             |
| --------------------------------------------- | -------- | --------------- | ------------------------------------------------------------------------------------------------------------------ |
| `PURGE_ENABLED`                               | `true`   | boolean         | Purga periódica en el propio pod. Con CronJob de mantenimiento, ponerla en `false` (warning).                      |
| `PURGE_INTERVAL_SECONDS`                      | `3600`   | 60 a 86400      | Intervalo de la purga interna.                                                                                     |
| `PURGE_REFRESH_RETENTION_SECONDS`             | `604800` | 0 a 2592000     | Cuánto se conservan refresh tokens vencidos o rotados antes de borrarlos.                                          |
| `GUARDIAN_DATA_AUDIT_RETENTION_DAYS`          | `365`    | 1 a 36500       | Retención de `data_audit_log`; la purga es la única excepción al append-only.                                      |
| `GUARDIAN_DATA_AUDIT_ANCHOR_ENABLED`          | `true`   | boolean         | Job que ancla la cabeza de `data_audit_log` en la cadena `audit_event` (HMAC con clave derivada de la master key). |
| `GUARDIAN_DATA_AUDIT_ANCHOR_INTERVAL_SECONDS` | `300`    | 60 a 86400      | Frecuencia del anclaje.                                                                                            |
| `CREDENTIAL_EVENT_RETENTION_SECONDS`          | `604800` | 3600 a 2592000  | Retención de eventos del feed de revocaciones de credenciales.                                                     |

## 3.12 M2M, API clients y llamadas salientes

| Variable                              | Default  | Rango / valores                          | Efecto                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| ------------------------------------- | -------- | ---------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GRS_SKEW_SECONDS`                    | `300`    | 1 a 300                                  | Tolerancia de reloj de timestamps GRS-1 entrantes.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `CLIENT_CACHE_SECONDS`                | `60`     | 1 a 60                                   | Caché de verificación positiva de credenciales M2M (se invalida por el feed de revocaciones).                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `API_KEY_PREFIX`                      | `gdn`    | 2 a 8 letras minúsculas (`^[a-z]{2,8}$`) | Prefijo de las API keys GAK-1 emitidas.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `API_KEY_ENV`                         | `live`   | 2 a 8 minúsculas o dígitos               | Etiqueta de entorno dentro de la API key (p. ej. `live`, `test`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `SSE_HEARTBEAT_SECONDS`               | `20`     | 5 a 60                                   | Latido del stream SSE de revocaciones.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `MAKER_CHECKER_ENABLED`               | `false`  | boolean                                  | Default de plataforma del flujo maker-checker; un tenant lo puede fijar distinto (3.14).                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `MAKER_CHECKER_TTL_SECONDS`           | `86400`  | 300 a 2592000                            | Vida de una solicitud pendiente de aprobación.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `OUTBOUND_ALLOWED_HOSTS`              | vacío    | lista de `host` o `host:puerto`          | Allowlist de hosts a los que el servidor puede llamar (remote verifier, webhooks, IdP). Defensa anti-SSRF. **Puertos:** una entrada `host:puerto` permite SOLO ese puerto; una entrada `host` sin puerto permite solo los puertos por defecto del esquema (`http` 80, `https` 443, `ldap` 389, `ldaps` 636), no cualquier puerto del host. Si un receptor escucha en otro puerto, listalo como `host:puerto`. Para Google: `accounts.google.com,oauth2.googleapis.com,www.googleapis.com`; para Apple: `appleid.apple.com` ([12.9](12-operacion.md)). |
| `OUTBOUND_ALLOW_PRIVATE_CIDRS`        | vacío    | lista de CIDR                            | Excepción al bloqueo anti-SSRF por IP (21e): por defecto la salida **solo conecta a IP públicas**. Cada CIDR habilita una red no pública (LDAP, relay SMTP o IdP internos), p. ej. `10.20.0.0/16,fd00:10::/48`. **Advertencia:** cada CIDR abre una superficie SSRF hacia esa red; usá el rango más chico posible y nunca `0.0.0.0/0`, `169.254.0.0/16` ni loopback en producción. Inválido ⇒ el servidor no arranca. Arrancar con valores emite una advertencia. Ver [12.12](12-operacion.md#1212-salida-a-la-red-anti-ssrf-por-ip).                 |
| `PLAY_INTEGRITY_SERVICE_ACCOUNT_FILE` | vacío    | ruta de archivo                          | Cuenta de servicio de Google (JSON) para decodificar tokens de **Play Integrity** en la atestación de apps Android ([4a](04a-api-publica.md#atestación-de-app-play-integrity-y-app-attest)). Preferida frente a la variable JSON. Sin ninguna de las dos, Android no se puede verificar (en `enforce` el login nativo da 503). Requiere `oauth2.googleapis.com` y `playintegrity.googleapis.com` en `OUTBOUND_ALLOWED_HOSTS`.                                                                                                                         |
| `PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON` | vacío    | JSON (hasta 16 KiB)                      | Alternativa al archivo: el JSON de la cuenta de servicio en la variable. Definir solo una de las dos. Tratarla como secreto (no en el repositorio ni en logs).                                                                                                                                                                                                                                                                                                                                                                                        |
| `OUTBOUND_TIMEOUT_MS`                 | `5000`   | 500 a 30000                              | Timeout de llamadas salientes.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `OUTBOUND_MAX_RESPONSE_BYTES`         | `262144` | 1024 a 5242880                           | Tope de tamaño de respuesta saliente.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `OUTBOUND_BREAKER_FAILURES`           | `5`      | 1 a 100                                  | Fallos seguidos que abren el circuit breaker. Es independiente por **tenant + función (webhook, token y JWKS del IdP, verificador, LDAP, atestación, captcha, HIBP) + `host:puerto`**: un tenant o una función que falla no deja sin servicio a otro.                                                                                                                                                                                                                                                                                                 |
| `OUTBOUND_BREAKER_COOLDOWN_SECONDS`   | `30`     | 1 a 3600                                 | Espera antes de reintentar un destino abierto.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |

### 3.12.0 Login con Google y con Apple

No agregan variables propias: se configuran como fuentes de identidad por panel, API o seed ([04b, 6.0](04b-api-administracion.md#60-plantillas-google-y-apple-sign-in-with-apple)). Lo único de entorno es la allowlist de salida de arriba y `GUARDIAN_MASTER_KEY_*` (la `.p8` se cifra con la master key). Las variables que nombre el `seed.json` en `secretEnv` (por ejemplo `GOOGLE_OIDC_CLIENT_SECRET`) las elegís vos y solo las lee la CLI `guardian-seed`.

### 3.12.1 Eventos de negocio por webhook (despachador y retención)

El despachador del outbox corre en cada réplica del auth-server (el lease evita la doble entrega entre réplicas, ver [4b §19](04b-api-administracion.md)). Se apaga por proceso con `WEBHOOKS_DISPATCH_ENABLED=false` (warning al arrancar): úsalo para dejar el despacho en pods dedicados. Los eventos se siguen **escribiendo** igual; solo cambia quién los entrega.

| Variable                        | Default | Rango / valores | Efecto                                                                                                               |
| ------------------------------- | ------- | --------------- | -------------------------------------------------------------------------------------------------------------------- |
| `WEBHOOKS_DISPATCH_ENABLED`     | `true`  | boolean         | Despachador del outbox en este proceso.                                                                              |
| `WEBHOOKS_DISPATCH_INTERVAL_MS` | `5000`  | 500 a 3600000   | Cada cuánto busca entregas vencidas. Es la resolución del backoff: un reintento a 500 ms sale en el ciclo siguiente. |
| `WEBHOOKS_DISPATCH_BATCH`       | `25`    | 1 a 500         | Entregas que toma por ciclo (un intento de cada una).                                                                |
| `WEBHOOKS_RETENTION_DAYS`       | `30`    | 1 a 3650        | Retención de entregas y eventos (la purga borra lo más viejo, sea cual sea su estado).                               |

La política de reintentos (`maxRetries`, `backoffBaseMs`, `backoffMaxMs`) es **por endpoint** y se edita con el webhook; el host del receptor debe estar en `OUTBOUND_ALLOWED_HOSTS`.

## 3.13 Branding y telemetría

| Variable                         | Default                | Rango / valores                               | Efecto                                                                                                                                                                                                      |
| -------------------------------- | ---------------------- | --------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GUARDIAN_BRANDING_FONT_ORIGINS` | vacío                  | lista de `https://host[:puerto]`              | Orígenes permitidos para `fontCssUrl` del branding por API. Debe ir alineada con `GUARDIAN_CSP_STYLE_ORIGINS` de las UI.                                                                                    |
| `GUARDIAN_MAPPED_CLAIMS_ALLOWED` | vacío (ninguno)        | lista de nombres de claim, sin los reservados | Claims que las reglas `map` de una fuente de identidad pueden agregar al token (`sub`, `iss`, `aud`, `exp`, `iat`, `nbf`, `jti`, `scope`, `cnf`, `tenant` y los propios del token se rechazan al arrancar). |
| `OTEL_ENABLED`                   | `false`                | boolean                                       | Activa OpenTelemetry. Exige `OTEL_EXPORTER_OTLP_ENDPOINT`.                                                                                                                                                  |
| `OTEL_SERVICE_NAME`              | `guardian-auth-server` | texto                                         | Nombre del servicio en las trazas.                                                                                                                                                                          |
| `OTEL_EXPORTER_OTLP_ENDPOINT`    | vacío                  | URL http(s)                                   | Colector OTLP/HTTP.                                                                                                                                                                                         |

## 3.14 Qué se configura por panel o API en lugar de entorno

Estas áreas viven en la base. Todas exigen un permiso explícito, quedan auditadas (`data_audit_log` y `audit_event`) y están en la admin-console. El detalle de request y respuesta está en [04b-api-administracion.md](04b-api-administracion.md).

| Qué                                | Endpoints                                                                                                                                                      | Permiso                                                                      | Precedencia / nota                                                                                                                                                                                                    |
| ---------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Política de login de la cuenta     | `GET/PUT /v1/admin/tenants/:tenantId/login-policy`                                                                                                             | `login-policy:read`, `login-policy:update`                                   | Base (por tenant) → `LOGIN_MAX_FAILED_ATTEMPTS`, `LOGIN_LOCKOUT_SECONDS`, `LOGIN_LOCKOUT_MAX_SECONDS`.                                                                                                                |
| Política de login por IP           | `GET/PUT /v1/admin/platform/login-policy`                                                                                                                      | `platform-settings:read`, `platform-settings:update`                         | Base (clave `login.ip-policy`) → `LOGIN_IP_*`. `LOGIN_IP_WINDOW_SECONDS` solo por entorno.                                                                                                                            |
| Proveedores de notificación        | CRUD en `/v1/admin/notification-providers`, `PATCH …/:providerId/status`, `POST …/:providerId/test`; vista `GET /v1/admin/tenants/:tenantId/notifications`     | ver 04b                                                                      | Activos de la base por prioridad → cadena `NOTIFY_*_PROVIDERS` y credenciales de entorno. Secretos solo de escritura (`secretConfigured`).                                                                            |
| Branding de tenant                 | `GET/PUT /v1/admin/tenants/:tenantId/branding`; lectura pública `GET /v1/tenants/:slug/branding`                                                               | `branding:read`, `branding:update`                                           | Tokens, `screens.<screenId>` y textos. Fuentes limitadas por `GUARDIAN_BRANDING_FONT_ORIGINS`. Ver [07-theming.md](07-theming.md).                                                                                    |
| Branding de plataforma             | `GET/PUT /v1/admin/platform/branding`; lectura pública `GET /v1/platform/branding`                                                                             | `platform-settings:read`, `platform-settings:update`                         | Lo usa la admin-console.                                                                                                                                                                                              |
| Política MFA y login con passkey   | `PATCH /v1/admin/tenants/:tenantId` con `mfa` y `passkeyLogin`                                                                                                 | actualización de tenants                                                     | `mfa` por tenant y por rol → `MFA_DEFAULT_MODE`; por cliente OAuth en su propio `mfa` (3.14.1). `passkeyLogin` apagado por defecto.                                                                                   |
| Maker-checker                      | Listado, aprobación y rechazo de solicitudes; política por tenant `GET/PUT /v1/admin/tenants/:tenantId/maker-checker/policy`                                   | `maker-checker:read`, `maker-checker:configure`                              | La política del tenant (`enabled` y qué acciones) manda; si no hay, `MAKER_CHECKER_ENABLED`. Las de master key son siempre obligatorias.                                                                              |
| Sitios de captcha                  | `/v1/admin/tenants/:tenantId/captcha-sites` (alta, `PATCH`, `rotate-secret`, `rotate-sitekey`, `metrics`, `restore`, `DELETE`)                                 | ver 04b                                                                      | Tipo de desafío, escalera de riesgo, hostnames y proxies de confianza son por sitio; los tiempos globales son `CAPTCHA_*`.                                                                                            |
| Master keys                        | `GET/POST /v1/admin/master-keys`, `POST …/verify`, `POST …/:version/retire`                                                                                    | ver 04b; maker-checker y step-up                                             | Solo el provider `db` rota por API; con `env`/`file` las ROOT se gestionan fuera.                                                                                                                                     |
| Recursos (APIs) y sus permisos     | `/v1/admin/tenants/:tenantId/resources` (alta, `PATCH`, catálogo, `grants`, `PUT .../roles/:roleId/permissions`, `restore`, `DELETE`)                          | `resources:read`, `resources:create`, `resources:update`, `resources:delete` | Por tenant: el catálogo de permisos de **tu** API y su asignación a roles. Sin variables de entorno. Detalle en [04b §22](04b-api-administracion.md#22-recursos-apis-y-permisos-de-aplicación-por-tenant-oleada-18b). |
| Documentos legales y su aceptación | `/v1/admin/tenants/:tenantId/legal/documents` (publicar, `DELETE`, `restore`, `.../acceptances`, `.../acceptances/export`)                                     | `legal:read`, `legal:create`, `legal:delete`, `legal:users`, `legal:export`  | Por tenant: términos y privacidad versionados, exigidos en el login. Sin variables de entorno. Detalle en [04b §23](04b-api-administracion.md#23-documentos-legales-y-aceptación-de-términos-por-tenant-oleada-19d).  |
| Entidades de configuración         | tenants, usuarios, roles, permisos, clientes OAuth (`/clients`), perfiles, fuentes de identidad y sus reglas `map`, consumers, emisores de confianza, webhooks | por recurso                                                                  | Borrado lógico, `PATCH status` y `restore`; `?includeDeleted=true` con permiso de auditoría.                                                                                                                          |

Lo que **solo** se configura por entorno: URL de base y Redis, issuer y URL de UI, provider y material de master key, algoritmo y rotación de firma, TTL de grants, throttling general, límites y allowlist de salida, retención y anclaje de auditoría de datos, telemetría y todo el bloque de captcha global.

La oleada 17 **tampoco agrega variables de entorno**: la escalada por volumen del captcha (`escalation`: ventana, tramo, bits, umbral del gateway, `blockAt` y cupo de failover) es por sitio, por panel, `PATCH` o `seed.json`; ver [4b §8.3](04b-api-administracion.md). Usa el mismo Redis que el resto de los contadores (`GUARDIAN_REDIS_URL`); sin Redis cuenta por pod. Los sitios sin `escalation` toman los defaults (activa, ventana 600 s, cada 10 pasos, gateway desde 20, sin bloqueo).

La oleada 18b (recursos y permisos de aplicación) tampoco agrega variables de entorno: el catálogo de permisos por recurso, su asignación a roles y la allowlist de recursos de cada cliente (`audiences`) se administran por panel, API o `seed.json` (`resources`). El tope es de 200 permisos por recurso, así que el claim `permissions` del token nunca pasa de 200 entradas (y el tamaño del token sigue acotado por `ACCESS_TOKEN_MAX_TTL_SECONDS` y los perfiles de firma).

La oleada 19d (documentos legales y aceptación de términos) tampoco agrega variables de entorno: los documentos, su vigencia y su obligatoriedad se administran por panel, API o `seed.json` (`legalDocuments`), y la aceptación no guarda IP ni User-Agent, así que no hay retención que configurar (ver [12.10](12-operacion.md)).

### 3.14.1 Política MFA en tres niveles

**MFA es opcional por defecto** (`MFA_DEFAULT_MODE=optional`): quien no tiene un factor enrolado entra con uno solo, y quien lo tiene lo usa. **Solo es obligatorio si lo configurás**, en cualquiera de tres niveles:

| Nivel         | Dónde                                                                         | Campos                                                                                         |
| ------------- | ----------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| Tenant        | `PATCH /v1/admin/tenants/:tenantId`, campo `mfa`                              | `mode` (`off`, `optional`, `required`), `allowedFactors`, `recoveryCountsAsMfa`, `loginAlerts` |
| Rol           | Mismo documento, `mfa.roles.<rol>`                                            | `mode`, `allowedFactors`                                                                       |
| Cliente OAuth | `POST` y `PATCH /v1/admin/tenants/:tenantId/clients[/:clientId]`, campo `mfa` | `mode` (`optional` o `required`), `allowedFactors`                                             |

Resolución para un usuario que entra por un cliente: el **modo más estricto** entre el tenant, sus roles y el cliente (`required` > `optional` > `off`) y los **factores permitidos** son la **intersección** (tenant, unión de los roles del usuario, cliente). Lo ausente no aporta nada: ni un cliente ni un rol sin `mfa` bajan lo que exige otro nivel, y un cliente solo puede declarar `optional` o `required` (`off` no existe a ese nivel). Quien tiene un factor enrolado siempre es desafiado; con `required` y sin factor, el login **fuerza el enrolamiento** (solo con factores permitidos) y el token sale con `amr` `mfa` y `acr` `urn:guardian:acr:2`. Una sesión SSO sin segundo factor no sirve para un cliente `required`: se abre el step-up.

Ejemplo: una app móvil que **no** exige MFA y un backoffice que **sí**, en un tenant opcional donde solo el rol `admin` exige MFA:

```bash
# Tenant: opcional para todos; el rol admin siempre con MFA y solo TOTP o passkey
curl -sS -X PATCH "$ISSUER/v1/admin/tenants/$T" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"mfa":{"mode":"optional","allowedFactors":["totp","webauthn","email"],
              "roles":{"admin":{"mode":"required","allowedFactors":["totp","webauthn"]}}}}'

# App móvil: sin política propia (no aporta; rigen tenant y roles)
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/clients" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"App móvil","type":"public","grantTypes":["authorization_code","refresh_token"],
       "redirectUris":["https://app.example.com/callback"],"scopes":["openid"]}'

# Backoffice: MFA obligatorio SOLO en este cliente, con TOTP o passkey
curl -sS -X POST "$ISSUER/v1/admin/tenants/$T/clients" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"Backoffice","type":"public","grantTypes":["authorization_code","refresh_token"],
       "redirectUris":["https://backoffice.example.com/callback"],"scopes":["openid"],
       "mfa":{"mode":"required","allowedFactors":["totp","webauthn"]}}'

# Quitar la política del cliente
curl -sS -X PATCH "$ISSUER/v1/admin/tenants/$T/clients/$C" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"mfa":null}'
```

Todos los cambios exigen step-up y quedan auditados como `MFA_POLICY_CHANGED` (es/en/pt). Un documento inválido responde **422** con razones cerradas, sin eco de valores. Si los factores del cliente no comparten ninguno con los del tenant, el alta responde 422 `mfa.allowedFactors.disjoint` (con `required` nadie podría enrolar). En el seed (`guardian-seed`), la clave `clientMfa` del `seed.json` aplica la misma forma a los clientes `guardian-console` y `guardian-account`: `"clientMfa": { "guardian-console": { "mode": "required" } }`.

## 3.15 Imágenes login-ui y admin-console

Las dos imágenes usan nginx sin privilegios (puerto `8080`, usuario 101, raíz de solo lectura). El entrypoint valida y renderiza la CSP y `/theme/config.json` al arrancar. Cada origen debe ser `https://host[:puerto]` exacto: sin comodines, rutas, `data:`, `http:` ni comillas, hasta 20 por variable. Un valor inválido hace `exit 1` y el contenedor no arranca. Ver [07-theming.md](07-theming.md).

| Variable                     | Default                             | Rango / valores                       | Efecto                                                                                                 |
| ---------------------------- | ----------------------------------- | ------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `AUTH_SERVER_UPSTREAM`       | `http://auth-server:3000`           | URL del auth-server                   | Destino del proxy same-origin para `/oauth2`, `/v1`, `/captcha` y `/.well-known` (patrón BFF).         |
| `GUARDIAN_CSP_FONT_ORIGINS`  | vacío                               | orígenes https separados por espacios | Se suman a `font-src` (que siempre incluye `'self'`).                                                  |
| `GUARDIAN_CSP_STYLE_ORIGINS` | vacío                               | ídem                                  | Se suman a `style-src`; además se publican en `/theme/config.json` como `fontOrigins` para el cliente. |
| `GUARDIAN_CSP_IMG_ORIGINS`   | vacío                               | ídem                                  | Se suman a `img-src` (`'self' data:` más estos): logos y favicon del branding.                         |
| `GUARDIAN_CSP_FRAME_SRC`     | `'self'` (en la imagen de login-ui) | fuentes CSP, con comillas simples     | `frame-src`; para embeber el widget de captcha servido desde otro origen.                              |

Variables derivadas que calcula el entrypoint (no se definen a mano): `GUARDIAN_CSP_FONT_SRC`, `GUARDIAN_CSP_STYLE_SRC`, `GUARDIAN_CSP_IMG_SRC` y `GUARDIAN_THEME_FONT_ORIGINS_JSON`.

## 3.16 CLI

Se ejecutan desde la imagen del auth-server con la misma configuración que el servidor.

| Comando                                              | Variables que necesita                                                                           | Efecto                                                                                                                  |
| ---------------------------------------------------- | ------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------- |
| `node dist/cli/maintenance.js purge`                 | configuración del servidor                                                                       | Purga de filas vencidas, con advisory lock (un solo pod purga). Pensado para CronJob.                                   |
| `node dist/cli/maintenance.js data-audit-anchor`     | ídem                                                                                             | Ancla la cabeza de `data_audit_log` en `audit_event`.                                                                   |
| `node dist/cli/maintenance.js master-keys-sync`      | ídem                                                                                             | Refleja en la base los estados de master key (retiros).                                                                 |
| `node dist/cli/maintenance.js master-keys-reencrypt` | ídem                                                                                             | Lleva lo cifrado a la versión activa; imprime conteos.                                                                  |
| `guardian-kek-rewrap [--to-kek <n>] [--dry-run]`     | `GUARDIAN_DATABASE_URL`, KEK vieja y nueva (`GUARDIAN_KEK_FILES` o `GUARDIAN_KEK_V<n>`)          | Re-cifra todas las ROOT con la KEK nueva en una transacción. Salida: JSON con conteos.                                  |
| `guardian-master-key-import [--dry-run]`             | entorno actual (`MASTER_KEY_PROVIDER` `env` o `file` con sus ROOT), KEK, `GUARDIAN_DATABASE_URL` | Migra las ROOT de `env`/`file` a la base (provider `db`). Ver [MIGRATION-MASTER-KEY-DB](../MIGRATION-MASTER-KEY-DB.md). |

Ninguno escribe material de clave en el log.

## 3.17 Ejemplos de `.env`

Desarrollo local (valores de ejemplo, nunca los reutilices):

```env
NODE_ENV=development
GUARDIAN_DATABASE_URL=postgresql://guardian:change-me@localhost:5432/guardian?schema=guardian
GUARDIAN_REDIS_URL=redis://localhost:6379
ISSUER_URL=http://localhost:3000
LOGIN_UI_URL=http://localhost:5174
ADMIN_CONSOLE_URL=http://localhost:5175
CORS_ALLOWED_ORIGINS=http://localhost:5174,http://localhost:5175
MASTER_KEY_PROVIDER=env
GUARDIAN_ROOT_V1=<64 o más caracteres hex generados con CSPRNG>
NOTIFY_SMS_PROVIDERS=console
NOTIFY_EMAIL_PROVIDERS=console
NOTIFY_EMAIL_FROM=no-reply@example.com
```

Producción (provider `db` con KEK en archivo; la URL de base y la KEK llegan por Secret):

```env
NODE_ENV=production
ISSUER_URL=https://auth.example.com
LOGIN_UI_URL=https://login.example.com
ADMIN_CONSOLE_URL=https://admin.example.com
CORS_ALLOWED_ORIGINS=https://app.example.com
TRUSTED_PROXIES=10.0.0.0/8
GUARDIAN_DATABASE_URL=postgresql://guardian_app:<secreto>@db.example.com:5432/guardian?schema=guardian
GUARDIAN_REDIS_URL=rediss://redis.example.com:6380
MASTER_KEY_PROVIDER=db
GUARDIAN_KEK_FILES=1:/run/secrets/guardian-kek-v1
GUARDIAN_MASTER_KEY_BOOTSTRAP=true   # solo el primer arranque; luego false
PURGE_ENABLED=false                  # la purga corre en el CronJob
MAKER_CHECKER_ENABLED=true
OUTBOUND_ALLOWED_HOSTS=idp.example.org
NOTIFY_EMAIL_PROVIDERS=smtp
SMTP_HOST=smtp.example.com
NOTIFY_EMAIL_FROM=no-reply@example.com
WEBAUTHN_RP_ID=example.com
```

Imágenes de UI con fuentes y logo propios:

```env
GUARDIAN_CSP_STYLE_ORIGINS=https://fonts.example.com
GUARDIAN_CSP_FONT_ORIGINS=https://fonts.example.org
GUARDIAN_CSP_IMG_ORIGINS=https://cdn.example.com
```

## 3.18 Checklist de configuración en producción

- `NODE_ENV=production`, `ISSUER_URL`, `LOGIN_UI_URL` y `ADMIN_CONSOLE_URL` en https.
- `MASTER_KEY_PROVIDER` en `file` o `db`; KEK por archivo, no por variable.
- `GUARDIAN_MASTER_KEY_BOOTSTRAP` apagada tras el primer arranque.
- `GUARDIAN_REDIS_URL` definida si hay más de una réplica.
- `CORS_ALLOWED_ORIGINS` y `TRUSTED_PROXIES` explícitos.
- Un proveedor real de SMS o email (no `console`).
- `HIBP_API_URL` en https si `HIBP_ENABLED=true`.
- `OTEL_EXPORTER_OTLP_ENDPOINT` si `OTEL_ENABLED=true`.
- Si desplegás la imagen `standalone`: `MIGRATE_ON_START` y `SEED_ON_START` solo donde corresponda (el seed, apagado tras el primer arranque), y `TRUSTED_PROXIES` del PaaS ([3.20](#320-trusted_proxies-por-plataforma-de-dónde-sacar-los-rangos)).

## 3.19 Un solo servicio (imagen `standalone`)

Variables de la imagen `guardian-standalone` (ver [1. Instalación](01-instalacion.md#despliegue-en-un-solo-servicio-free-tier)). **Todas están apagadas por defecto**: sin ellas el auth-server se comporta como en el despliegue de varias imágenes. La imagen ya trae `SERVE_UI=true`, `UI_STATIC_DIR=/app/ui`, `NODE_OPTIONS=--max-old-space-size=320` y las rutas de la CLI de Prisma.

| Variable                     | Default                  | Rango / valores                                      | Efecto                                                                                                                                                                                                                                           |
| ---------------------------- | ------------------------ | ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `SERVE_UI`                   | `false`                  | boolean                                              | Sirve login-ui y admin-console desde el auth-server, en el mismo origen. Si falta `<UI_STATIC_DIR>/login/index.html` o `admin/index.html`, el arranque falla. Avisa si `LOGIN_UI_URL` o `ADMIN_CONSOLE_URL` no tienen el origen de `ISSUER_URL`. |
| `UI_STATIC_DIR`              | `/app/ui`                | ruta                                                 | Directorio con `login/` y `admin/` (el `dist` de cada Vite). Se lee una vez al arrancar (máx. 64 MiB).                                                                                                                                           |
| `GUARDIAN_CSP_FONT_ORIGINS`  | vacío                    | `https://host[:puerto]` separados por espacio o coma | Mismas variables y reglas que las imágenes nginx (3.15): se suman a `font-src`. Hasta 20, sin comodines ni rutas; un valor inválido hace fallar el arranque.                                                                                     |
| `GUARDIAN_CSP_STYLE_ORIGINS` | vacío                    | ídem                                                 | Se suman a `style-src` y se publican en `/theme/config.json`.                                                                                                                                                                                    |
| `GUARDIAN_CSP_IMG_ORIGINS`   | vacío                    | ídem                                                 | Se suman a `img-src` (`'self' data:` más estos).                                                                                                                                                                                                 |
| `MIGRATE_ON_START`           | `false`                  | boolean                                              | Corre `prisma migrate deploy` antes de escuchar, bajo un advisory lock de PostgreSQL. Con varias réplicas en producción conviene el Job aparte. Falla cerrado.                                                                                   |
| `MIGRATE_DATABASE_URL`       | vacío (usa la de la app) | URL `postgres://`                                    | Conexión directa o en modo sesión para migrar y para el lock; obligatoria en la práctica si `GUARDIAN_DATABASE_URL` pasa por un pooler de transacción.                                                                                           |
| `MIGRATE_TIMEOUT_SECONDS`    | `300`                    | 30 a 1800                                            | Tiempo máximo de las tareas de arranque (migrar y sembrar) y de la espera del lock.                                                                                                                                                              |
| `MIGRATE_PRISMA_CLI`         | autodetecta              | ruta a `prisma/build/index.js`                       | CLI de Prisma que se ejecuta como proceso hijo (la imagen standalone la fija). Sin CLI y con `MIGRATE_ON_START=true`, el arranque falla.                                                                                                         |
| `MIGRATE_SCHEMA_PATH`        | `./prisma/schema.prisma` | ruta                                                 | Esquema (junto a su carpeta `migrations/`).                                                                                                                                                                                                      |
| `SEED_ON_START`              | `false`                  | boolean                                              | Corre el seed idempotente (`guardian-seed`) tras migrar, en el mismo lock. Usa `GUARDIAN_SEED_*` y, en producción, `GUARDIAN_SEED_CONFIRM`; `GUARDIAN_SEED_FILE_OPTIONAL=true` tolera un archivo ausente. Apagarlo tras el primer arranque.      |

Notas:

- El puerto sale de `PORT` (que inyectan los PaaS); `HOST` por defecto `0.0.0.0`.
- Pool de Prisma: se limita en la URL de la base, `?connection_limit=5` (por defecto `CPUs x 2 + 1`); con un pooler de transacción agregá `&pgbouncer=true`. Detalle en [2. Base de datos](02-base-de-datos.md).
- La CLI de migración se ejecuta con un entorno mínimo (URL de la base, `PATH`, proxies y `PRISMA_*`): nunca recibe las master keys. El seed hereda el entorno porque necesita la master key.
- Redis sigue siendo opcional (`GUARDIAN_REDIS_URL`); ver la tabla de qué se pierde sin Redis en el capítulo 1.

## 3.20 `TRUSTED_PROXIES` por plataforma (de dónde sacar los rangos)

`TRUSTED_PROXIES` ([3.3](#33-núcleo-red-y-base-de-datos)) le dice al servidor **qué saltos son proxies propios**. Express recorre `X-Forwarded-For` **de derecha a izquierda** mientras cada dirección esté en la lista; la primera que **no** está es la IP del cliente. Por eso hay tres reglas que valen en cualquier plataforma:

1. **Nunca** `0.0.0.0/0` ni `::/0`: cualquiera podría escribir su propia IP en la cabecera.
2. Si hay **dos capas** (por ejemplo Cloudflare delante de un PaaS), confiá en **las dos**: los rangos de la CDN y el del salto que conecta a tu servicio. Con una sola, la IP "del cliente" sería la del otro proxy.
3. Usá el rango **más angosto** que puedas justificar (la subred del balanceador, no toda la nube) y cerrá el acceso directo al origen cuando haya CDN: si el origen acepta conexiones de cualquiera, un atacante que llegue directo no pasa por la CDN y su `X-Forwarded-For` ya no es de fiar.

```mermaid
flowchart LR
  C["Cliente<br/>203.0.113.7"] --> CDN["CDN / WAF<br/>(opcional)"]
  CDN --> LB["Balanceador del PaaS"]
  LB --> S["auth-server<br/>TRUSTED_PROXIES = CDN + LB"]
  S -. "X-Forwarded-For: 203.0.113.7, IP-CDN, IP-LB<br/>(se descartan de la derecha los confiables)" .-> R["req.ip = 203.0.113.7"]
```

**Cómo se mide en cualquier proveedor.** Ninguna tabla reemplaza esto: levantá un contenedor "echo" descartable en la **misma plataforma y el mismo tipo de servicio** (cualquier imagen que imprima las cabeceras y la dirección de origen de la conexión, por ejemplo `mendhak/http-https-echo`), pedile desde tu casa y anotá (a) la cabecera que trae tu IP, (b) la **dirección de origen del socket**, que es el salto a confiar, y (c) cómo viene `X-Forwarded-For`. Con `TRUSTED_PROXIES` vacío, esa dirección de origen es justamente la IP que el auth-server vería como "cliente". Repetí la prueba desde otra red y tras un redeploy: si la dirección de origen cambia dentro de una red privada, confiá en el CIDR de esa red (documentado por el proveedor) y no en direcciones sueltas.

Lo de abajo es de qué documentación sacar cada dato. **Verificá en la página oficial vigente**: los proveedores cambian cabeceras y redes sin avisar, y guardian no puede garantizar valores que no controla. Donde el proveedor no publica un rango, se dice y se da el patrón seguro.

| Plataforma                                         | Cabecera con la IP del cliente                                                                                       | ¿Publica el rango del proxy?                                                                                                                                                    | Qué poner en `TRUSTED_PROXIES`                                                                                                                                                                                                                                                                                                                        |
| -------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Render**                                         | `X-Forwarded-For` (el balanceador agrega la IP del cliente)                                                          | La documentación de Render publica las IP de **salida** de tus servicios (para allowlists de terceros), que **no** sirven acá. No hay un rango de **entrada** documentado.      | Medí con el echo la dirección de origen del socket y confiá en su CIDR privado. Sin poder medir: patrón seguro (abajo).                                                                                                                                                                                                                               |
| **Fly.io**                                         | `Fly-Client-IP` y `X-Forwarded-For` (Fly Proxy)                                                                      | Documenta su **red privada** (6PN, IPv6 `fdaa::/16`) y la lista de cabeceras que agrega el proxy; no un rango público de entrada.                                               | Confirmá con el echo que la conexión del proxy llega desde la red privada de tu organización y confiá en ese CIDR. `Fly-Client-IP` no se lee: guardian usa `X-Forwarded-For`.                                                                                                                                                                         |
| **Railway**                                        | `X-Forwarded-For` (y `X-Real-IP`)                                                                                    | No documenta un rango de entrada. Su red interna usa direccionamiento privado (la del proxy hacia el servicio suele observarse en `100.64.0.0/10`: **comprobalo con el echo**). | El CIDR privado observado con el echo, nunca uno público. Sin poder medir: patrón seguro.                                                                                                                                                                                                                                                             |
| **Heroku**                                         | `X-Forwarded-For` (el router agrega la IP que lo contactó; el resto lo envía el cliente)                             | El router no publica rangos. En **Private Spaces** el espacio tiene un CIDR que ves con `heroku spaces:info`: los routers están dentro.                                         | Common Runtime: medí con el echo (suele ser una IP privada). Private Spaces: el CIDR del espacio. Recordá que lo que el cliente mande a la izquierda de `X-Forwarded-For` no es de fiar: por eso solo se aceptan saltos de la derecha.                                                                                                                |
| **Google Cloud Run**                               | `X-Forwarded-For` (Google Front End; con un balanceador de aplicaciones delante viene `cliente, IP-del-balanceador`) | Google publica sus rangos generales (`goog.json` y `cloud.json` en `gstatic.com/ipranges`) pero **no** el salto interno hacia tu contenedor.                                    | Con balanceador: la **proxy-only subnet** que definís vos (regional) más los rangos que indique la documentación de reglas de firewall de ese tipo de balanceador. Directo: medí con el echo; sin poder medir, patrón seguro.                                                                                                                         |
| **Azure App Service**                              | `X-Forwarded-For` (también `X-Client-IP`/`X-Azure-ClientIP` detrás de Front Door)                                    | App Service **no** publica el rango de sus front-ends; **Front Door** publica los suyos como _service tag_ (`AzureFrontDoor.Backend`).                                          | Atención: App Service suele entregar `X-Forwarded-For` con **puerto** (`203.0.113.7:51234`), que el servidor no interpreta como IP. Medilo con el echo; si aparece el puerto, ponele delante un proxy propio que lo normalice, o usá el patrón seguro. Detrás de Front Door, confiá en su service tag **y** en el salto de App Service.               |
| **AWS (ALB)**                                      | `X-Forwarded-For` (el ALB agrega la IP del cliente; el modo se elige en `routing.http.xff_header_processing.mode`)   | No hay lista pública: los nodos del ALB toman sus IP **de tus subredes**.                                                                                                       | El CIDR de las **subredes del ALB** (las ves en la consola o con `aws elbv2 describe-load-balancers`). Con CloudFront delante: además el prefijo gestionado `com.amazonaws.global.cloudfront.origin-facing` o el servicio `CLOUDFRONT` de `ip-ranges.amazonaws.com/ip-ranges.json`.                                                                   |
| **Kubernetes** (k3s, Rancher, RKE2, EKS, GKE, AKS) | `X-Forwarded-For` (ingress-nginx o Traefik lo agregan)                                                               | No hay rango público: depende de tu CNI y balanceador.                                                                                                                          | El CIDR de **pods** si el ingress corre como pods dentro del cluster (k3s: `10.42.0.0/16` por defecto; medilo), o el del balanceador si va delante. Con `externalTrafficPolicy: Cluster` (el default de los Service `LoadBalancer`) la IP del cliente se pierde por SNAT al nodo: usá `Local` o PROXY protocol. En el chart: `config.trustedProxies`. |
| **Cloudflare** (CDN/WAF)                           | `CF-Connecting-IP` (y `True-Client-IP` en Enterprise); además agrega la IP al `X-Forwarded-For`                      | **Sí**: `https://www.cloudflare.com/ips/` (`ips-v4` e `ips-v6` en texto plano) y la API `GET /client/v4/ips`.                                                                   | Esos rangos **más** el salto de tu origen o PaaS. Los rangos cambian de vez en cuando: automatizá la actualización (un job que baje `ips-v4`/`ips-v6` y regenere la variable) y aceptá tráfico del origen **solo** desde Cloudflare (firewall o _Authenticated Origin Pulls_).                                                                        |

**Patrón seguro cuando no podés medir ni el proveedor publica el rango.** Dejá `TRUSTED_PROXIES` **vacío** (no se confía en `X-Forwarded-For`, así que no se puede falsificar) y compensá la pérdida: todos los usuarios comparten el cupo de la IP del proxy, así que subí `LOGIN_IP_MAX_FAILED_ATTEMPTS` y `THROTTLE_LIMIT` hasta que ese cupo compartido no bloquee a la gente real (el bloqueo por **cuenta** sigue vigente y es el que frena la fuerza bruta). Cuando el proveedor publique el rango, o lo midas, lo declarás y volvés a bajar los cupos ([1, «Un solo servicio»](01-instalacion.md#despliegue-en-un-solo-servicio-free-tier)). Si el captcha o la allowlist `allowedIps` de un API client te ven siempre la misma IP, es este caso.

**Cómo comprobar que quedó bien.** Con el valor puesto, pedí el login desde tu IP conocida y mirá la IP que registra el servidor (el contexto de auditoría y el captcha la guardan): tiene que ser la tuya, no la del proxy ni una privada. Probá además mandar `X-Forwarded-For: 198.51.100.9` a mano: no debe cambiar la IP registrada, porque el salto de la derecha (el real) no se confunde con lo que escribió el cliente. Más síntomas de una mala configuración en [12, tabla de síntomas](12-operacion.md).
