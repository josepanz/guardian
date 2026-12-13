# OPERATIONS — guardian

Guía de operación del `auth-server` y su entorno. Complementa a `SECURITY.md` y `.context/rules/infra.md`. Todos los valores de ejemplo son ficticios.

## 1. Piezas y qué guarda estado

| Pieza                                        | Estado                                                                                                                                  | Si se pierde                                                                                 |
| -------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| PostgreSQL                                   | Todo lo persistente: tenants, usuarios, clients, credenciales (solo hashes con clave), claves de firma (envueltas con GKB-1), auditoría | Se restaura del backup (sección 5). Sin la base no hay servicio                              |
| Master key (`GUARDIAN_ROOT_V<n>` o archivos) | Raíz de toda derivación (GKD-1) y de los envoltorios GKB-1/GEE-1                                                                        | **Irrecuperable sin custodia.** Sin ella la base es inservible: es el secreto más importante |
| Redis                                        | Rate limit compartido, pub/sub del feed de revocaciones, contadores del captcha                                                         | Sin estado crítico: se degrada a memoria por pod y se reconstruye solo                       |
| Imágenes                                     | Ninguno                                                                                                                                 | Se reconstruyen del tag                                                                      |

## 2. Despliegue

### 2.1 Docker Compose (desarrollo y demos)

```bash
cp .env.example .env            # solo placeholders: cambiar POSTGRES_PASSWORD y GUARDIAN_ROOT_V1
docker compose --profile core up -d --build   # postgres, redis, mailpit, migrate (one-shot), auth-server
docker compose --profile full up -d --build   # + login-ui (:5174) y admin-console (:5175)
curl -fsS http://127.0.0.1:3000/health/ready
docker compose --profile full down -v         # baja todo y borra el volumen de la base
```

- `migrate` corre una vez (`prisma migrate deploy`) y el server arranca solo si terminó bien (`service_completed_successfully`). Las migraciones **nunca** corren en el arranque del server.
- Datos demo: `pnpm --filter @josepanz/guardian-auth-server db:seed` desde `node/` con `GUARDIAN_DATABASE_URL` apuntando a la base. El seed usa una contraseña de admin de desarrollo que avisa por stderr: definir `SEED_ADMIN_PASSWORD`.
- Alta inicial real (tenant de plataforma y primer administrador): CLI `guardian-seed` de la imagen del server (`node dist/cli/seed.js`), idempotente, sin contraseña por defecto y con confirmación en producción (`GUARDIAN_SEED_CONFIRM` = slug del tenant). En compose es el servicio opcional del perfil `seed` y en Kubernetes el componente `deploy/k8s/components/seed`. Ver `docs/guide/01-instalacion.md`.
- Mailpit recibe los correos en `http://127.0.0.1:8025`.
- El runtime es distroless no-root con filesystem de solo lectura. Para depurar, usar `--build-arg RUNTIME_IMAGE=node:24.24.0-alpine` (alpine, usuario no-root) en un build aparte.

### 2.2 Kubernetes (kustomize)

```bash
kubectl kustomize deploy/k8s/overlays/qa | less      # revisar siempre antes de aplicar
kubectl apply -f deploy/k8s/base/secret.example.yaml # SOLO en dev: copiar, poner valores reales y NO commitear
kubectl -n guardian-qa delete job guardian-migrate --ignore-not-found   # los Jobs son inmutables
kubectl apply -k deploy/k8s/overlays/qa
kubectl -n guardian-qa rollout status deploy/guardian-auth-server
```

- Overlays: `dev` (1 réplica, master key por env), `qa` (2) y `prod` (3, master key como **archivo** montado desde el Secret `guardian-master-keys`, `MASTER_KEY_PROVIDER=file`).
- Los secretos (`guardian-secrets`: `GUARDIAN_DATABASE_URL`, `GUARDIAN_REDIS_URL`; `guardian-master-keys` en prod) vienen de ExternalSecrets/Vault: ver `deploy/k8s/base/externalsecret.example.yaml` (comentado). Nunca en el repo.
- Orden de un despliegue: migraciones (Job) → auth-server (rolling, `maxUnavailable: 0`) → UIs. Las migraciones deben ser compatibles hacia atrás con la versión anterior del server (expand/contract), porque durante el rolling conviven las dos.
- CronJobs: `guardian-purge` (purga de filas vencidas, cada hora) y `guardian-master-keys-retire` (refleja en la base el estado de las master keys, diario). Los pods del server tienen `PURGE_ENABLED=false`.
- Los tags de imagen los fija el pipeline (`deploy.yml` o `ci/gitlab/deploy.yml`) sobre las marcas `# guardian-*` de cada overlay. **Nunca `latest`**; prod exige un tag explícito. El deploy se omite sin fallar si no existe `KUBE_CONFIG_B64`.
- Ingress y cert-manager: `deploy/k8s/base/ingress.example.yaml` (comentado). Para TLS híbrido post-cuántico (`X25519MLKEM768`) hace falta un controlador con OpenSSL 3.5 o superior.

## 3. Rotación de la master key (con ceremonia)

Las versiones conviven: cada fila guarda con qué versión se envolvió (`masterKeyVersion`). Una versión puede estar `active` (la única que envuelve y deriva material nuevo), `verify-only` (solo abre lo viejo) o `retired`.

**Cuándo:** calendario (anual), baja de un custodio, sospecha de exposición (ver sección 6).

**Ceremonia (dual control y split knowledge, SSS-1):**

1. Sala y equipo limpios, al menos 2 custodios presentes, sin grabaciones, máquina sin red. Registrar fecha, participantes y motivo en el acta.
2. Generar la nueva ROOT y repartirla. En una máquina de confianza:
   - Shamir k-de-n: `guardian-keyceremony split --mode shamir --n 5 --k 3 --generate` (cada share se imprime **una sola vez**; no se escribe a disco salvo `--out-dir`).
   - Componentes XOR: `guardian-keyceremony split --mode xor --n 3 --generate`.
3. Anotar el **KCV** que imprime la herramienta (6 hex). Cada custodio recibe su share en un sobre sellado o token cifrado, distinto por custodio.
4. Verificación cruzada antes de usarla: reunir el quórum, `guardian-keyceremony combine ... --expected-kcv <KCV>` y confirmar que el KCV coincide. Destruir el material combinado (`fill(0)` en memoria; si hubo archivo temporal, borrado seguro).
5. Cargar la versión nueva al ambiente sin retirar la vieja:
   - k8s prod: agregar `v2` al Secret `guardian-master-keys` y a `MASTER_KEY_FILES=1:/run/secrets/master/v1,2:/run/secrets/master/v2`; `GUARDIAN_ROOT_STATES=1:verify-only,2:active` si se quiere explícito (por defecto la mayor es `active`).
   - Rolling restart del server y de los CronJobs. El log del arranque muestra `Master keys cargadas: v1=verify-only(kcv ..) v2=active(kcv ..)`: **comparar los KCV con el acta**.
6. El CronJob `guardian-master-keys-retire` (o `maintenance.js master-keys-sync`) refleja los estados en `master_key_version`.
7. Lo nuevo ya se envuelve con la v2; lo viejo sigue abriéndose con la v1. Cuando ninguna fila referencia la v1 (consultar las columnas `master_key_version` de las tablas con material envuelto) y pasó la retención de backups que la necesitan, marcarla `retired` (`1:retired`) y retirarla del Secret.
8. Guardar los shares de la v1 hasta que expire el último backup que dependa de ella; luego destruirlos y actualizar el acta.

Limitación conocida: con `env`/`file` no hay un comando de re-envoltorio masivo; la v1 se retira por desuso. Con el provider `db` el retiro re-cifra todo y conserva la verificación de auditoría (sección 3b). Con `env`/`file`, **retirar una versión implica perder la verificación de lo sellado con ella** (eventos de auditoría y anclajes): mantenerla `verify-only` si hace falta verificar. Si hay que retirarla antes (compromiso), ver sección 6.

## 3b. Master key en base (`MASTER_KEY_PROVIDER=db`)

Las ROOT viven en `master_key_version.wrapped_root`, cifradas con la **KEK** (AES-256-GCM, AAD `guardian:root:v<n>`); la KEK nunca está en la base (jerarquía en `docs/SECURITY-MODEL.md`). Migración desde `env`/`file`: `docs/MIGRATION-MASTER-KEY-DB.md`.

- **Variables:** `GUARDIAN_KEK_FILES=1:/run/secrets/kek_v1,2:/run/secrets/kek_v2` (hex de 32 bytes por archivo; recomendado), `GUARDIAN_KEK_V<n>` (solo desarrollo; en producción se rechaza salvo `MASTER_KEY_ALLOW_ENV_IN_PRODUCTION`), `GUARDIAN_MASTER_KEY_BOOTSTRAP` (crea la v1 solo si la base no tiene ninguna versión; apagarla después) y `MASTER_KEY_RELOAD_SECONDS` (cada cuánto un pod relee estados y KEK, 30 por defecto).
- **Arranque:** descifra cada ROOT `active` y `verify-only`, recalcula el KCV y lo compara; ante una KEK equivocada, un KCV distinto o una fila sin ROOT envuelta el arranque falla cerrado. La línea `Master keys cargadas: ...` muestra versión, estado y KCV (comparar con el acta de la ceremonia).
- **Rotar la master key** (plataforma, permiso `master-keys:rotate`, step-up MFA): `POST /v1/admin/master-keys` responde 202 con `requestId`, `version` y `kcv` de la ROOT nueva (generada por CSPRNG en el servidor y guardada envuelta). Otra persona con `maker-checker:approve` y step-up MFA la aprueba en `POST /v1/admin/tenants/:tenantId/maker-checker/:requestId/approve`; recién ahí la versión pasa a `active` y la anterior a `verify-only`. Un pedido rechazado o vencido libera el cupo (una sola pendiente a la vez). Los demás pods la ven en el próximo ciclo de relectura (`MASTER_KEY_RELOAD_SECONDS`); hasta entonces siguen cifrando con la anterior, que sigue abriendo todo.
- **Retirar** (`master-keys:retire`): `POST /v1/admin/master-keys/:version/retire` solo acepta una versión `verify-only`; si hay credenciales o tokens vivos atados a ella responde 422 (`MASTER_KEY_IN_USE`) con el recuento por tabla. Aprobado el pedido, el job de re-cifrado lleva a la versión activa todo lo cifrado con la master key (`identity_source.secret_ciphertext`, `mfa_factor.secret_ciphertext`, `captcha_site.gateway_secret`, `signing_key.private_key_block`, `notification_provider.secret_block`), verifica que no quede nada deposita el escrow de verificación de auditoría de esa versión (solo `K("audit-chain", v)` envuelta con la KEK, para que `audit_event` y los anclajes sigan verificando) y marca la versión `retired`. Hacerlo pasado `MASTER_KEY_RELOAD_SECONDS` desde la rotación, para que todos los pods ya conozcan la activa. El mismo job se puede correr solo: `node dist/cli/maintenance.js master-keys-reencrypt` (idempotente; imprime conteos).
- **Verificar** (`master-keys:verify`, step-up MFA): `POST /v1/admin/master-keys/verify` con `{ "version": n }` opcional recalcula el KCV descifrando con la KEK y lo compara con el guardado y con el cargado en memoria; no cambia nada y no devuelve material.
- **Rotar la KEK:** (1) montar la KEK nueva **junto a** la vieja (`GUARDIAN_KEK_FILES=1:...,2:...`) y reiniciar o esperar la relectura de todos los pods; (2) `node dist/cli/kek-rewrap.js [--to-kek 2] [--dry-run]` (alias `guardian-kek-rewrap`) re-cifra **todas** las ROOT, también las retiradas y la pendiente, y el escrow de auditoría, en una sola transacción (si una falla, no cambia ninguna) y verifica cada KCV; (3) comprobar con `POST /v1/admin/master-keys/verify`; (4) retirar la KEK vieja del gestor de secretos cuando ya no haga falta para restaurar backups.
- **Backups:** la base sola no abre nada; para restaurar hace falta además la KEK con la que estaban envueltas las ROOT (`kek_version`). Conservar las KEK viejas mientras exista un backup que las necesite.
- **Qué no se re-cifra y bloquea el retiro:** secretos de cliente, API credentials, sitios de captcha y los tokens, códigos y sesiones vivos atados a la versión. Dejarlos vencer, rotarlos o darlos de baja y reintentar.

## 4. Rotación de claves de firma (JWKS)

Automática y sin ventana de fallo (`SigningKeysService`): la clave siguiente se **pre-publica** en la JWKS como `pending` (nunca firma mientras tanto), y después se activa; la anterior queda publicada hasta que vencen los tokens que firmó.

- Config: `SIGNING_ROTATION_ENABLED` (por defecto `true`), `SIGNING_KEY_ROTATION_DAYS` (30), `SIGNING_ROTATION_CHECK_SECONDS`, `SIGNING_ALG` (`ES256` o `RS256`). Un advisory lock evita rotaciones dobles entre réplicas.
- Verificar: `curl -s $ISSUER_URL/.well-known/jwks.json` debe mostrar la clave activa y, durante la rotación, la pendiente. Los adapters cachean la JWKS: dejar pasar un ciclo de caché antes de retirar la anterior.
- Rotación manual de emergencia: poner `SIGNING_KEY_ROTATION_DAYS=1` y esperar el próximo chequeo, o reiniciar con una base donde la clave activa esté marcada como retirada (ver sección 6, paso 4). Los access tokens duran como máximo 15 minutos (`ACCESS_TOKEN_MAX_TTL_SECONDS=900`).

## 5. Backup y recuperación ante desastres (DR)

**Qué respaldar**

- PostgreSQL: backup lógico diario (`pg_dump --format=custom`) más archivado de WAL (PITR) si el proveedor lo ofrece. Retención sugerida: 7 diarios, 4 semanales, 6 mensuales.
- La master key: **por separado y nunca junto a la base** (la base sola no sirve a un atacante; juntas sí). Custodia por shares (sección 3). Es el único artefacto sin el cual el resto no se recupera.
- Configuración (ConfigMap/overlays, en git) y los manifiestos de ExternalSecrets. Redis no se respalda.

**Objetivos sugeridos:** RPO 24 h (1 h con PITR), RTO 2 h.

**Restauración**

1. Aprovisionar PostgreSQL limpio y restaurar (`pg_restore --clean --if-exists`), o PITR al instante deseado.
2. Reunir el quórum de custodios, reconstruir la ROOT de la versión que usa el backup y verificar el KCV contra el acta.
3. Desplegar el overlay con esa master key como `active` o `verify-only`, y correr el Job de migraciones (`prisma migrate deploy`): es idempotente y deja la base en el esquema del tag desplegado.
4. Esperar `/health/ready` (base, clave de firma y Redis en `up`). Si el backup es anterior a una rotación de firma, las claves restauradas siguen siendo válidas; los tokens emitidos después del backup se invalidan (los clientes vuelven a autenticarse).
5. Revocaciones perdidas: lo revocado después del instante del backup vuelve a estar vigente. Reaplicar las revocaciones desde el registro de auditoría externo o rotar las credenciales afectadas.
6. **Probar la restauración al menos cada trimestre** en un ambiente aparte y dejar el acta.

## 6. Runbook: key filtrada

Clasificar primero qué se filtró y aplicar la fila correspondiente. Medir siempre desde la detección: **contener primero, investigar después**.

| Qué se filtró                                                             | Acción inmediata                                                                                                                                                                                                                                          |
| ------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| API key / secreto de un client (GAK-1, `gcs1_`)                           | Revocar la credencial (`POST /v1/admin/tenants/:t/api-clients/:id/credentials/:kid/revoke`). El push SSE avisa a los validadores en menos de 2 s y el feed de polling cubre a los que se perdieron el evento. Emitir una nueva con rotación y gracia cero |
| Secreto de captcha o sitekey                                              | Rotar la secreta o la sitekey del sitio (con gracia solo si no hay abuso activo)                                                                                                                                                                          |
| Credenciales de un proveedor (SMS, email, SMTP) o `GUARDIAN_DATABASE_URL` | Rotarlas en el proveedor primero y luego actualizar el Secret; reiniciar                                                                                                                                                                                  |
| Clave privada de firma                                                    | Pasos 1 a 6 de abajo                                                                                                                                                                                                                                      |
| Master key (ROOT)                                                         | Pasos de abajo y ceremonia completa (sección 3) con retiro inmediato de la versión comprometida                                                                                                                                                           |

**Clave de firma o master key filtrada:**

1. **Declarar el incidente**, abrir canal y acta, congelar despliegues no relacionados.
2. **Contener:** revocar o suspender los clients privilegiados que puedan haber sido abusados; cortar el acceso de red del actor si se conoce (NetworkPolicy o WAF).
3. **Master key:** ejecutar la ceremonia de la sección 3 con una ROOT nueva. Marcar la comprometida `retired` apenas se complete el re-envoltorio manual de lo imprescindible. Lo cifrado con ella debe tratarse como expuesto: rotar secretos de MFA (GEE-1), de IdP y de proveedores almacenados.
4. **Clave de firma:** forzar la rotación inmediata y retirar la comprometida de la JWKS (marcarla `retired` en `signing_key`; los tokens que firmó dejan de validar). Todos los access tokens vivos se invalidan: es el efecto buscado.
5. **Sesiones y refresh tokens:** revocar sesiones del tenant afectado (o de todos) para forzar reautenticación.
6. **Verificar:** `/health/ready` en verde, JWKS con la clave nueva, validadores de los adapters aceptando tokens nuevos y rechazando los viejos, y revisar la auditoría (`audit_event` es append-only y encadenada) por uso anómalo durante la ventana de exposición.
7. **Cerrar:** causa raíz (cómo se filtró), línea de tiempo, alcance, acciones preventivas (reglas de gitleaks/secret scanning con el prefijo GAK-1, ya incluidas en CI) y aviso a quien corresponda.

## 7. Observabilidad y comprobaciones rápidas

- `GET /health/live` (el proceso responde) y `GET /health/ready` (base, clave de firma activa y Redis; fallo cerrado).
- Logs JSON sin PII; el `traceId` de los errores del cliente correlaciona con el log del server.
- Tras cada despliegue: `kubectl -n guardian-<env> get pods,hpa,pdb`, `kubectl -n guardian-<env> logs job/guardian-migrate` y los logs de los CronJobs (`guardian-purge`).
- Límites: cada pod tiene requests y limits; el HPA escala por CPU (70 %) y memoria (80 %). Si el HPA topa en el máximo, revisar primero Argon2id (CPU) antes de subir el tope.

## 7b. Auditoría de datos (`data_audit_log`)

- Cada alta, cambio o baja de una tabla de configuración (tenant, usuario, rol, permiso, fuente de identidad y reglas, cliente, perfil, consumer, API client y credenciales, sitio de captcha, webhook, emisor de confianza y las tablas de vínculo) la registra un trigger de la base (`fn_guardian_data_audit`), no el código: lo que se escriba por fuera de la aplicación también queda.
- Quién cambia viaja en la transacción: la API de administración toma el usuario del token, el trace id, la IP, el user agent y el motivo del encabezado opcional `X-Change-Reason` (hasta 200 caracteres). Sin contexto, el actor es `system:<application_name>`.
- El log es append-only (el trigger rechaza `UPDATE`, `DELETE` y `TRUNCATE`). La única excepción es la purga por retención (`GUARDIAN_DATA_AUDIT_RETENTION_DAYS`, 365 por defecto), que recorta el prefijo más viejo desde el job de purga con el rol de sesión `guardian.purge`.
- `old_data` y `new_data` nunca llevan secretos: se excluyen las columnas de `data_audit_redaction`, las que terminan en `_hash`, `_block` o `_encrypted` y las que empiezan con `secret` o `wrapped`. Para ocultar otra columna basta un `INSERT` en esa tabla desde una migración.
- Integridad: cada registro lleva una cadena de firmas (`sha256`, verificable sin clave) y el log una cadena global de hashes. Cada `GUARDIAN_DATA_AUDIT_ANCHOR_INTERVAL_SECONDS` el servidor ancla la cabeza en la cadena `audit_event` del ámbito global (sellada con HMAC de clave derivada de la master key); también se puede forzar con `node dist/cli/maintenance.js data-audit-anchor`.
- Consulta: `GET /v1/admin/tenants/:tenantId/data-audit` (permiso `data-audit:read`; filtros `table`, `recordId`, `actor`, `from`, `to`, paginación por `before`). Verificación de las dos cadenas y de los anclajes: `POST /v1/admin/platform/data-audit/verify` (permiso de plataforma `data-audit:verify`). Detecta edición de filas, huecos y truncado de la cola respecto del último anclaje.
- Una migración que agregue una tabla auditada incluye las columnas estándar (`created_by`, `last_changed_at`, `last_changed_by`, `changed_reason`, `aud_version`, `checksum`, `change_signature`) y termina con `SELECT fn_guardian_data_audit_sync();`.

## 8. Consola, "Mi cuenta" y sesión BFF

- Variables: `ADMIN_CONSOLE_URL` (origen de admin-console; https en producción, sin default en producción: sin ella la consola no se acepta como origen), `SELF_API_AUDIENCE` (default `<ISSUER_URL>/v1/me`) y `ADMIN_API_AUDIENCE`.
- Clientes BFF: el seed crea `guardian-console` y `guardian-account` (públicos, `cookieSession`, redirect `<origen de la UI>/v1/bff/callback`). Para otro tenant u origen se crea un cliente equivalente; el host de la petición debe coincidir con un `redirect_uri` registrado, así que el proxy debe conservar `Host` (nginx: `$http_host`).
- Operador de plataforma: los permisos de plataforma (`master-keys:*`, `notification-providers:*`, `signing-keys:read|rotate|retire`, `maintenance:purge`, `platform-settings:*`) los recibe solo el admin del tenant de plataforma (`guardian-seed`) o del demo. Los tenants nuevos no los reciben; asignarlos a mano a quien opere la plataforma.
- Passkey como primer factor: `PATCH /v1/admin/tenants/:id` con `{ "passkeyLogin": true }` (o la consola); exige step-up. Requiere que `WEBAUTHN_RP_ID` y los orígenes correspondan al login-ui (por defecto se derivan de `LOGIN_UI_URL`).
- Política MFA de una fuente federada: `federatedMfaPolicy` en la fuente (`require_local_mfa` por defecto). Cambiarla a `trust_idp_amr` exige step-up y queda auditado.
- Verificar la cadena de auditoría: consola (Auditoría → Verificar cadena) o `POST /v1/admin/tenants/:t/audit/verify`. Un resultado `ok: false` es un incidente: tratar como manipulación (sección 6).
