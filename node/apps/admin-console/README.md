# @josepanz/guardian-admin-console

Consola de administración del auth-server (React + Vite), con sesión BFF por cookies HttpOnly: ningún token vive en JavaScript. Es una aplicación (`private`). Páginas: inicio, tenants, usuarios, roles, clients, consumers, identidades, captcha, política de login, notificaciones (proveedores), master keys, branding, auditoría (unificada con la de datos) y aprobaciones (maker-checker). Cada ítem del menú depende de un permiso (`tenants:read`, `users:read`, ...), pero la autoridad real es siempre el servidor. Usa [`@josepanz/guardian-react`](../../packages/react/README.md).

## Correr

```bash
cd node && pnpm install
pnpm --filter @josepanz/guardian-admin-console dev      # http://localhost:5175
pnpm --filter @josepanz/guardian-admin-console build
pnpm --filter @josepanz/guardian-admin-console test
```

El proxy de `vite.config.ts` manda las rutas del auth-server a `http://localhost:3000`. Con compose, el perfil `full` la publica en `127.0.0.1:5175`. El auth-server la conoce por `ADMIN_CONSOLE_URL` y el seed crea el cliente BFF `guardian-console`.

## Pantallas de configuración operativa

| Pantalla           | `screenId`           | Permisos                                                    | Qué hace                                                                                                                   |
| ------------------ | -------------------- | ----------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| Política de login  | `admin-login-policy` | `login-policy:read/update`, `platform-settings:read/update` | Intentos y bloqueos por tenant y por IP (vacío = valor de entorno); exige step-up                                          |
| Notificaciones     | `admin-providers`    | `notification-providers:*`                                  | CRUD de proveedores en base, prueba de envío, estado; el secreto es de solo escritura (la API devuelve `secretConfigured`) |
| Master keys        | `admin-master-keys`  | `master-keys:read/rotate/retire/verify`                     | Rotar y retirar con maker-checker y step-up; verificar KCV y KEK; nunca muestra material                                   |
| Branding           | `admin-branding`     | `branding:read/update`, `platform-settings:update`          | Tokens de tenant y de plataforma, overrides por pantalla y vista previa en vivo                                            |
| Auditoría          | `admin-audit`        | `audit:read`, `audit:verify`, `data-audit:read`             | Eventos con filtros por código, actor, rango y traza; opcionalmente con los cambios de datos                               |
| Auditoría de datos | `admin-data-audit`   | `data-audit:read/verify`                                    | Cambios de las tablas de configuración con el diff antes/después                                                           |

## Pantallas de administración restantes (oleada 14f)

| Pantalla                | `screenId`              | Permisos                          | Qué hace                                                                                                                                                                                                                      |
| ----------------------- | ----------------------- | --------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Clientes OAuth          | `admin-oauth-clients`   | `clients:*`                       | Alta con redirect URIs exactas y grants en allowlist, secreto una vez, rotar con gracia, JWKS de `private_key_jwt`, estado, borrar y restaurar                                                                                |
| Recursos (APIs)         | `admin-resources`       | `resources:*`                     | APIs del integrador con su catálogo de permisos (es/en/pt), asignación a roles y allowlist de recursos en el cliente OAuth; borrar y restaurar                                                                                |
| Reglas de email         | `admin-email-rules`     | `email-rules:*`                   | Rulesets allowlist/denylist por tenant: reglas con prioridad y vigencia, "sin efecto", probar con traza (y regla borrador), importar/exportar CSV, copiar, suspender (kill switch) y cambiar de modo conservando el resultado |
| Emisores de confianza   | `admin-trusted-issuers` | `trusted-issuers:*`               | JWKS registrada (solo claves públicas), algoritmos, audiencias y clientes autorizados para token exchange y jwt-bearer; borrar y restaurar                                                                                    |
| Webhooks                | `admin-webhooks`        | `webhooks:*`                      | Alta con la clave de firma mostrada una vez, pausar, rotar la clave, borrar y restaurar (el restore rota la clave)                                                                                                            |
| Claves de firma         | `admin-signing-keys`    | `signing-keys:read/rotate/retire` | Listar estados, rotar con pre-publicación en la JWKS y retirar; nunca muestra material privado                                                                                                                                |
| Mantenimiento           | `admin-maintenance`     | `maintenance:purge`               | Purga bajo demanda (la misma tarea del job y el CronJob); solo conteos                                                                                                                                                        |
| Aprobaciones (política) | `admin-approvals`       | `maker-checker:read/configure`    | Si el doble control está activo en el tenant y para qué acciones; las de master key son siempre obligatorias                                                                                                                  |
| Identidades (mapeo)     | `admin-sources`         | `identity-sources:read/update`    | Reglas `map`: atributo del usuario externo a rol o claim, con la allowlist de claims y sin roles privilegiados                                                                                                                |

En todos los listados (tenants, usuarios, roles, clients, perfiles, consumers, sources, identidades, captcha y proveedores) hay activar, inactivar (`PATCH status`) y, donde el API lo ofrece, restaurar (`POST …/restore`), más el filtro **Incluir eliminados** (`?includeDeleted=true`, solo con `audit:read`). Los secretos nunca se muestran: los de un solo uso (`SecretOnce`) viven en el estado de la pantalla.

## Configuración

Sin variables de build. Consume la API `/v1/admin/*` del auth-server con un token cuya audiencia es `ADMIN_API_AUDIENCE`. Ver [`docs/OPERATIONS.md`](../../../docs/OPERATIONS.md), sección "Consola, Mi cuenta y sesión BFF".

Variables del contenedor (imagen `guardian-admin-console`):

| Variable                     | Default                   | Efecto                                                                                                                 |
| ---------------------------- | ------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `AUTH_SERVER_UPSTREAM`       | `http://auth-server:3000` | Destino del proxy same-origin (BFF)                                                                                    |
| `GUARDIAN_CSP_FONT_ORIGINS`  | vacío                     | Orígenes https que se suman a `font-src`                                                                               |
| `GUARDIAN_CSP_STYLE_ORIGINS` | vacío                     | Orígenes https que se suman a `style-src`; también los publica `/theme/config.json` como orígenes de fuente permitidos |
| `GUARDIAN_CSP_IMG_ORIGINS`   | vacío                     | Orígenes https que se suman a `img-src` (logo y favicon del branding de plataforma)                                    |

Son orígenes `https://host[:puerto]` separados por espacios, sin ruta ni comodines; un valor inválido hace que el contenedor no arranque. `img-src` ya no acepta `https:` genérico. La CSP es una cabecera de nginx armada al arrancar (la define [`csp.ts`](csp.ts)); el build ya no la incrusta como `<meta>`. La imagen sigue siendo no-root y compatible con raíz de solo lectura.

## Branding y personalización

- **Branding de plataforma** (`PUT /v1/admin/platform/branding`, lectura pública `GET /v1/platform/branding`): paleta clara y oscura, modo `auto`/`light`/`dark`, radio, espaciado, sombra, estilo de botón, posición del logo, favicon y fuente (solo de orígenes permitidos), todo por `style.setProperty`: sin estilos en línea.
- **Por pantalla:** la raíz de cada pantalla es `.gd-shell[data-gd-screen="admin-<pantalla>"]` y `screens.<screenId>` se mezcla sobre el global en esa raíz.
- **`custom.css` sin reconstruir la imagen:** nginx sirve `/theme/custom.css` (vacío por defecto) DESPUÉS de `styles.css`; montá un volumen o un ConfigMap en `/usr/share/nginx/html/theme` (ver [`docker-compose.yml`](../../../docker-compose.yml) y [`deploy/k8s`](../../../deploy/k8s/base/ui.yaml)).
- **Contrato:** catálogo de pantallas, clases `gd-*` y variables CSS en [`docs/THEMING.md`](../../../docs/THEMING.md).

## Más información

- [auth-server](../auth-server/README.md), [arquitectura](../../../docs/ARCHITECTURE.md)
- [Guía para asistentes de código](../../../AGENTS.md)
