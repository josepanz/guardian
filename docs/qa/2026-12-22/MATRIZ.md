# Matriz de cobertura del recorrido (pantalla × función)

Leyenda: ✅ probado · ❌ falla · ➖ no aplica · ⏳ no probado (con motivo en las notas).
`(R)` = depende de un arreglo recién hecho que la demo en ejecución aún no tiene: el recorrido lo anota como
`pendiente-verificar-en-demo` y se confirma al recompilar y reiniciar (ver «Pendientes de verificar en demo»).
Archivos = `node/e2e/walkthrough/NN-*.walk.ts`. Columnas comunes a TODAS las secciones de la consola:
**Permisos** ✅ (`13-permisos`: carla y gabriela, URL directa + API 401/403/404), **i18n** ✅ (`03-admin`: claves crudas
en es en cada sección + vistazo en en; paridad es/en/pt por vitest), **Responsive** ✅ (`04-responsive`: 3 anchos).

## 1. admin-console (menú, `src/router.ts`)

| Pantalla (screenId)                             | Listar | Detalle | Crear | Editar | Borrar | Restaurar | Exportar | Vacío/Error | Archivos           |
| ----------------------------------------------- | :----: | :-----: | :---: | :----: | :----: | :-------: | :------: | :---------: | ------------------ |
| Inicio (`admin-home`)                           |   ✅   |   ➖    |  ➖   |   ➖   |   ➖   |    ➖     |    ➖    |     ➖      | 03, 13             |
| Tenants (`admin-tenants`)                       |   ✅   |   ➖    |  ✅   |   ✅   |   ✅   |    ✅     |    ➖    |     ⏳      | 03, 11             |
| Usuarios (`admin-users`)                        |   ✅   |   ✅    |  ✅   |   ✅   |   ✅   |    ✅     |    ✅    |     ✅      | 03, 08, 14, 15     |
| Roles (`admin-roles`)                           |   ✅   |   ✅    |  ✅   |   ✅   |   ✅   |    ✅     |    ✅    |     ✅      | 03, 08, 12, 15     |
| Clients (`admin-clients`)                       |   ✅   |   ✅    |  ✅   |   ✅   |   ✅   |    ✅     |    ✅    |     ⏳      | 03, 09, 15         |
| Clientes OAuth (`admin-oauth-clients`)          |   ✅   |   ✅    |  ✅   |   ✅   |   ✅   |    ✅     |    ➖    |     ⏳      | 03, 06, 07, 09     |
| Emisores de confianza (`admin-trusted-issuers`) |   ✅   |   ✅    |  ✅   |   ✅   |   ✅   |    ✅     |    ➖    |     ⏳      | 09                 |
| Webhooks (`admin-webhooks`)                     |   ✅   |   ✅    |  ✅   |   ✅   |   ✅   |    ✅     |    ➖    |     ✅      | 03, 05             |
| Reglas de email (`admin-email-rules`)           |   ✅   |   ✅    |  ✅   |   ✅   |   ✅   |    ✅     |    ✅    |     ⏳      | 03, 10             |
| Recursos (`admin-resources`)                    |   ✅   |   ✅    |  ✅   |   ✅   |   ✅   |    ✅     |    ✅    |     ⏳      | 03, 09, 15         |
| Documentos legales (`admin-legal`)              |   ✅   |   ✅    |  ✅   |   ➖   |   ✅   |    ✅     |    ✅    |     ⏳      | 03, 11, 15         |
| Consumers y sources (`admin-consumers`)         |   ✅   |   ➖    |  ✅   |   ✅   |   ✅   |    ✅     |    ➖    |     ⏳      | 09                 |
| Identidades (`admin-sources`)                   |   ✅   |   ✅    |  ⏳   |   ⏳   |   ⏳   |    ⏳     |    ➖    |     ⏳      | 03                 |
| Captcha (`admin-captcha`)                       |   ✅   |   ✅    |  ✅   |   ✅   |   ✅   |    ✅     |    ➖    |     ⏳      | 03, 10             |
| Política de login (`admin-login-policy`)        |   ✅   |   ➖    |  ➖   |   ✅   |   ➖   |    ➖     |    ➖    |     ⏳      | 03, 10             |
| Notificaciones (`admin-providers`)              |   ✅   |   ⏳    |  ⏳   |   ⏳   |   ⏳   |    ➖     |    ➖    |     ⏳      | 03                 |
| Master keys (`admin-master-keys`)               |   ✅   |   ➖    |  ➖   |   ⏳   |   ⏳   |    ➖     |    ➖    |     ⏳      | 03, 15 (verificar) |
| Claves de firma (`admin-signing-keys`)          |   ✅   |   ➖    |  ✅   |   ➖   |   ✅   |    ➖     |    ➖    |     ✅      | 11                 |
| Mantenimiento (`admin-maintenance`)             |   ✅   |   ➖    |  ➖   |   ➖   |   ➖   |    ➖     |    ➖    |     ⏳      | 15                 |
| Branding (`admin-branding`)                     |   ✅   |   ➖    |  ➖   |   ✅   |   ➖   |    ➖     |    ➖    |     ⏳      | 03, 11             |
| Auditoría (`admin-audit`)                       |   ✅   |   ➖    |  ➖   |   ➖   |   ➖   |    ➖     |    ✅    |     ⏳      | 03, 15             |
| Atributos (`admin-attributes`)                  |   ✅   |   ✅    |  ✅   |   ⏳   |   ✅   |    ✅     |    ➖    |     ✅      | 03, 04, 16         |
| Auditoría de datos (`admin-data-audit`)         |   ✅   |   ✅    |  ➖   |   ➖   |   ➖   |    ➖     |    ✅    |     ⏳      | 03, 15             |
| Aprobaciones (`admin-approvals`)                |   ✅   |   ➖    |  ✅   |   ✅   |   ➖   |    ➖     |    ➖    |     ✅      | 12                 |
| Mi cuenta (login-ui `account`)                  |   ✅   |   ✅    |  ➖   |   ✅   |   ✅   |    ➖     |    ➖    |     ✅      | 02, 14             |

Notas por fila (lo que NO está en ✅ y por qué):

- **Tenants / Restaurar**: verificado tras el reinicio con el fix F1 (archivo 11: reactivar, eliminar y restaurar un tenant suspendido).
- **Tenants / Vacío-Error, Clients, Clientes OAuth, Emisores, Reglas de email, Recursos, Legales, Consumers, Captcha, Política, Mantenimiento, Branding, Auditoría**: el estado vacío y el de error por pantalla no se fuerzan en el recorrido (los datos de la demo nunca dejan las listas vacías); lo cubren los vitest de cada pantalla (`admin-console/src/*.test.tsx`) y el componente común `DataTable`. Sí se vieron errores reales de validación en Webhooks (URL inválida), Roles (permiso inexistente), Aprobaciones (autoaprobación 403) y Reglas de email.
- **Identidades**: solo se recorren las plantillas de proveedor y la edición de `internal`; crear una fuente federada (LDAP/OIDC) y sus reglas de mapeo no se prueba de punta a punta (requiere un IdP; lo cubren `auth-server/test/e2e/identity-sources.e2e-spec.ts` y `federation-providers`).
- **Notificaciones**: crear, editar, probar y borrar proveedores toca la cadena de envío real de la demo (un proveedor falso rompería los OTP y correos); lo cubren `admin-notification-providers.e2e-spec.ts` y los vitest de `ProvidersPage`.
- **Master keys**: rotar y retirar son maker-checker obligatorio y destructivos (re-cifran secretos); en la demo solo se verifica.
- **Clients (API clients)**: los perfiles de client (alta y estado) no se recorren; CRUD de clients, credenciales (rotar, revocar, agregar) y estado sí.
- **Clientes OAuth**: agregar y retirar claves públicas de `private_key_jwt` no se prueba (no se creó un cliente de ese método).
- **Reglas de email**: importar CSV, copiar ruleset y «cambiar modo» no se recorren (los cubre `email-rules.test.tsx`); borrar/restaurar una regla suelta: borrar ✅, restaurar la regla ⏳.
- **Usuarios**: la importación solo se hizo en simulación (`dryRun`); la real no se ejecutó para no crear datos fuera del prefijo.
- **Branding**: no se tocó el branding de plataforma (cambiaría la propia consola) ni los overrides por pantalla; sí el del tenant, verificado en login-ui.

## 2. login-ui (`src/router.ts`) y catálogo del servidor (`SCREEN_IDS`)

| Ruta / screenId                              | Funcionamiento |          Variantes / errores           | i18n | Responsive | Archivos         |
| -------------------------------------------- | :------------: | :------------------------------------: | :--: | :--------: | ---------------- |
| `login` / `login`                            |       ✅       |                   ✅                   |  ✅  |     ✅     | 01, 04, 99       |
| `register`                                   |       ✅       |                   ✅                   |  ✅  |     ✅     | 01, 04           |
| `reset` (recuperar y reiniciar)              |       ✅       |                   ✅                   |  ✅  |     ✅     | 01, 04           |
| `verify-email`                               |       ✅       |                   ✅                   |  ✅  |     ⏳     | 01               |
| `terms` / `terms`                            |       ✅       |                   ➖                   |  ✅  |     ⏳     | 01, 08, 14       |
| `notice` (nombre, vencimiento)               |       ✅       |                   ✅                   |  ✅  |     ⏳     | 01, 02           |
| `mfa` / `mfa`                                |       ✅       |                   ✅                   |  ✅  |     ⏳     | 02, 14           |
| `mfa/enroll` (exigido por rol)               |       ✅       |                   ✅                   |  ✅  |     ✅     | 08               |
| `stepup`                                     |       ✅       |                   ➖                   |  ✅  |     ⏳     | 02, 14           |
| `consent` / `consent`                        |       ✅       |              ✅ (denegar)              |  ✅  |     ✅     | 07               |
| `device` / `device`                          |       ✅       | ✅ (aprobar/rechazar, código inválido) |  ✅  |     ✅     | 01, 04, 07       |
| `account` / `account`                        |       ✅       |                   ✅                   |  ✅  |     ✅     | 02, 04, 14       |
| `error` / `error`                            |       ✅       |                   ➖                   |  ✅  |     ⏳     | 01               |
| `logout` / `logout`                          |       ✅       |                   ➖                   |  ✅  |     ⏳     | 01, 14           |
| `passkey` / `recovery` (pantallas del login) |       ⏳       |                   ⏳                   |  ⏳  |     ⏳     | —                |
| `captcha-widget`                             |       ⏳       |                   ⏳                   |  ⏳  |     ⏳     | —                |
| `email` / `sms` (plantillas de notificación) |       ➖       |                   ➖                   |  ➖  |     ➖     | no son pantallas |

Notas: **passkey** (login sin contraseña) lo cubre `e2e/tests/passkey.spec.ts` (pipeline); **recovery** (login con código de recuperación) y **captcha-widget** los cubren `e2e/tests/captcha*.spec.ts` y los vitest de login-ui; no se repiten en el recorrido. El responsive de `terms`, `notice`, `mfa`, `stepup`, `verify-email`, `error` y `logout` queda ⏳: son pantallas de una sola tarjeta que comparten el `Layout` ya verificado en los 3 anchos.

## 3. Flujos transversales

| Flujo                                                                                                                                  | Estado | Archivos                       |
| -------------------------------------------------------------------------------------------------------------------------------------- | :----: | ------------------------------ |
| Atributos extensibles: definir (texto/enum/sí-no/entero/self/pii), validar clave, `__proto__`, claim reservado y no permitido          |   ✅   | 16                             |
| Atributos: formulario generado en persona y rol, errores por campo, guardado, diff de auditoría con pii `***`, Mi cuenta (solo `self`) |   ✅   | 16                             |
| Atributos: borrar y restaurar una definición                                                                                           |   ✅   | 16                             |
| Atributos: claim en el token bajo `ext` (necesita `GUARDIAN_MAPPED_CLAIMS_ALLOWED` en la demo + reinicio)                              |   ⏳   | 16 (solo el rechazo del claim) |
| Authorize real → login → consentimiento → code → token (PKCE)                                                                          |   ✅   | 07                             |
| Denegar el consentimiento (`access_denied` + `state`)                                                                                  |   ✅   | 07                             |
| Device flow: código → `/device` → login → aprobar → token (un solo canje)                                                              |   ✅   | 07                             |
| Device flow rechazado (`access_denied`)                                                                                                |   ✅   | 07                             |
| Rol que exige MFA → enrolar TOTP en el login → recuperación → entrar                                                                   |   ✅   | 08                             |
| Webhook: entrega firmada (GRS-1) al receptor local, OK y fallida, reentrega, rotar secreto                                             |   ✅   | 05                             |
| Clientes web, SPA, nativo y M2M creados desde la consola                                                                               |   ✅   | 06                             |
| Recurso + permisos asignados a un rol y a un cliente M2M                                                                               |   ✅   | 09                             |
| Maker-checker con dos administradores (aprobar, rechazar, autoaprobar)                                                                 |   ✅   | 12                             |
| Branding del tenant visible en login-ui                                                                                                |   ✅   | 11                             |
| Exportaciones CSV sin secretos                                                                                                         |   ✅   | 15                             |
| Permisos: consulta y sin rol (UI + API), nada de `acme`                                                                                |   ✅   | 13                             |
| Login con usuario bloqueado/deshabilitado/pendiente (mismo mensaje)                                                                    |   ✅   | 99                             |
| Código OTP / enlaces en el log del proveedor `console` (F3)                                                                            |   ✅   | 14                             |
