# Migración de la master key de `env`/`file` a `db`

Guía para pasar un auth-server que carga las ROOT por variables de entorno o archivos (`MASTER_KEY_PROVIDER=env|file`) al provider `db`, donde las ROOT viven cifradas en la base con una KEK externa. Jerarquía y motivos: `docs/SECURITY-MODEL.md`; operación diaria: `docs/OPERATIONS.md` §3b.

La migración **conserva las ROOT, sus versiones, estados y KCV**: todo lo cifrado antes (secretos de fuentes, factores MFA, claves de firma, hashes de credenciales) sigue abriendo y validando. No hay re-cifrado de datos.

## Antes de empezar

- La versión del server que incluye el provider `db` y sus migraciones (`prisma migrate deploy`, que agrega `wrapped_root`, `kek_version` y el estado `pending`). Compatibles hacia atrás: con `env`/`file` nada cambia.
- Una **KEK**: 32 bytes aleatorios en hex (`openssl rand -hex 32`), guardados en el gestor de secretos y montados como archivo (`/run/secrets/kek_v1`). Hacer una copia de respaldo separada de la base y de sus backups.
- Un acceso al entorno actual con las ROOT (`GUARDIAN_ROOT_V<n>` o `MASTER_KEY_FILES`) y a `GUARDIAN_DATABASE_URL` (conexión directa).

## Pasos

1. **Montar la KEK** en el entorno donde se corre el comando (`GUARDIAN_KEK_FILES=1:/run/secrets/kek_v1`; en desarrollo, `GUARDIAN_KEK_V1`).
2. **Ensayo.** Con el entorno ACTUAL (provider `env` o `file`, con sus ROOT) más la KEK:

   ```bash
   node dist/cli/master-key-import.js --dry-run
   ```

   Imprime un JSON con las versiones, estados y KCV que importaría (nunca material). Comparar los KCV con el acta de la ceremonia o con la línea `Master keys cargadas` del arranque actual.

3. **Importar** (una transacción; idempotente: repetirlo no cambia nada, y si una versión ya importada tuviera otro KCV falla sin pisarla):

   ```bash
   node dist/cli/master-key-import.js
   ```

4. **Cambiar la configuración del server y de los CronJobs**:

   ```text
   MASTER_KEY_PROVIDER=db
   GUARDIAN_KEK_FILES=1:/run/secrets/kek_v1
   ```

   y quitar `GUARDIAN_ROOT_V<n>`, `MASTER_KEY_FILES` y `GUARDIAN_ROOT_STATES`. **No** activar `GUARDIAN_MASTER_KEY_BOOTSTRAP`: la base ya tiene versiones, y con filas de otro provider sin importar el arranque falla cerrado a propósito.

5. **Rolling restart.** El log debe mostrar los mismos KCV del paso 2. Un fallo `ROOT_UNWRAP_FAILED` indica una KEK distinta de la usada al importar; `MASTER_KEY_KCV_MISMATCH`, una fila alterada.
6. **Verificar:** `POST /v1/admin/master-keys/verify` debe responder `ok: true` para cada versión.
7. **Retirar las ROOT de los Secrets** (`guardian-master-keys`, variables) **después** de confirmar el paso 6 y de guardar un respaldo de la KEK y de las ROOT hasta que expire el último backup de base anterior a la migración.

## Auditoría y versiones retiradas

Con `env`/`file`, una versión `retired` deja de verificar lo que se selló con ella en la cadena de auditoría. Con `db` no: al retirarla se deposita en `master_key_audit_escrow` solo la clave de verificación de auditoría de esa versión, envuelta con la KEK. Antes de la migración conviene no retirar versiones que todavía tengan auditoría que verificar; si el entorno anterior ya tenía versiones `retired` y aún se dispone de su ROOT, la importación también deposita su escrow de auditoría.

## Rollback

Hasta el paso 7 (y sin haber retirado versiones con `db`) se vuelve a `MASTER_KEY_PROVIDER=env|file` con las mismas ROOT: la tabla conserva las filas (con `wrapped_root`) y el provider anterior solo las usa como espejo de estados. Después del paso 7 hay que restaurar las ROOT desde el respaldo.

## Después

- Rotar y retirar versiones se hace por la API con maker-checker (`POST /v1/admin/master-keys` y `.../:version/retire`); la KEK se rota con `node dist/cli/kek-rewrap.js`.
- Apagar `GUARDIAN_MASTER_KEY_BOOTSTRAP` si se usó para un entorno nuevo.
