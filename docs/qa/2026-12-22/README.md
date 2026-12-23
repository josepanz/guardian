# Informe de QA — versión 1.12.0 (2026-12-22/23)

Evidencia de las pruebas hechas antes de publicar la 1.12.0: recorrido completo en navegador real
contra una instancia con base PostgreSQL real, matriz de cobertura por pantalla y función, pasada de
permisos, pentest automático y pentest manual de 39 casos.

## 1. Resumen

| Prueba                                            | Resultado                                                                                   | Dónde                                                                       |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| Recorrido Playwright (navegador real + base real) | **103 de 103** en la corrida completa final (17 archivos)                                   | [`node/e2e/walkthrough/`](../../../node/e2e/walkthrough/)                   |
| Matriz de cobertura pantalla × función            | 178 celdas ✅, 0 ❌; las ⏳ tienen motivo y cobertura automática (sección 3)                | [MATRIZ.md](MATRIZ.md)                                                      |
| Pasada de permisos                                | usuario con rol de consulta y usuario sin rol: solo ven Inicio; la API les responde 401/403 | archivo `13-permisos.walk.ts`                                               |
| Pentest automático (CI, master 1.11.0)            | API checks **83/83**; ZAP baseline 0 FAIL; red-team captcha 18/18                           | [reportes/](reportes/)                                                      |
| Pentest manual (38 casos del plan)                | 38/38 ejecutados; **5 hallazgos corregidos**, 9 observaciones resueltas o aceptadas         | [RESULTADOS-2026-12-22.md](../../security/pentest/RESULTADOS-2026-12-22.md) |
| Pentest de atributos extensibles (PT-39)          | **79/79** ataques rechazados                                                                | [`scripts/pentest-manual/`](../../../scripts/pentest-manual/)               |
| Checklist ASVS L2                                 | 128 cumple, 8 parcial, 4 a verificar (dependen de staging u operación), 0 no cumple         | [CHECKLIST-ASVS-L2.md](../../security/pentest/CHECKLIST-ASVS-L2.md)         |
| Suites automáticas                                | build, lint, typecheck, formato, unitarias, integración, Java: en verde                     | CI de cada promoción                                                        |

## 2. Qué se corrigió a partir de estas pruebas

### Recorrido (navegador real)

- Consola sin adaptación a móvil (más de 1350 px de ancho): tablas con desplazamiento propio, menú
  adaptable, objetivos táctiles de 44 px. Capturas antes/después en 3 anchos.
- «Ver diff» de la auditoría de datos aparecía al pie de la página: ahora es un diálogo accesible con
  estilo de diff (Antes en rojo, Después en verde, prefijos −/+, contador de columnas cambiadas).
- login-ui en inglés sin selector de idioma; «Crear cuenta» → volver fallaba sin interacción;
  «Crear cuenta» visible aunque el tenant no admitiera registro.
- Un tenant suspendido no se podía reactivar ni eliminar; el autoregistro no tenía control en la
  consola; el proveedor `console` no mostraba códigos ni enlaces en desarrollo.
- Razones legibles en el rechazo de URL de webhooks, etiquetas legibles en aprobaciones, nombre del
  tenant en lugar del id, avisos de resultado que se perdían, barra superior estirada en pantallas
  cortas, webhook 5xx mostrado como «NETWORK (0)», permisos de rol elegidos del catálogo, espaciado
  de Mi cuenta, lista de sesiones actualizada al instante, texto largo con scroll horizontal en móvil.
- Listas paginadas que mezclaban páginas al cambiar de filtro, exportación CSV que chocaba con el
  rate limit y saturación transitoria de la base respondida como 500 (ahora 503 reintentable).

### Pentest

Ver la sección 3 y 5 de [RESULTADOS-2026-12-22.md](../../security/pentest/RESULTADOS-2026-12-22.md):
arranque con master key equivocada (H-01), aprobación sin MFA reciente (H-02), enumeración por
tiempo (H-03), JSON muy anidado y NUL con 500 (H-04, H-05), aprobación sin efecto tras un fallo
(O-7), transacción de federación consumida sin cookie (O-8), allowlist de salida sin puerto y
breaker compartido (O-3), topes de hashes heredados (O-2), canonicalización GRS-1 (O-4) y semillas
(O-6).

## 3. Cobertura no recorrida en navegador (⏳ de la matriz) y cómo se cubre

| Área                                                           | Motivo                                                    | Cobertura                                                   |
| -------------------------------------------------------------- | --------------------------------------------------------- | ----------------------------------------------------------- |
| Estado vacío y de error de cada lista                          | las listas de la instancia nunca están vacías             | pruebas unitarias de cada pantalla (vitest)                 |
| Identidades federadas (crear fuente y reglas)                  | necesita un proveedor de identidad externo                | e2e del auth-server con IdP y LDAP de prueba; PT-13 y PT-34 |
| Proveedores de notificación (crear/probar/borrar)              | cambiaría la cadena de envío de la instancia              | e2e `admin-notification-providers`                          |
| Rotar y retirar master keys                                    | doble control obligatorio y re-cifrado de secretos        | integración `master-key-db`; PT-27                          |
| Login con passkey, con código de recuperación y captcha-widget | flujos propios de la suite del pipeline                   | `node/e2e/tests/*` (CI)                                     |
| Claim de atributos bajo `ext` en el token                      | requiere `GUARDIAN_MAPPED_CLAIMS_ALLOWED` en la instancia | e2e del auth-server y PT-39                                 |
| Responsive de pantallas sueltas de login-ui                    | capturas en 1 ancho                                       | pruebas de estilos y CSP de login-ui                        |

## 4. Evidencia fuera del repositorio

- **Capturas del recorrido** (311 imágenes, incluidas las de antes/después del responsive): adjuntas a la
  release 1.12.0 como `qa-capturas-2026-12-22.zip`.
- **Evidencia del pentest manual** por caso (`PT-NN`): no se publica porque contiene secretos efímeros
  del entorno de prueba; la tabla de resultados y los scripts reproducibles sí están en el repositorio.
- Los informes del pentest automático de cada ejecución quedan como artefactos del workflow
  `pentest.yml`.

## 5. Cómo repetirlo

```bash
# Recorrido completo contra una instancia local (ver node/e2e/walkthrough/README o la cabecera de cada archivo)
cd node/e2e
WALK_BASE_URL=http://localhost:3000 WALK_DEMO_DIR=<carpeta de la instancia> \
  pnpm exec playwright test -c walkthrough/playwright.config.ts

# Pentest automático de la API
node scripts/pentest-api-checks.mjs

# Pentest manual reproducible
# ver scripts/pentest-manual/README.md (variable B = URL base del entorno a atacar)
```

[reportes/](reportes/) contiene los informes del pentest automático sobre la 1.11.0 publicada (línea de
base): `pentest-api-checks.txt` y ZAP baseline de login-ui y admin-console (HTML y JSON).
