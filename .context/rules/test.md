# Regla: tests

## Principios

- **Conformidad primero:** todo algoritmo del spec se prueba contra `spec/vectors/*.json`. Un test que no carga vectores no cuenta como prueba de conformidad. Los vectores se leen del archivo, no se copian al test.
- **TDD** en lo que toca seguridad: primero el test rojo (incluido el caso negativo), luego la implementación. Ver `documentation/manual-tdd-sdd.md`.
- Pirámide: muchos unitarios puros; integración con PostgreSQL y Redis reales (contenedores) para el `auth-server`; e2e HTTP para flujos OAuth y para el test anti-BFLA.
- Los tests son deterministas: reloj y RNG inyectados; nada de `sleep` para sincronizar; sin dependencia de red externa (los proveedores se simulan).

## Herramientas

| Dónde                          | Herramienta                           | Comando                                                          |
| ------------------------------ | ------------------------------------- | ---------------------------------------------------------------- |
| Librerías Node y admin-console | vitest                                | `pnpm -r test` (usa `--maxWorkers=2`)                            |
| `auth-server`                  | jest + ts-jest (y supertest para e2e) | `pnpm --filter @josepanz/guardian-auth-server test`              |
| Java                           | JUnit 5                               | `./gradlew test --max-workers=2` (`-PtestJdk=N` para elegir JDK) |
| Vectores                       | Python (generador de referencia)      | ver `spec/README.md`                                             |

## Qué debe cubrir cada cambio

1. Camino feliz y al menos un caso borde por rama.
2. **Casos negativos de seguridad:** firma alterada, token vencido, `alg` inesperado, nonce repetido, generación vencida, permiso ausente, recurso ajeno (404), entrada fuera de whitelist.
3. **Fallo cerrado:** configuración ausente, store de nonces caído, JWKS inaccesible: el resultado es rechazo.
4. **Paridad Node/Java:** los dos cores pasan los mismos vectores; si uno se agrega a un lenguaje, el otro lo pasa en el mismo PR.
5. **Concurrencia:** rotación de refresh token y canje de captcha con ejecución concurrente (una sola gana).
6. **Sin fugas:** un test verifica que logs y errores no contienen el secreto o el token usado en la prueba.

## Cobertura

Umbral 80% líneas, 70% ramas, 80% funciones y 80% sentencias (se hace cumplir desde la oleada 11). La cobertura no sustituye a los vectores: un 100% sin vectores no demuestra conformidad.

## Convenciones

- Nombres descriptivos en español: `rechaza una firma con el cuerpo alterado`.
- Un `describe` por unidad; helpers de fixtures en `test/fixtures`; datos de ejemplo con `example.com` y valores obviamente falsos.
- Los tests de la matriz Java no asumen una versión de JDK; usan detección de capacidades.
- No se commitean tests deshabilitados sin un issue enlazado.
- Cada ejecución de pruebas significativa (e2e, integración) deja un documento QA en `test/qa/` según el estándar del repo, si existe.
