# guardian

Toolkit de seguridad genérico y multi-lenguaje en un único monorepo: un servidor de autorización OAuth 2.1 / OIDC, librerías para Node y Java, y especificaciones normativas con vectores de prueba compartidos.

[![ci-node](https://github.com/josepanz/guardian/actions/workflows/ci-node.yml/badge.svg)](https://github.com/josepanz/guardian/actions/workflows/ci-node.yml)
[![ci-java](https://github.com/josepanz/guardian/actions/workflows/ci-java.yml/badge.svg)](https://github.com/josepanz/guardian/actions/workflows/ci-java.yml)
[![ci-spec](https://github.com/josepanz/guardian/actions/workflows/ci-spec.yml/badge.svg)](https://github.com/josepanz/guardian/actions/workflows/ci-spec.yml)
[![ci-deploy](https://github.com/josepanz/guardian/actions/workflows/ci-deploy.yml/badge.svg)](https://github.com/josepanz/guardian/actions/workflows/ci-deploy.yml)
[![security](https://github.com/josepanz/guardian/actions/workflows/security.yml/badge.svg)](https://github.com/josepanz/guardian/actions/workflows/security.yml)
[![Licencia](https://img.shields.io/badge/licencia-Apache--2.0-blue.svg)](LICENSE)

> **Estado:** oleadas 0 a 12 integradas (auth-server, librerías Node y Java, admin-console, DevOps). Plan y avance en [`docs/WORKPLAN.md`](docs/WORKPLAN.md); diseño en [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

> **Documentación de uso:** [guía de implementación](docs/guide/00-indice.md) (instalación, configuración, API, flujos, pantallas, librerías, casos y operación) y su [versión en PDF](docs/guide/guardian-guia-de-implementacion.pdf).

## Qué incluye

1. **auth-server** (Node / NestJS): servidor de autorización OAuth 2.1 / OIDC que emite tokens firmados para cualquier fuente de usuarios. Las fuentes pueden ser internas (la propia base de datos) o externas: un IdP OIDC, LDAP, un verificador remoto del integrador o tokens de terceros vía token exchange.
2. **Librerías Node** (`@josepanz/guardian-*`): core criptográfico, adapters NestJS y Express, cliente saliente, widget de captcha y SDK React.
3. **Librerías Java** (`io.github.josepanz.guardian:*`): core con bytecode Java 8 que funciona en 8, 11, 17, 18 y 21; filtros servlet `javax` y `jakarta`, starters para Spring Boot 2.7 y 3.x y cliente saliente. Se consumen con Maven o con Gradle.
4. **`spec/`**: especificaciones normativas de cada algoritmo propio y vectores de prueba JSON. Node y Java deben producir exactamente los mismos bytes; eso es lo que evita la divergencia entre lenguajes.

## Capacidades

- **OAuth 2.1 / OIDC:** `authorization_code` con PKCE S256, PAR, DPoP, `client_credentials`, refresh con rotación y detección de reuso, token exchange y `jwt-bearer`.
- **BFF por cookies** para SPAs: los tokens viajan en cookies HttpOnly (`__Host-gdn_at`, `__Secure-gdn_rt`) y nunca llegan a JavaScript.
- **Credenciales API rotativas:** API keys GAK-1, Basic, requests firmadas GRS-1 y verificación remota con feed de revocaciones.
- **Algoritmos propios** (sobre primitivas estándar): GKD-1 (jerarquía de claves), GAK-1 (API keys), GRS-1 (firma de requests), GEE-1 (cifrado en reposo), GCT-1 (token de captcha), GKB-1 (key blocks) y GHE-1 (envelope híbrido y post-cuántico).
- **Perfiles post-cuánticos:** `classic` (por defecto), `hybrid` y `pq` (ML-KEM, X-Wing, ML-DSA, SLH-DSA).
- **MFA y passkeys:** TOTP, OTP por email o SMS, WebAuthn, códigos de recuperación y step-up (RFC 9470).
- **Captcha propio** con prueba de trabajo y widget (web component y React).
- **Federación:** IdP OIDC, LDAP y verificador remoto del integrador.

## Principios

- **No se inventan primitivas criptográficas.** Los algoritmos propios (GKD-1, GAK-1, GRS-1, GEE-1, GCT-1, GKB-1) son construcciones sobre primitivas estándar y auditadas: HKDF y HMAC con SHA-256, AES-256-GCM, ECDSA P-256, Ed25519 y Argon2id.
- **Fallo cerrado por defecto.** Ningún guard deja pasar ante una configuración ausente. Los modos `open` o `shadow` se eligen de forma explícita y emiten un warning al arrancar.
- **Genericidad total.** Sin nombres de empresas, hosts internos ni prefijos telefónicos fijos: todo se parametriza por `tenant` y `organization`.
- **Paridad entre lenguajes.** Todo cambio de algoritmo toca `spec/`, los vectores y las dos implementaciones en el mismo cambio.

## Matriz de compatibilidad

| Componente                     | Versiones                                                                       |
| ------------------------------ | ------------------------------------------------------------------------------- |
| Node (librerías y auth-server) | `^22.24.0                                                                       |     | >=24.24.0` (pnpm 10) |
| Java (librerías)               | 8, 11, 17, 18 y 21 (por módulo, ver abajo)                                      |
| Spring Boot                    | 2.7.x (`guardian-spring-boot2-starter`) y 3.x (`guardian-spring-boot3-starter`) |
| Servlet                        | `javax` (Tomcat 9) y `jakarta` (Tomcat 10+)                                     |
| Base de datos                  | PostgreSQL 17 (Redis 7 opcional)                                                |

## Compatibilidad Java

| Módulo                          | Bytecode      | JDK probados en CI | Notas                                                          |
| ------------------------------- | ------------- | ------------------ | -------------------------------------------------------------- |
| `guardian-core`                 | `--release 8` | 8, 11, 17, 18, 21  | Ed25519 con BouncyCastle antes de Java 15 y JCA nativo después |
| `guardian-servlet-javax`        | 8             | 8, 11, 17          | Spring Boot 2.7.x, Tomcat 9                                    |
| `guardian-spring-boot2-starter` | 8             | 8, 11, 17          | Spring Boot 2.7.x                                              |
| `guardian-servlet-jakarta`      | 11            | 11, 17, 21         | Spring Boot 3.x, Tomcat 10+                                    |
| `guardian-spring-boot3-starter` | 17            | 17, 18, 21         | Spring Boot 3.x                                                |
| `guardian-client`               | 8             | 8, 11, 17, 18, 21  | `HttpURLConnection` base e interceptor OkHttp opcional         |

El repo se construye con Gradle y publica artefactos Maven estándar (`pom`, `jar`, `sources`, `javadoc`), así que el consumidor elige Maven o Gradle. Java 18 no es LTS; se prueba igual.

## Mapa del repositorio

| Ruta                                                           | Contenido                                                             |
| -------------------------------------------------------------- | --------------------------------------------------------------------- |
| [`spec/`](spec/)                                               | Especificaciones normativas y vectores (oleada 1)                     |
| [`node/packages/core`](node/packages/core)                     | `@josepanz/guardian-core`: criptografía de guardian en TypeScript     |
| [`node/packages/nestjs`](node/packages/nestjs)                 | `@josepanz/guardian-nestjs`: guards, decorators y módulo              |
| [`node/packages/express`](node/packages/express)               | `@josepanz/guardian-express`: middlewares                             |
| [`node/packages/client`](node/packages/client)                 | `@josepanz/guardian-client`: autenticación saliente y token manager   |
| [`node/packages/captcha-widget`](node/packages/captcha-widget) | `@josepanz/guardian-captcha-widget`: web component y React            |
| [`node/packages/react`](node/packages/react)                   | `@josepanz/guardian-react`: provider, refresh multi-pestaña y CSRF    |
| [`node/apps/auth-server`](node/apps/auth-server)               | Servidor de autorización (NestJS, Prisma, PostgreSQL, Redis opcional) |
| [`node/apps/login-ui`](node/apps/login-ui)                     | Pantallas hospedadas de login, MFA, consentimiento y cuenta           |
| [`node/apps/admin-console`](node/apps/admin-console)           | Consola de administración (React y Vite)                              |
| [`java/`](java/)                                               | Build Gradle multi-módulo con los seis módulos Java                   |
| [`examples/`](examples/)                                       | Consumidores de ejemplo en Maven, Gradle, NestJS, Express y React     |
| `deploy/`                                                      | Docker, docker-compose y Kubernetes (kustomize)                       |
| [`docs/`](docs/)                                               | Arquitectura, modelo de seguridad, ASVS, modelo de amenazas y guías   |
| [`.context/`](.context/CONTEXT.md)                             | Reglas, agentes, comandos y skills para asistentes de código          |

## Quickstart con Docker Compose

```bash
docker compose --profile core up -d --build   # postgres, redis, mailpit, migrate y auth-server (:3000)
docker compose --profile full up -d --build   # + login-ui (:5174) y admin-console (:5175)
```

Los secretos del compose son placeholders de desarrollo (ver [`.env.example`](.env.example)). Comprobación: `curl http://localhost:3000/.well-known/openid-configuration`. Detalles y despliegue en Kubernetes en [`docs/OPERATIONS.md`](docs/OPERATIONS.md).

## Puesta en marcha para desarrollo

Requisitos: Node `^22.24.0 || >=24.24.0` (ver `.nvmrc`) y pnpm 10 para `node/`; JDK 8 o superior para `java/` (no hace falta instalar Gradle: se usa el wrapper).

```bash
# Node
cd node && pnpm install
pnpm -r build && pnpm -r lint && pnpm -r test

# Java
cd java && ./gradlew build --max-workers=2
```

Los módulos con toolchain superior a Java 8 (`guardian-servlet-jakarta` y `guardian-spring-boot3-starter`) necesitan JDK 11 y 17: Gradle los provisiona como toolchains en `~/.gradle/jdks`.

## Integración continua

| Workflow (`.github/workflows/`) | Disparo                                                                                                                                                                                    | Qué cubre                                                                                                                                                                                     |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ci-node.yml`                   | push y PR con cambios en `node/`, `spec/`, `scripts/`; cron lunes 09:00 UTC; manual                                                                                                        | Calidad (lint, build, tests) en la matriz de Node, integración con Postgres y Redis reales, Playwright (login-ui, mi cuenta, admin-console, captcha) y aviso de releases de seguridad de Node |
| `ci-java.yml`                   | push y PR con cambios en `java/`, `spec/`, `examples/java-*/`; manual                                                                                                                      | Build Gradle en JDK 21, tests por JDK (8, 11, 17, 18, 21) y compilación de los 5 ejemplos Java. `java-maven-boot2` corre en CI con JDK 17                                                     |
| `ci-spec.yml`                   | push y PR con cambios en `spec/`; manual                                                                                                                                                   | Job `vectors`: verificación de los vectores de `spec/`                                                                                                                                        |
| `ci-deploy.yml`                 | push (ramas `master`, `qa`, `develop`, `feature/**`, `bugfix/**`, `chore/**`, `hotfix/**`, `release/**`) y PR con cambios en `deploy/**`, `docker-compose.yml`, `.dockerignore`, `node/**` | hadolint, `docker compose config`, kustomize de los 3 overlays y build de imágenes con humo sobre compose                                                                                     |
| `security.yml`                  | push, PR, cron martes 06:00 UTC y manual                                                                                                                                                   | CodeQL, Semgrep, gitleaks, OWASP dependency-check (Java), pnpm audit y Trivy sobre las imágenes                                                                                               |
| `release.yml`                   | push a `master` (estable `X.Y.Z`), `develop` y `qa` (`X.Y.Z-beta.N` en el canal `beta` y `X.Y.Z-rc.N` en `next`; el estable va a `latest`); manual                                         | semantic-release, publicación en npm y Maven (GitHub Packages) e imágenes en ghcr. El estable en `master` exige la variable de repo `STABLE_RELEASE_ENABLED=true`                             |
| `deploy.yml`                    | manual (`workflow_dispatch`) o tras `workflow_run`                                                                                                                                         | Job `deploy` sobre los overlays de kustomize; se omite sin fallar si falta `KUBE_CONFIG_B64`                                                                                                  |

## Advertencia sobre criptografía post-cuántica

La criptografía post-cuántica (ML-KEM, ML-DSA y SLH-DSA, estandarizadas por NIST en 2024) es reciente: las librerías son nuevas y el formato JOSE para ML-DSA sigue en estado de borrador. Por eso el perfil por defecto es `classic`, con `hybrid` recomendado para datos de larga vida. Lo simétrico de guardian (AES-256, HMAC-SHA256, HKDF) ya resiste a un atacante cuántico.

## Documentación

- [Guía de implementación](docs/guide/00-indice.md) ([PDF](docs/guide/guardian-guia-de-implementacion.pdf))
- [Arquitectura](docs/ARCHITECTURE.md), [operación](docs/OPERATIONS.md), [theming y personalización de las UI](docs/THEMING.md), [modelo de seguridad](docs/SECURITY-MODEL.md), [mapeo ASVS](docs/ASVS-MAPPING.md), [modelo de amenazas](docs/THREAT-MODEL.md) y el [kit de pentest](docs/security/pentest/README.md)
- Instalación: [librerías Node](docs/install-node.md) y [librerías Java](docs/install-java.md)
- [Publicar en registros públicos](docs/PUBLICACION.md) (npmjs, Maven Central, ghcr y chart de Helm OCI)
- [Especificaciones y vectores](spec/README.md)
- [Plan de trabajo por oleadas](docs/WORKPLAN.md)
- [Guía de contribución](CONTRIBUTING.md)
- [Política de seguridad](SECURITY.md)
- [Código de conducta](CODE_OF_CONDUCT.md)
- [Guía para asistentes de código](AGENTS.md)

## Licencia

Apache License 2.0. Ver [`LICENSE`](LICENSE) y [`NOTICE`](NOTICE).
