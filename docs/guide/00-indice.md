# Guía de implementación de guardian

Esta guía explica cómo instalar, configurar, integrar y operar guardian. Está escrita para quien implementa: cada endpoint, variable de entorno y opción que se documenta existe en el código del repo. Hay una versión en PDF de toda la guía en [`guardian-guia-de-implementacion.pdf`](guardian-guia-de-implementacion.pdf) (se regenera con `node scripts/build-guide-pdf.mjs`).

guardian es un toolkit con cuatro piezas:

| Pieza                        | Qué es                                                                                                                | Capítulo                                                                                                    |
| ---------------------------- | --------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| **auth-server**              | Servidor OAuth 2.1 / OIDC (NestJS + PostgreSQL + Redis opcional) que emite tokens para cualquier fuente de usuarios   | [1](01-instalacion.md), [3](03-configuracion.md), [4a](04a-api-publica.md), [4b](04b-api-administracion.md) |
| **login-ui y admin-console** | Dos SPAs servidas por nginx: login hospedado y consola de administración, personalizables sin reconstruir             | [6](06-pantallas.md), [7](07-theming.md)                                                                    |
| **Librerías Node**           | `@josepanz/guardian-*`: core criptográfico, adapters NestJS y Express, cliente saliente, widget de captcha, SDK React | [9](09-librerias-node.md)                                                                                   |
| **Librerías Java**           | `io.github.josepanz.guardian:*`: core con bytecode Java 8, filtros servlet y starters Spring Boot 2.7 y 3.x           | [8](08-librerias-java.md)                                                                                   |

## 0.1 Qué necesito: árbol de decisión

```mermaid
flowchart TD
    A[Qué necesito resolver] --> B{Necesito emitir tokens y gestionar usuarios}
    B -- Si --> C{Donde viven los usuarios}
    C -- En la base de guardian --> D[Modo 1 todo en guardian]
    C -- En mi sistema con verificador propio --> E[Modo 2 remote_verifier]
    C -- En LDAP o IdP OIDC --> F[Modo 2 ldap u oidc_federation]
    C -- Mi IdP ya emite tokens --> G[Modo 3 trusted_issuer y token exchange]
    B -- No --> H{Que quiero hacer}
    H -- Validar tokens que ya recibo --> I[Libreria adapter con JWKS del emisor]
    H -- Llamar a otra API con credenciales de maquina --> J[M2M cliente con GAK o GRS]
    H -- Proteger un formulario contra bots --> K[Captcha propio]
    H -- Solo criptografia y tokens propios --> L[Modo 4 solo librerias sin auth-server]
    D --> M[Capitulos 1 a 7 y 10]
    E --> M
    F --> M
    G --> M
    I --> N[Capitulo 9 y 10]
    J --> N
    K --> N
    L --> N
```

Los cuatro modos de integración, con ejemplos completos, están en [10. Modos de integración](10-modos-de-integracion.md).

## 0.2 Qué librería uso y dónde

```mermaid
flowchart LR
    SPA[SPA en el navegador] -->|cookie de sesion| BFF[BFF o API propia]
    BFF -->|Bearer| API[API protegida]
    BFF -->|client_credentials GRS o GAK| M2M[Otra API]
    API -->|JWKS| AS[auth-server]
    SPA -. guardian-react .-> SPA
    BFF -. guardian-express o guardian-nestjs .-> BFF
    API -. guardian-express o guardian-nestjs o filtro servlet .-> API
    M2M -. guardian-client o cliente Java .-> M2M
    FORM[Formulario web] -. captcha-widget .-> FORM
```

| Quiero…                                         | Uso                                      | Capítulo                                                                                                                                       |
| ----------------------------------------------- | ---------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| Proteger una API Node con tokens de guardian    | `guardian-nestjs` o `guardian-express`   | [9](09-librerias-node.md), caso [11](11-casos.md)                                                                                              |
| Proteger una API Java                           | filtro servlet o starter de Spring Boot  | [8](08-librerias-java.md#servlet), [Spring Boot 3](08-librerias-java.md#spring-boot-3), [Spring Boot 2.7](08-librerias-java.md#spring-boot-27) |
| Que un servicio llame a otro con credenciales   | `guardian-client` (Node) o cliente Java  | [9](09-librerias-node.md), [Java](08-librerias-java.md#cliente-java)                                                                           |
| Una SPA con login sin tokens en JavaScript      | `guardian-react` con BFF                 | [9](09-librerias-node.md), caso [11](11-casos.md)                                                                                              |
| Un captcha propio en un formulario              | `guardian-captcha-widget` y `siteverify` | [9](09-librerias-node.md), [4a](04a-api-publica.md)                                                                                            |
| Firmar y verificar tokens, GKD, GAK, GRS, PQ    | `guardian-core`                          | [9](09-librerias-node.md), [5](05-flujos.md)                                                                                                   |
| Cambiar colores, logo y textos de las pantallas | Branding por API y `custom.css`          | [7](07-theming.md), [../THEMING.md](../THEMING.md)                                                                                             |

## 0.3 Mapa de capítulos

| #   | Capítulo                                                | Para qué sirve                                                                                                                             |
| --- | ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| 1   | [Instalación](01-instalacion.md)                        | Elegí tu plataforma, compose, Docker, Kubernetes (Helm y kustomize), un solo servicio free-tier; migraciones, primer arranque y master key |
| 2   | [Base de datos](02-base-de-datos.md)                    | Base propia, `?schema=guardian` o esquema compartido; usuario de mínimo privilegio                                                         |
| 3   | [Configuración](03-configuracion.md)                    | Todas las variables de entorno y qué se configura por panel o API                                                                          |
| 4a  | [API pública](04a-api-publica.md)                       | Endpoints OAuth, interacción de login, sesión, M2M, captcha y salud                                                                        |
| 4b  | [API de administración](04b-api-administracion.md)      | Endpoints `/v1/admin`, permisos, maker-checker y auditoría                                                                                 |
| 5   | [Flujos](05-flujos.md)                                  | Diagramas de secuencia: PKCE, BFF, M2M, MFA, step-up, captcha, rotaciones y auditoría                                                      |
| 6   | [Pantallas](06-pantallas.md)                            | Cada pantalla de login-ui y admin-console: permisos, `screenId` y personalización                                                          |
| 7   | [Theming](07-theming.md)                                | Tokens, overrides por pantalla, modo oscuro, fuentes, CSP y `custom.css`                                                                   |
| 8   | [Librerías Java](08-librerias-java.md)                  | Core, servlet, cliente y starters de Spring Boot con Maven y Gradle                                                                        |
| 9   | [Librerías Node](09-librerias-node.md)                  | Cada paquete `@josepanz/guardian-*`: instalación, opciones y ejemplo de punta a punta                                                      |
| 10  | [Modos de integración](10-modos-de-integracion.md)      | Todo en guardian, usuarios propios, IdP propio, solo librerías y validar tokens sin librerías (10.8) y apps Flutter (10.9)                 |
| 11  | [Casos completos](11-casos.md)                          | Paso a paso: SPA con BFF, APIs, captcha, federación, M2M y perfil post-cuántico híbrido                                                    |
| 12  | [Operación](12-operacion.md)                            | Monitoreo, rotaciones, verificación de cadenas, retención, backups y troubleshooting                                                       |
| 13  | [Migración 1.0 a 1.1](13-migracion-1.0-a-1.1.md)        | Qué cambia y cómo actualizar                                                                                                               |
| 14  | [Eventos de negocio (webhooks)](14-eventos-webhooks.md) | Contrato de los avisos firmados: catálogo, firma, reintentos, idempotencia y receptores                                                    |
| 15  | [Extender guardian](15-extender-guardian.md)            | Atributos extensibles por tenant, vistas de solo lectura en la misma base y sincronización por webhooks: tres niveles sin tocar el código  |

## 0.4 Rutas de lectura sugeridas

- **Desplegar guardian en cualquier lado (Docker, Helm, k3s, Rancher, PaaS):** [1, Elegí tu plataforma](01-instalacion.md#elegí-tu-plataforma).
- **Desplegar guardian en un free-tier (Render, Fly.io...) con una sola imagen:** [1](01-instalacion.md#despliegue-en-un-solo-servicio-free-tier) y [3.19](03-configuracion.md).
- **Levantar guardian en local y probarlo:** [1](01-instalacion.md) (compose), [3](03-configuracion.md) (variables mínimas), [5](05-flujos.md) (authorization code con PKCE).
- **Pentest antes de desplegar (alcance, checklist ASVS 5.0 L2, plan de pruebas, workflow `pentest.yml`):** [docs/security/pentest/](../security/pentest/README.md).
- **Publicar en registros públicos (npmjs, Maven Central, ghcr, chart OCI):** [docs/PUBLICACION.md](../PUBLICACION.md).
- **Llevarlo a producción:** [1](01-instalacion.md) (checklist de producción), [2](02-base-de-datos.md), [3](03-configuracion.md), [12](12-operacion.md).
- **Integrar una aplicación:** [10](10-modos-de-integracion.md) para elegir el modo, después [9](09-librerias-node.md) o [8](08-librerias-java.md) y el caso que corresponda en [11](11-casos.md).
- **Personalizar la marca:** [7](07-theming.md) y [6](06-pantallas.md).
- **Auditar o dar de alta integradores:** [4b](04b-api-administracion.md), [5](05-flujos.md) (maker-checker, M2M) y [12](12-operacion.md).
- **Actualizar desde 1.0:** [13](13-migracion-1.0-a-1.1.md).
- **Recibir avisos de usuarios en mi sistema:** [14](14-eventos-webhooks.md).
- **Agregar datos propios a personas, roles o clientes sin modificar guardian:** [15](15-extender-guardian.md).

## 0.5 Documentos de referencia del repo

- [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md), [`docs/SECURITY-MODEL.md`](../SECURITY-MODEL.md), [`docs/THREAT-MODEL.md`](../THREAT-MODEL.md) y [`docs/ASVS-MAPPING.md`](../ASVS-MAPPING.md): diseño y modelo de seguridad.
- [`docs/OPERATIONS.md`](../OPERATIONS.md): procedimientos operativos que este manual resume y amplía.
- [`spec/`](../../spec/): especificaciones normativas de GKD-1, GAK-1, GRS-1, GEE-1, GCT-1, OTP y tokens, con vectores de prueba compartidos por Node y Java.

## 0.6 Convenciones de la guía

- Los ejemplos usan solo `example.com` y `example.org`; los secretos de ejemplo son falsos.
- Los fragmentos TypeScript de esta guía se compilan en la CI (test `docs-examples`): si una librería cambia de firma y la guía queda atrás, el build falla. Los fragmentos que no pueden compilar solos se marcan como `nocheck` en el código fuente del markdown.
- Los ejemplos ejecutables completos están en [`examples/`](../../examples/).
- Cuando algo que el plan original mencionaba no existe en el código, la guía lo dice (por ejemplo, PKCS#11, que es roadmap con un error de arranque claro).
