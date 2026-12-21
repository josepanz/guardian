# Resource server con Spring Boot 3 (sin librerías de guardian)

Valida los access tokens de guardian con `spring-boot-starter-oauth2-resource-server` y nada más. Spring Boot 3.4.1, Java 17.

| Qué                                 | Dónde                                                                                                                                                                            |
| ----------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Decoder (JWKS, `alg`, `typ`, `iss`) | [`SecurityConfig`](./src/main/java/example/resourceserver/SecurityConfig.java)                                                                                                   |
| `aud` = este recurso                | [`AudienceValidator`](./src/main/java/example/resourceserver/AudienceValidator.java)                                                                                             |
| Claim `permissions`                 | [`Permissions`](./src/main/java/example/resourceserver/Permissions.java) y `@PreAuthorize` en [`OrdersController`](./src/main/java/example/resourceserver/OrdersController.java) |
| `issuer` y `audience`               | [`application.yml`](./src/main/resources/application.yml) (`https://auth.example.com`, `https://api.example.com`)                                                                |

Pruebas (`mvn test`): el `JwtDecoder` va mockeado, así que no hay red ni claves; se comprueba 401 sin token o con token inválido, 200 con el permiso, el comodín `orders:*`, 403 sin el permiso o sin el claim, y el validador de `aud`. La CI las corre en el job `spring-resource-server` de [`docs-snippets.yml`](../../../.github/workflows/docs-snippets.yml).

Guía: [10.8](../../guide/10-modos-de-integracion.md#108-validar-tokens-sin-las-librerías-de-guardian).
