# Regla: Java multi-versión

El build corre con Gradle y cada módulo declara su `--release` en `guardian { release.set(N) }` (convention plugin `guardian.java-library`).

## Qué se puede usar en cada módulo

| Módulo                                                                      | `--release` | Permitido                                                                          | Prohibido                                                                                                                                                                                                                            |
| --------------------------------------------------------------------------- | ----------- | ---------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `guardian-core`, `guardian-client`, `servlet-javax`, `spring-boot2-starter` | 8           | lambdas, streams, `Optional`, `java.time`, `CompletableFuture`, `StandardCharsets` | `var`, `List.of`/`Map.of`, `String.isBlank`/`strip`/`repeat`, `Optional.isEmpty`, records, sealed, `switch` expresiones, bloques de texto, `HttpClient` de `java.net.http`, `InputStream.readAllBytes`, `Objects.requireNonNullElse` |
| `servlet-jakarta`                                                           | 11          | todo lo de 8 más `var`, `List.of`, API de `String` de 11, `java.net.http`          | records, sealed, patrones, bloques de texto                                                                                                                                                                                          |
| `spring-boot3-starter`                                                      | 17          | todo lo de 11 más records, sealed, `switch` expresiones, bloques de texto          | APIs de 21 (hilos virtuales)                                                                                                                                                                                                         |

`--release` hace fallar la compilación ante una API fuera de rango; no se desactiva ni se reemplaza por `sourceCompatibility` en builds con JDK >= 9.

## Dependencias

- `guardian-core`: `nimbus-jose-jwt` 9.x (última línea con Java 8) y `bcprov-jdk18on` para Argon2, Ed25519 (< Java 15) y PQC. Nada más sin propuesta.
- Servlet y Spring: `compileOnly` contra la API correspondiente (`javax.servlet`, `jakarta.servlet`, Spring Boot 2.7 o 3.x). Nunca arrastrar el contenedor como dependencia transitiva.
- Detección en runtime de capacidades del JDK (Ed25519 nativo desde 15, proveedores PQC desde 24); nunca asumir la versión.

## Seguridad y estilo

- Secretos como `byte[]` o `char[]`, nunca `String`; `Arrays.fill` al terminar. `toString` no expone material de claves.
- `MessageDigest.isEqual` para comparar MAC; `SecureRandom` para aleatoriedad.
- Spotless con google-java-format 1.7 (última que corre en JDK 8): `./gradlew spotlessApply` antes de commitear.
- Javadoc obligatorio en la API pública (`Xdoclint:all,-missing`); comentarios en español.
- Excepciones propias y específicas; sin `catch (Exception)` que trague errores.

## Matriz de pruebas

`-PtestJdk=<N>` ejecuta los tests con el JDK N (8, 11, 17, 18, 21) usando toolchains. La CI cubre la matriz de la tabla de compatibilidad del README; un módulo no se promueve a un JDK nuevo sin pasar la matriz completa.

## Toolchains

Los módulos con release > 8 compilan con el toolchain de su versión. Si el auto-provisioning no está disponible, esos módulos quedan comentados en `settings.gradle.kts` con `TODO(toolchain)`; no se bajan los requisitos del módulo para "hacerlo compilar".
