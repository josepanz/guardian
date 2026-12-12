# guardian-spring-boot3-starter

Starter de Spring Boot 3.x para guardian: autoconfiguración de un filtro de autenticación que integra el pipeline de [`guardian-core`](../guardian-core/README.md) con Spring Security (`Authentication` con `Principal` de guardian y authorities `SCOPE_*`), `@RequireStepUp`, `@RequireCaptcha` y el bean `guardianAuthz`. Bytecode Java 17. Arrastra `guardian-core` y `guardian-servlet-jakarta`; Spring y Spring Security los aporta tu aplicación.

## Instalación

Se publica en GitHub Packages (`https://maven.pkg.github.com/josepanz/guardian`), que exige autenticarse incluso para leer; la configuración de `settings.xml` o `gradle.properties` está en [`docs/install-java.md`](../../docs/install-java.md). Reemplazá `VERSION` por la versión publicada (todos los módulos comparten versión).

Maven:

```xml
<dependency>
  <groupId>io.github.josepanz.guardian</groupId>
  <artifactId>guardian-spring-boot3-starter</artifactId>
  <version>VERSION</version>
</dependency>
```

Gradle (Kotlin DSL):

```kotlin
implementation("io.github.josepanz.guardian:guardian-spring-boot3-starter:VERSION")
```

## Uso mínimo

`application.yml`:

```yaml
guardian:
  issuer: https://auth.example.com
  audience: https://auth.example.com/v1/client
  jwks:
    uri: https://auth.example.com/.well-known/jwks.json
  security:
    public-paths: /actuator/health
```

Controlador:

```java
import io.github.josepanz.guardian.spring.boot3.RequireStepUp;

@GetMapping("/items")
@PreAuthorize("hasAuthority('SCOPE_items:read')")
public Map<String, Object> items(Authentication auth) {
  return Collections.<String, Object>singletonMap("subject", auth.getName());
}

@PostMapping("/transfers")
@RequireStepUp(acr = "urn:guardian:acr:2", maxAge = 900)
public void transfer() {}
```

## Propiedades (`guardian.*`)

Definidas en `GuardianProperties`: `enabled`, `issuer`, `audience`, `leeway-seconds`, `allow-insecure-http` (solo desarrollo), `max-body-bytes`, `jwks.uri`, `introspection.*`, `credentials.*` (verificación remota de API keys: `verify-url`, `validator-client-id`, `validator-client-secret`, `feed.*`), `api-key.prefix`, `grs1.*`, `confirmation.*` (DPoP y mTLS), `captcha.*` (`siteverify-url`, `secret`, `header`), `master-keys` y `security.public-paths`. Ejemplo en [`examples/java-maven-boot3`](../../examples/java-maven-boot3/README.md).

## Más información

- [Instalación de las librerías Java](../../docs/install-java.md)
- [Arquitectura](../../docs/ARCHITECTURE.md) y [modelo de seguridad](../../docs/SECURITY-MODEL.md)
- [Ejemplo java-maven-boot3](../../examples/java-maven-boot3/README.md)
- [Guía para asistentes de código](../../AGENTS.md)
- Licencia Apache-2.0 ([`LICENSE`](../../LICENSE)).
