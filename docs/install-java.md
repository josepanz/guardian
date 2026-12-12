# Instalación de las librerías Java

Las librerías Java de guardian (`io.github.josepanz.guardian:*`) se publican en GitHub Packages con **una sola versión lockstep** para todos los módulos. Se consumen con Maven o con Gradle.

## 1. Acceso a GitHub Packages

GitHub Packages exige autenticarse incluso para leer. Creá un **token clásico de solo lectura** (scope `read:packages`, ningún otro) y guardalo fuera de los repositorios.

### Maven: `~/.m2/settings.xml`

```xml
<settings>
  <servers>
    <server>
      <id>guardian</id>
      <username>TU_USUARIO_GITHUB</username>
      <password>${env.GUARDIAN_PACKAGES_TOKEN}</password>
    </server>
  </servers>
</settings>
```

En el `pom.xml` del proyecto, el repositorio con el mismo `id`:

```xml
<repositories>
  <repository>
    <id>guardian</id>
    <url>https://maven.pkg.github.com/josepanz/guardian</url>
  </repository>
</repositories>
```

### Gradle: `~/.gradle/gradle.properties`

```properties
guardianUser=TU_USUARIO_GITHUB
guardianToken=ghp_el_token_de_solo_lectura
```

En `build.gradle.kts`:

```kotlin
repositories {
    mavenCentral()
    maven {
        url = uri("https://maven.pkg.github.com/josepanz/guardian")
        credentials {
            username = providers.gradleProperty("guardianUser").orNull
            password = providers.gradleProperty("guardianToken").orNull
        }
    }
}
```

Sin publicar todavía (desarrollo local): desde `java/`, `./gradlew publishToMavenLocal --max-workers=2` deja `0.0.0-SNAPSHOT` en `~/.m2`; en Gradle agregá `mavenLocal()` antes de `mavenCentral()`.

## 2. Qué artefacto usar

| Tu entorno                                              | Java              | Artefacto                       | Bytecode |
| ------------------------------------------------------- | ----------------- | ------------------------------- | -------- |
| Spring Boot 2.7                                         | 8, 11, 17         | `guardian-spring-boot2-starter` | 8        |
| Spring Boot 3.x                                         | 17, 18, 21        | `guardian-spring-boot3-starter` | 17       |
| Servlet `javax` (Tomcat 9, Jetty 9, Boot 2 sin starter) | 8, 11, 17         | `guardian-servlet-javax`        | 8        |
| Servlet `jakarta` (Tomcat 10+, Jetty 11+)               | 11, 17, 21        | `guardian-servlet-jakarta`      | 11       |
| Java plano, sin servlet                                 | 8, 11, 17, 18, 21 | `guardian-core`                 | 8        |
| Llamar a un servicio protegido (cualquier framework)    | 8, 11, 17, 18, 21 | `guardian-client`               | 8        |

Por versión de Java:

| Java | Boot 2            | Boot 3 | Servlet javax     | Servlet jakarta   | core y client |
| ---- | ----------------- | ------ | ----------------- | ----------------- | ------------- |
| 8    | sí                | no     | sí                | no                | sí            |
| 11   | sí                | no     | sí                | sí                | sí            |
| 17   | sí                | sí     | sí                | sí                | sí            |
| 18   | sin matriz propia | sí     | sin matriz propia | sin matriz propia | sí            |
| 21   | sin matriz propia | sí     | sin matriz propia | sí                | sí            |

El starter arrastra `guardian-core` y el filtro servlet que le corresponde; no hace falta declararlos. Spring, Spring Security y el contenedor servlet son `compileOnly` en las librerías: los aporta tu aplicación. `guardian-client` usa `HttpURLConnection` y, si ya usás OkHttp, trae un interceptor opcional (OkHttp no es dependencia transitiva).

## 3. Snippets

Reemplazá `VERSION` por la versión publicada.

### Spring Boot 2.7

Maven:

```xml
<dependency>
  <groupId>io.github.josepanz.guardian</groupId>
  <artifactId>guardian-spring-boot2-starter</artifactId>
  <version>VERSION</version>
</dependency>
```

Gradle:

```kotlin
implementation("io.github.josepanz.guardian:guardian-spring-boot2-starter:VERSION")
```

### Spring Boot 3.x

Maven:

```xml
<dependency>
  <groupId>io.github.josepanz.guardian</groupId>
  <artifactId>guardian-spring-boot3-starter</artifactId>
  <version>VERSION</version>
</dependency>
```

Gradle:

```kotlin
implementation("io.github.josepanz.guardian:guardian-spring-boot3-starter:VERSION")
```

### Servlet plano (sin Spring)

`guardian-servlet-javax` o `guardian-servlet-jakarta`, según tu contenedor:

```xml
<dependency>
  <groupId>io.github.josepanz.guardian</groupId>
  <artifactId>guardian-servlet-javax</artifactId>
  <version>VERSION</version>
</dependency>
```

```kotlin
implementation("io.github.josepanz.guardian:guardian-servlet-javax:VERSION")
```

### Java plano y cliente saliente

```xml
<dependency>
  <groupId>io.github.josepanz.guardian</groupId>
  <artifactId>guardian-core</artifactId>
  <version>VERSION</version>
</dependency>
<dependency>
  <groupId>io.github.josepanz.guardian</groupId>
  <artifactId>guardian-client</artifactId>
  <version>VERSION</version>
</dependency>
```

```kotlin
implementation("io.github.josepanz.guardian:guardian-core:VERSION")
implementation("io.github.josepanz.guardian:guardian-client:VERSION")
```

Los ejemplos compilables están en `examples/java-maven-boot2`, `java-gradle-boot2`, `java-maven-boot3`, `java-gradle-boot3` y `java-plain-java8`.

## 4. Configuración (starters)

Todas las propiedades cuelgan de `guardian.*`. Con `guardian.enabled=true` (por defecto) y ningún modo configurado, **la aplicación no arranca** (fallo cerrado).

```yaml
guardian:
  issuer: https://auth.example.com # iss esperado (obligatorio con JWKS)
  audience: api://orders # aud esperada (obligatoria con JWKS)
  leeway-seconds: 0 # tolerancia de reloj
  jwks:
    uri: https://auth.example.com/.well-known/jwks.json
    ttl-seconds: 300 # vida de la caché
    cooldown-seconds: 30 # mínimo entre descargas (rotación por kid)
  introspection: # tokens opacos (RFC 7662), opcional
    endpoint: https://auth.example.com/oauth2/introspect
    client-id: ${GUARDIAN_INTROSPECTION_ID}
    client-secret: ${GUARDIAN_INTROSPECTION_SECRET}
    cache-seconds: 30
  master-keys: # para API keys derivadas y secretos gcs1_
    - version: 1
      root-base64: ${GUARDIAN_MASTER_KEY_1} # 32 bytes en base64; solo por entorno
      state: verify-only # o active
  api-key: # GAK-1 validada con credentials/status
    enabled: true
    prefix: gdn
    env: live
    header: x-api-key
    tenant: acme # tenant con el que se derivaron las keys
    status-url: https://auth.example.com/v1/credentials/status
    cache-seconds: 60 # máximo 60
    validator-client-id: ${GUARDIAN_VALIDATOR_ID} # scope credentials:read
    validator-client-secret: ${GUARDIAN_VALIDATOR_SECRET}
  grs1: # firma de requests; exige beans Grs1KeyRegistry y NonceStore
    enabled: true
    skew-seconds: 300
    memory-nonce-store: false # true solo con un nodo
  captcha:
    siteverify-url: https://auth.example.com/captcha/v1/siteverify
    secret: ${GUARDIAN_CAPTCHA_SECRET}
    header: x-captcha-token
  security:
    public-paths: /actuator/health # rutas Ant sin credencial
    method-security: true # habilita @PreAuthorize
  allow-insecure-http: false # http solo hacia loopback; true únicamente en desarrollo
  max-body-bytes: 1048576 # tope del cuerpo leído para GRS-1
```

Los secretos van por variables de entorno o gestor de secretos, nunca en el repositorio.

### Autorización en Spring

El provider convierte permisos y scopes del token en authorities `PERM_recurso:acción` y `SCOPE_dominio:acción`:

```java
@PreAuthorize("hasAuthority('SCOPE_items:read')")
@PreAuthorize("hasAuthority('PERM_users:read')")
// con comodín (items:* cubre items:read):
@PreAuthorize("@guardianAuthz.hasScope('items:read')")
```

- `@RequireStepUp(acr = "urn:guardian:acr:2", maxAge = 300)`: si el token no alcanza responde `401` con `WWW-Authenticate: Bearer error="insufficient_user_authentication"` (RFC 9470).
- `@RequireCaptcha(action = "login")`: canjea el token del header por `siteverify`; sin token o inválido, `403`; captcha caído, `503`.
- Para sumar un tipo de credencial propio, declará un bean `CredentialVerifier` y otro `CredentialExtractor`: el pipeline los registra solo.
- Modos `basic` (`gcs1_`) y `grs1` necesitan que la aplicación aporte un bean `ClientSecretRegistry` o `Grs1KeyRegistry`: guardian no asume dónde guardás los lookups ni las claves.

### Servlet plano

```java
GuardianFilter filter = GuardianFilter.builder(pipeline)
    .publicPath("/health")
    .require("/items/**", Arrays.asList("items:read"), Collections.<String>emptyList(), null, null)
    .build();
```

Con éxito la request lleva el atributo `GuardianAttributes.PRINCIPAL` (más `SCOPES` y `PERMISSIONS`); `getUserPrincipal()` y `isUserInRole(scope)` también responden. Ver `examples/java-plain-java8`.

### Cliente saliente

Estrategias: `NoAuth`, `BasicAuth`, `ApiKeyAuth`, `BearerAuth`, `ClientCredentialsAuth` (caché, renovación antes del vencimiento y single-flight), `Grs1Auth` y `CompositeAuth`. Base `GuardianHttpClient` (HttpURLConnection) o `GuardianOkHttpInterceptor` si usás OkHttp.
