# Instalación de las librerías Java

Las librerías Java de guardian (`io.github.josepanz.guardian:*`) se publican en GitHub Packages con **una sola versión lockstep** para todos los módulos. Se consumen con Maven o con Gradle.

> Si el dueño activó Maven Central (ver [Publicar en registros públicos](PUBLICACION.md)), basta `mavenCentral()` / el repositorio por defecto de Maven, sin credenciales.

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

Sin publicar todavía (desarrollo local): desde `java/`, `./gradlew publishToMavenLocal -Pversion=0.0.0-SNAPSHOT --max-workers=2` deja `0.0.0-SNAPSHOT` en `~/.m2`; en Gradle agregá `mavenLocal()` antes de `mavenCentral()`.

## 2. Qué artefacto usar

| Tu entorno                                              | Java              | Artefacto                       | Bytecode |
| ------------------------------------------------------- | ----------------- | ------------------------------- | -------- |
| Spring Boot 2.7                                         | 8, 11, 17         | `guardian-spring-boot2-starter` | 8        |
| Spring Boot 3.x                                         | 17, 18, 21        | `guardian-spring-boot3-starter` | 17       |
| Servlet `javax` (Tomcat 9, Jetty 9, Boot 2 sin starter) | 8, 11, 17         | `guardian-servlet-javax`        | 8        |
| Servlet `jakarta` (Tomcat 10+, Jetty 11+)               | 11, 17, 18, 21    | `guardian-servlet-jakarta`      | 11       |
| Java plano, sin servlet                                 | 8, 11, 17, 18, 21 | `guardian-core`                 | 8        |
| Llamar a un servicio protegido (cualquier framework)    | 8, 11, 17, 18, 21 | `guardian-client`               | 8        |

Por versión de Java ("sí" = la matriz `testJdkMatrix` ejecuta los tests del módulo en ese JDK; el 18, no LTS, lo prueban core, client, servlet-jakarta y boot3):

| Java | Boot 2            | Boot 3 | Servlet javax     | Servlet jakarta | core y client |
| ---- | ----------------- | ------ | ----------------- | --------------- | ------------- |
| 8    | sí                | no     | sí                | no              | sí            |
| 11   | sí                | no     | sí                | sí              | sí            |
| 17   | sí                | sí     | sí                | sí              | sí            |
| 18   | sin matriz propia | sí     | sin matriz propia | sí              | sí            |
| 21   | sin matriz propia | sí     | sin matriz propia | sí              | sí            |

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
  credentials: # api_key, basic y grs1 de API Clients: modo remoto por defecto (CREDENTIAL-VERIFY)
    mode: remote # remote (default) | local (master keys, registros y claves propias)
    verify-url: https://auth.example.com/v1/credentials/verify
    validator-client-id: ${GUARDIAN_VALIDATOR_ID} # API Client del servicio, scope credentials:verify
    validator-client-secret: ${GUARDIAN_VALIDATOR_SECRET}
    cache-seconds: 60 # api_key y basic; máximo 60; grs1 nunca se cachea
    feed: # revocaciones: SSE con polling de respaldo; invalida la caché (scope credentials:read)
      enabled: true
      url: https://auth.example.com/v1/credentials/revocations # default: verify-url sin /verify + /revocations
      stream-url: https://auth.example.com/v1/credentials/revocations/stream # default: url + /stream
      stream-enabled: true # false = solo polling
      poll-interval-seconds: 5
  confirmation: # tokens con cnf (antes se rechazaban)
    dpop:
      enabled: true # default; solo opera con un store de jti: bean NonceStore o memory-store=true
      memory-store: false # true solo con un nodo; o un bean NonceStore compartido para el jti
      max-age-seconds: 60
      public-base-url: https://api.example.com # base para htu detrás de un proxy
    mtls:
      enabled: false # thumbprint x5t#S256 del bean MtlsThumbprintProvider o del certificado del contenedor
  master-keys: # modo local: API keys derivadas y secretos gcs1_
    - version: 1
      root-base64: ${GUARDIAN_MASTER_KEY_1} # 32 bytes en base64; solo por entorno
      state: verify-only # o active
  api-key: # prefix y header de la API key; en modo local (enabled: true) se valida con credentials/status
    enabled: true # solo mode=local
    prefix: gdn
    env: live
    header: x-api-key
    tenant: acme # tenant con el que se derivaron las keys
    status-url: https://auth.example.com/v1/credentials/status
    cache-seconds: 60 # máximo 60
    validator-client-id: ${GUARDIAN_VALIDATOR_ID} # scope credentials:read
    validator-client-secret: ${GUARDIAN_VALIDATOR_SECRET}
  grs1: # solo mode=local; exige beans Grs1KeyRegistry y NonceStore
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
- `@RequireCaptcha(action = "login")`: canjea el token del header por `siteverify`; sin token o inválido, `403`; captcha caído, `503`. Si faltan `guardian.captcha.siteverify-url` o `secret`, el handler anotado responde `503` (fallo cerrado).
- Para sumar un tipo de credencial propio, declará un bean `CredentialVerifier` y otro `CredentialExtractor`: el pipeline los registra solo.
- `api_key`, `basic` (`gcs1_`) y `grs1` se verifican por defecto en el auth-server (`guardian.credentials.verify-url`): el servicio no necesita master key, registros ni claves. En `mode: local`, `basic` y `grs1` necesitan que la aplicación aporte un bean `ClientSecretRegistry` o `Grs1KeyRegistry`: guardian no asume dónde guardás los lookups ni las claves. `api-key.enabled` y `grs1.enabled` solo aplican en `mode: local` (en remoto hacen fallar el arranque).
- Tokens con `cnf`: DPoP (RFC 9449) se verifica con `Authorization: DPoP <token>` y la cabecera `DPoP` (firma ES256/EdDSA, `htm`, `htu`, `iat`, `ath` y `jti` de un solo uso); mTLS (RFC 8705) compara `x5t#S256` con el thumbprint que provee la aplicación. Sin la prueba configurada, el token se rechaza. `confirmation.dpop.enabled` (default `true`) solo opera con un store de `jti`: un bean `NonceStore` compartido o `confirmation.dpop.memory-store=true` (un solo nodo); sin store, los tokens con `cnf` se rechazan y el arranque registra un warning. `confirmation.mtls.enabled` (default `false`) usa el bean `MtlsThumbprintProvider` o el certificado del contenedor. `credentials.feed.url` y `credentials.feed.stream-url` se derivan de `verify-url` si no se definen.

### Servlet plano

```java
GuardianFilter filter = GuardianFilter.builder(pipeline)
    .publicPath("/health")
    .require("/items/**", Arrays.asList("items:read"), Collections.<String>emptyList(), null, null)
    .build();
```

Para el modo remoto, armá un `RemoteCredentialClient` (URL de `credentials/verify` y credencial del resource server) y registrá `RemoteCredentialVerifier.apiKey(client, "gdn")`, `.basic(client)` y `.grs1(client)` junto a sus extractores; un `RevocationFeed` con el cliente como `target` invalida la caché. Con éxito la request lleva el atributo `GuardianAttributes.PRINCIPAL` (más `SCOPES` y `PERMISSIONS`); `getUserPrincipal()` y `isUserInRole(scope)` también responden. Ver `examples/java-plain-java8`.

### Cliente saliente

Estrategias: `NoAuth`, `BasicAuth`, `ApiKeyAuth`, `BearerAuth`, `ClientCredentialsAuth` (caché, renovación antes del vencimiento y single-flight), `Grs1Auth` y `CompositeAuth`. Base `GuardianHttpClient` (HttpURLConnection) o `GuardianOkHttpInterceptor` si usás OkHttp.
