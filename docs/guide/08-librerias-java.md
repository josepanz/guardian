# 8. Librerías Java

Este capítulo explica cómo usar las librerías Java de guardian (`io.github.josepanz.guardian:*`) para proteger tus servicios, consumir servicios protegidos y, si hace falta, usar solo las primitivas criptográficas sin auth-server. Todo lo que figura acá existe en el código del repositorio; los ejemplos salen de [`examples/`](../../examples) (que la CI compila) o se compilaron antes de escribir este capítulo.

- **Versión:** todos los módulos comparten una sola versión lockstep. Esta guía usa `1.1.0`.
- **Fallo cerrado:** ningún módulo deja pasar una request por una configuración ausente. Con `guardian.enabled=true` y ningún modo configurado, una aplicación Spring **no arranca**; un `GuardianFilter` exige credencial en toda ruta que no declares pública.
- **Resumen de módulos:**

| Módulo                          | Para qué sirve                                                                                                                | Bytecode |
| ------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- | -------- |
| `guardian-core`                 | Algoritmos (GKD-1, GAK-1, GRS-1, GEE-1, GCT-1, OTP, tokens, PQ) y el pipeline de credenciales. Sin dependencias de framework. | Java 8   |
| `guardian-servlet-javax`        | `GuardianFilter` para `javax.servlet` (Tomcat 9, Jetty 9, Boot 2 sin starter).                                                | Java 8   |
| `guardian-servlet-jakarta`      | `GuardianFilter` para `jakarta.servlet` (Tomcat 10+, Jetty 11+).                                                              | Java 11  |
| `guardian-spring-boot2-starter` | Autoconfiguración para Spring Boot 2.7 + Spring Security 5.7.                                                                 | Java 8   |
| `guardian-spring-boot3-starter` | Autoconfiguración para Spring Boot 3.x + Spring Security 6.                                                                   | Java 17  |
| `guardian-client`               | Autenticación saliente: API key, Basic, Bearer, client credentials, firma GRS-1.                                              | Java 8   |

Contenido:

1. [Compatibilidad y qué módulo usar](#compatibilidad-y-qué-módulo-usar)
2. [Instalación desde GitHub Packages](#instalación-desde-github-packages)
3. [Cómo funciona por dentro](#cómo-funciona-por-dentro)
4. [guardian-core](#guardian-core)
5. [Spring Boot 3](#spring-boot-3)
6. [Spring Boot 2.7](#spring-boot-27)
7. [Servlet](#servlet)
8. [Cliente Java](#cliente-java)
9. [M2M en Java](#m2m-java)
10. [Casos completos paso a paso](#casos-completos-paso-a-paso)

---

## Compatibilidad y qué módulo usar

### Matriz de compatibilidad

"Sí" significa que la matriz de CI (`testJdkMatrix`) ejecuta los tests del módulo en ese JDK. "Sin matriz" significa que el módulo se compila con bytecode compatible pero la CI no lo prueba en ese JDK. "No" significa que no es posible por requisitos del framework.

| Java        | Spring Boot 2.7 (`javax`) | Spring Boot 3.x (`jakarta`) | Servlet `javax` | Servlet `jakarta`             | core y client |
| ----------- | ------------------------- | --------------------------- | --------------- | ----------------------------- | ------------- |
| 8           | Sí                        | No (Boot 3 exige 17)        | Sí              | No (el filtro es bytecode 11) | Sí            |
| 11          | Sí                        | No                          | Sí              | Sí                            | Sí            |
| 17          | Sí                        | Sí                          | Sí              | Sí                            | Sí            |
| 18 (no LTS) | Sin matriz                | Sí                          | Sin matriz      | Sí                            | Sí            |
| 21          | Sin matriz                | Sí                          | Sin matriz      | Sí                            | Sí            |

Reglas que salen de la matriz:

- **`javax` o `jakarta` lo decide tu contenedor, no guardian.** Spring Boot 2.x, Tomcat 9 y Jetty 9/10 usan `javax.servlet`; Spring Boot 3.x, Tomcat 10+ y Jetty 11+ usan `jakarta.servlet`. No se pueden mezclar.
- El starter de Boot 2 arrastra `guardian-core` y `guardian-servlet-javax`; el de Boot 3, `guardian-core` y `guardian-servlet-jakarta`. No declares esos módulos a mano.
- Spring, Spring Security y la API servlet son `compileOnly` en las librerías: los aporta tu aplicación. El starter de Boot 2 se compila contra Spring Boot 2.7.18; el de Boot 3, contra 3.4.1.
- `guardian-core` usa BouncyCastle para Ed25519 antes de Java 15 y JCA nativo desde Java 15 (detección en runtime). El resultado es el mismo en todas las versiones.
- Java 18 no es LTS; se prueba igual.

### Árbol de decisión

```mermaid
flowchart TD
    A["Mi servicio en Java"] --> B{"¿Tengo que PROTEGER<br/>requests entrantes?"}
    B -- No --> C{"¿Llamo a un servicio<br/>protegido por guardian?"}
    C -- Sí --> D["guardian-client<br/>(ver Cliente Java)"]
    C -- No --> E{"¿Necesito solo primitivas:<br/>claves GKD, JWT, GAK, GRS, PQ?"}
    E -- Sí --> F["guardian-core<br/>(caso: solo core)"]
    B -- Sí --> G{"¿Uso Spring Boot?"}
    G -- Sí --> H{"¿Qué versión?"}
    H -- "3.x (Java 17+)" --> I["guardian-spring-boot3-starter"]
    H -- "2.7 (Java 8+)" --> J["guardian-spring-boot2-starter"]
    G -- No --> K{"¿El contenedor usa<br/>jakarta.servlet?"}
    K -- "Sí (Tomcat 10+, Jetty 11+)" --> L["guardian-servlet-jakarta<br/>(Java 11+)"]
    K -- "No (Tomcat 9, Jetty 9)" --> M["guardian-servlet-javax<br/>(Java 8+)"]
    I --> N{"¿También consumo<br/>otros servicios?"}
    J --> N
    L --> N
    M --> N
    N -- Sí --> D
    N -- No --> O["Listo"]
```

Si no tenés servlet ni Spring (un worker, una función, un servidor HTTP propio), usá `guardian-core` y armá el `CredentialPipeline` vos: es la misma lógica que usan los filtros.

---

## Instalación desde GitHub Packages

Las librerías se publican en `https://maven.pkg.github.com/josepanz/guardian`. GitHub Packages exige autenticarse **incluso para leer**.

### 1. Token

Creá un **token clásico** de GitHub con el scope `read:packages` y ningún otro, y guardalo fuera de los repositorios (variable de entorno o gestor de secretos). El usuario debe tener acceso de lectura al repositorio.

### 2. Maven

`~/.m2/settings.xml` (o el `settings.xml` de tu CI):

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

En el `pom.xml`, el repositorio con **el mismo `id`** que el `server`, y la dependencia:

```xml
<repositories>
  <repository>
    <id>guardian</id>
    <url>https://maven.pkg.github.com/josepanz/guardian</url>
  </repository>
</repositories>

<properties>
  <guardian.version>1.1.0</guardian.version>
</properties>

<dependencies>
  <dependency>
    <groupId>io.github.josepanz.guardian</groupId>
    <artifactId>guardian-spring-boot3-starter</artifactId>
    <version>${guardian.version}</version>
  </dependency>
</dependencies>
```

### 3. Gradle

Credenciales en `~/.gradle/gradle.properties` (nunca en el repositorio):

```properties
guardianUser=TU_USUARIO_GITHUB
guardianToken=ghp_el_token_de_solo_lectura
```

`build.gradle.kts` (Kotlin DSL):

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

dependencies {
    implementation("io.github.josepanz.guardian:guardian-spring-boot3-starter:1.1.0")
}
```

`build.gradle` (Groovy DSL):

```groovy
repositories {
    mavenCentral()
    maven {
        url = uri('https://maven.pkg.github.com/josepanz/guardian')
        credentials {
            username = providers.gradleProperty('guardianUser').getOrNull()
            password = providers.gradleProperty('guardianToken').getOrNull()
        }
    }
}

dependencies {
    implementation 'io.github.josepanz.guardian:guardian-spring-boot3-starter:1.1.0'
}
```

En CI, leé las credenciales del entorno en lugar de `gradle.properties`: `providers.environmentVariable("GUARDIAN_PACKAGES_USER").orNull` y `providers.environmentVariable("GUARDIAN_PACKAGES_TOKEN").orNull` (Kotlin), con el secreto del pipeline.

### 4. Artefactos por escenario

Reemplazá solo el `artifactId` (y la versión `1.1.0`):

| Escenario               | `artifactId`                            |
| ----------------------- | --------------------------------------- |
| Spring Boot 3.x         | `guardian-spring-boot3-starter`         |
| Spring Boot 2.7         | `guardian-spring-boot2-starter`         |
| Servlet `jakarta`       | `guardian-servlet-jakarta`              |
| Servlet `javax`         | `guardian-servlet-javax`                |
| Java plano / primitivas | `guardian-core`                         |
| Cliente saliente        | `guardian-client` (se suma al anterior) |

### 5. Desarrollo local sin publicar

Desde `java/` en el repositorio de guardian, con JDK 21 (el Gradle del repo corre sobre 21 y las toolchains resuelven los JDK 8, 11 y 17 que necesita):

```bash
./gradlew publishToMavenLocal -Pversion=0.0.0-SNAPSHOT --max-workers=2
```

Eso deja `0.0.0-SNAPSHOT` en `~/.m2`. En Gradle agregá `mavenLocal()` antes de `mavenCentral()`; en Maven no hace falta repositorio extra. Es lo que hacen los ejemplos de `examples/` y la CI.

### Errores comunes de instalación

| Síntoma                                            | Causa                                                                | Solución                                                                                                                                                                 |
| -------------------------------------------------- | -------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `401 Unauthorized` o `Could not transfer artifact` | Falta el token, o es de otro usuario.                                | Revisá que el `server` de Maven tenga usuario y token; en Gradle, que `guardianUser` y `guardianToken` existan (con `orNull` un valor ausente falla recién al resolver). |
| `403 Forbidden`                                    | El token no tiene `read:packages` o el usuario no ve el repositorio. | Generá un token clásico con ese scope.                                                                                                                                   |
| Maven ignora el repositorio                        | El `id` del `<repository>` no coincide con el `<server>`.            | Usá `guardian` en los dos.                                                                                                                                               |
| `404` al resolver la dependencia                   | La versión no existe o falta `repositories`.                         | Verificá la versión publicada y que el bloque `maven { ... }` esté en `repositories` del proyecto (no solo en `buildscript`).                                            |
| `Could not find ... 0.0.0-SNAPSHOT`                | No corriste `publishToMavenLocal` o falta `mavenLocal()`.            | Ver el punto 5.                                                                                                                                                          |

---

## Cómo funciona por dentro

Todos los módulos de adaptación (servlet, starters) hacen lo mismo: construyen una `CredentialRequest` neutra a partir de la request del contenedor y se la entregan al `CredentialPipeline` del core. El pipeline tiene tres pasos:

1. **Extractores** (`CredentialExtractor`): leen del request una credencial por tipo. Los estándar están en `Extractors`: `bearer()` (también acepta `Authorization: DPoP`), `basic()`, `grs1()` (header `Authorization: GRS1-*`) y `apiKey(header)`.
2. **Verificadores** (`CredentialVerifier`): uno por tipo, verifican la credencial.
3. **Resolver** (`PrincipalResolver`): arma el `Principal` (sujeto, tenant, cliente, scopes, permisos, `acr`, `auth_time`). `DefaultPrincipalResolver` lee los claims estándar `sub`, `tid`, `client_id`, `scope` (texto separado por espacios), `scopes`, `permissions`, `acr` y `auth_time`.

`Principal.attributes()` (oleada 22) expone los **atributos extensibles** del claim `ext` ([15.2.5](15-extender-guardian.md)) como un mapa inmutable de valores planos (`String`, `Number`, `Boolean`) o `List<String>`; se descarta todo lo demás (objetos anidados, listas mixtas, números no finitos, nombres no válidos). Lectores tipados: `stringAttribute`, `numberAttribute`, `booleanAttribute` y `listAttribute` (devuelven `null` si falta o el tipo no coincide). Los claims estándar nunca viajan ahí. El constructor anterior de `Principal` sigue existiendo (atributos vacíos).

Reglas del pipeline: sin credencial, `NO_CREDENTIALS`; con **más de una** credencial en la misma request (por ejemplo `x-api-key` y `Authorization: Bearer`), `AMBIGUOUS_CREDENTIALS`; un tipo sin verificador registrado, `UNSUPPORTED_CREDENTIAL`. Hacia afuera todo es `401` genérico (el motivo solo va al log, nivel `FINE`), salvo `503` cuando falla la infraestructura (`UPSTREAM_UNAVAILABLE`, `STORE_UNAVAILABLE`).

### Qué verificador usa cada tipo

| Tipo              | Cabecera                                                                     | Verificador                                                                           | Dónde se verifica                                                                 |
| ----------------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| `bearer` (JWT)    | `Authorization: Bearer <jwt>`                                                | `BearerCredentialVerifier` con `RemoteJwkSource`                                      | Local, contra la JWKS del auth-server (caché).                                    |
| `bearer` (opaco)  | `Authorization: Bearer <token>`                                              | `BearerCredentialVerifier` con `IntrospectionClient`                                  | RFC 7662 en el auth-server.                                                       |
| `api_key` (GAK-1) | `x-api-key` (configurable)                                                   | `RemoteCredentialVerifier.apiKey` (default) o `ApiKeyCredentialVerifier` (modo local) | Auth-server (`credentials/verify`) o local con master key + `credentials/status`. |
| `basic` (`gcs1_`) | `Authorization: Basic base64(client_id:secreto)`                             | `RemoteCredentialVerifier.basic` (default) o `BasicCredentialVerifier`                | Auth-server o local con `ClientSecretRegistry`.                                   |
| `grs1`            | `Authorization: GRS1-<esquema> kid=...,ts=...,nonce=...,headers=...,sig=...` | `RemoteCredentialVerifier.grs1` (default) o `Grs1CredentialVerifier`                  | Auth-server o local con `Grs1KeyRegistry` + `NonceStore`.                         |

### Flujo del filtro

```mermaid
flowchart TD
    R["Request entrante"] --> P{"¿Ruta pública?"}
    P -- Sí --> OK["Sigue la cadena<br/>(sin principal)"]
    P -- No --> X["Extraer credenciales<br/>(Extractors)"]
    X --> N{"¿Cuántas?"}
    N -- "0" --> E401["401 unauthorized<br/>WWW-Authenticate: Bearer"]
    N -- "2 o más" --> E401
    N -- "1" --> V["Verificar según el tipo"]
    V -- "inválida" --> E401
    V -- "emisor o store caído" --> E503["503 service_unavailable"]
    V -- "válida" --> PR["Resolver Principal"]
    PR --> RU{"¿Regla de la ruta?<br/>scopes y permisos"}
    RU -- "faltan" --> E403["403 forbidden"]
    RU -- "cumple" --> SU{"¿Step-up?<br/>acr y antigüedad"}
    SU -- "insuficiente" --> E401S["401 insufficient_user_authentication<br/>(RFC 9470)"]
    SU -- "cumple" --> OKP["Principal en la request<br/>y sigue la cadena"]
```

En el filtro servlet la decisión "ruta pública / regla" la toma `GuardianFilter` (ver [Servlet](#servlet)). En Spring la toma Spring Security: el filtro de guardian solo autentica y deja el `Authentication` en el `SecurityContext`; la autorización la hacen `authorizeHttpRequests`, `@PreAuthorize` y `@RequireStepUp`.

### Validación de un access token JWT

```mermaid
sequenceDiagram
    autonumber
    participant C as Cliente
    participant S as Tu servicio (filtro)
    participant J as RemoteJwkSource (caché)
    participant A as auth-server

    C->>S: GET /items<br/>Authorization: Bearer jwt
    S->>S: Extractors.bearer() y formato
    S->>J: keysFor(kid del header)
    alt kid en caché vigente
        J-->>S: JWKSet
    else kid desconocido o caché vencida
        J->>A: GET /.well-known/jwks.json<br/>(respeta cooldown)
        A-->>J: JWKS
        J-->>S: JWKSet
    end
    S->>S: AccessTokenVerifier:<br/>alg sale de la clave, typ=at+jwt,<br/>firma, iss, aud, exp, nbf, claims obligatorios
    S->>S: Principal (sub, tid, scopes, permisos)
    S->>S: Regla: scopes y permisos
    S-->>C: 200 o 401, 403
```

`AccessTokenVerifier` toma el `alg` de la **clave registrada** (nunca del header), exige `typ: at+jwt` y los claims `iss`, `aud`, `sub`, `jti`, `exp`, `iat`, `nbf`, `tid` y `client_id`. Solo usa claves de la JWKS que declaran `kid` y `alg` (`ES256` sobre P-256 o `EdDSA` sobre Ed25519); una clave sin `alg` se ignora y el token falla con `UNKNOWN_KID`.

---

## guardian-core

### Cuándo usarlo

- Cuando **no hay servlet ni Spring** (un servidor HTTP propio, un worker, un job, una librería).
- Cuando solo necesitás primitivas: derivar claves de una master key (GKD-1), firmar y verificar JWT, emitir y validar API keys GAK-1, firmar requests (GRS-1), cifrar en reposo (GEE-1), captcha (GCT-1), OTP, perfiles post-cuánticos.
- Para **extender** los filtros y starters: los verificadores, extractores y registros que pide el core son las interfaces que implementás (SPI).

Instalación: `io.github.josepanz.guardian:guardian-core:1.1.0`. Trae `nimbus-jose-jwt` como dependencia de API (aparece en las firmas de `AccessTokenSigner` y `AccessTokenVerifier`) y BouncyCastle como dependencia de implementación.

### Configuración

Sin propiedades ni variables propias: todo se inyecta por constructores. El único componente que lee entorno es `EnvMasterKeyProvider`, que recibe el prefijo y el mapa de entorno que le pases (`System.getenv()`).

### Paquetes y clases principales

| Paquete (`io.github.josepanz.guardian.core.`)                | Clases clave                                                                                                                                                                          | Para qué                                                                                                                                                                      |
| ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `gkd`                                                        | `Gkd1`, `Keyring`, `Purpose`, `VersionState`, `MasterKeyProvider` (`EnvMasterKeyProvider`, `FileMasterKeyProvider`, `Pkcs11MasterKeyProvider`)                                        | Master keys versionadas y claves derivadas por propósito y contexto.                                                                                                          |
| `token`                                                      | `AccessTokenSigner`, `AccessTokenVerifier`, `AccessTokenClaims`, `RefreshTokens`, `Csrf`, `Cookies`, `OriginPolicy`                                                                   | JWT ES256, refresh opacos, CSRF de doble envío, cookies, política de origen.                                                                                                  |
| `gak`                                                        | `Gak1`, `GeneratedApiKey`, `ApiKeyValidator`, `ApiKeyRecord`                                                                                                                          | API keys derivadas y rotables.                                                                                                                                                |
| `grs`                                                        | `Grs1`, `Grs1Key`, `Grs1Request`, `Grs1Verifier`, `NonceStore`, `MemoryNonceStore`                                                                                                    | Firma de requests con anti-replay (HMAC, ES256, Ed25519, ML-DSA-65).                                                                                                          |
| `pipeline`                                                   | `CredentialPipeline`, `Extractors`, `BearerCredentialVerifier`, `ApiKeyCredentialVerifier`, `BasicCredentialVerifier`, `Grs1CredentialVerifier`, `Principal`, `Permissions`, `StepUp` | Pipeline extractor → verificador → resolver.                                                                                                                                  |
| `credverify`, `feed`, `status`                               | `RemoteCredentialClient`, `RemoteCredentialVerifier`, `RevocationFeed`, `CredentialStatusClient`                                                                                      | Verificación remota de credenciales e invalidación por revocaciones.                                                                                                          |
| `jwks`, `introspection`, `http`                              | `RemoteJwkSource`, `IntrospectionClient`, `HttpTransport`, `UrlConnectionTransport`                                                                                                   | Descarga de JWKS, introspección RFC 7662, transporte HTTP sin dependencias.                                                                                                   |
| `grs`, `webhook`                                             | `WebhookVerifier`, `VerifiedWebhook`, `WebhookEventStore`, `MemoryWebhookEventStore` (receptor de eventos de negocio: [14.10](14-eventos-webhooks.md))                                |
| `pq`                                                         | `PqProfile`, `HybridJws`, `MlDsa65`, `XWing`, `MlKem`, `Ghe1`, `PqPolicy`                                                                                                             | Perfiles `classic`, `hybrid` y `pq`.                                                                                                                                          |
| `token`                                                      | `ProfileAccessTokenVerifier` (además de `AccessTokenVerifier`, `AccessTokenSigner`)                                                                                                   | Verifica access tokens del auth-server bajo un perfil `hybrid` o `pq`: firmas del perfil con `HybridJws`, claves `EC` y `AKP` de la JWKS y después los claims de TOKENS §1.1. |
| `gee`, `gct`, `gkb`, `otp`, `password`, `captcha`, `confirm` | `Gee1`, `Gct1`, `Gkb1`, `Totp`, `Hotp`, `Argon2id`, `CaptchaSiteverifyClient`, `Dpop`, `Confirmation`                                                                                 | Cifrado con contexto, captcha, key blocks, OTP, contraseñas, DPoP y mTLS.                                                                                                     |

### Interfaces que implementás (SPI)

| Interfaz                   | Método                                                                | Cuándo                                                                                                                                                  |
| -------------------------- | --------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CredentialExtractor`      | `Credential extract(CredentialRequest r)`                             | Un tipo de credencial propio.                                                                                                                           |
| `CredentialVerifier`       | `String type()` y `VerifiedCredential verify(Credential c, long now)` | Verificar ese tipo.                                                                                                                                     |
| `PrincipalResolver`        | `Principal resolve(VerifiedCredential v)`                             | Mapear claims propios a scopes y permisos.                                                                                                              |
| `ClientSecretRegistry`     | `ClientSecretRecord find(String clientId)`                            | Modo local de Basic. Debe hacer el mismo trabajo exista o no el cliente.                                                                                |
| `Grs1KeyRegistry`          | `Grs1Identity find(String kid)`                                       | Modo local de GRS-1.                                                                                                                                    |
| `NonceStore`               | `boolean putIfAbsent(String key, long ttlSeconds)`                    | Anti-replay; en producción, un store compartido (Redis `SET NX PX`). Si no responde, debe lanzar: el verificador falla cerrado con `STORE_UNAVAILABLE`. |
| `ApiKeyValidator.Registry` | `ApiKeyRecord find(String kid)`                                       | Validar API keys GAK-1 con tu propia base.                                                                                                              |
| `MasterKeyProvider`        | `String name()` y `byte[] load(long version)`                         | De dónde sale la master key.                                                                                                                            |
| `HttpTransport`            | `HttpReply execute(method, url, headers, body)`                       | Cambiar el transporte HTTP.                                                                                                                             |

El ejemplo completo de uso solo del core está en el [caso 6](#caso-6-solo-guardian-core-sin-auth-server).

### Verificar tokens `hybrid` y `pq` del auth-server

Con un cliente en perfil `hybrid` o `pq` ([5.18](05-flujos.md#518-perfiles-de-firma-de-tokens-classic-hybrid-y-pq)) el access token lleva ML-DSA-65 y la JWKS publica claves `AKP`, que nimbus no conoce. `RemoteJwkSource` parsea la JWKS clave por clave: las `AKP` no tiran abajo el documento (las clásicas siguen llegando como `JWKSet` con `keysFor`) y quedan disponibles como JSON con `rawKeysFor(kid, pqk)`, que se refresca ante un `kid` o `pqk` desconocido. Para exigir las firmas del perfil, pasá el perfil al verificador de Bearer; con `classic` (el default) todo sigue igual.

```java
import io.github.josepanz.guardian.core.jwks.RemoteJwkSource;
import io.github.josepanz.guardian.core.pipeline.BearerCredentialVerifier;
import io.github.josepanz.guardian.core.pq.PqProfile;

// jwks: el RemoteJwkSource de siempre; el perfil debe coincidir con el del cliente en el auth-server
BearerCredentialVerifier bearer =
    new BearerCredentialVerifier(
        jwks, "https://auth.example.com", "https://api.example.com", 0, null, null, PqProfile.HYBRID);
```

- `HYBRID` exige ES256 **y** ML-DSA-65 (la firma PQ va en el header `pqs`); `PQ`, ML-DSA-65. Un token al que le falta una firma del perfil se rechaza (`PQ_SIGNATURE_MISSING`, `CLASSIC_SIGNATURE_MISSING`); el `typ` debe ser `at+jwt`. El perfil lo fija tu política, no el token.
- `ProfileAccessTokenVerifier(profile, rawKeys, issuer, audience, leeway).verify(token, now)` es la pieza pura (sin red), con los mismos claims que `AccessTokenVerifier`.
- En los starters de Spring, la propiedad `guardian.profile` (`classic`, `hybrid` o `pq`) hace lo mismo.
- El límite de longitud del Bearer sube a 16384 caracteres (un token `hybrid` pesa ≈ 6 KB): revisá el límite de cabeceras del contenedor (Tomcat: `maxHttpHeaderSize`).
- El test `AuthServerTokensTest` carga tokens reales emitidos por el servidor (`spec/vectors/pq/cross/auth-server.json`) y los verifica con los tres perfiles.

### Errores comunes de guardian-core

- **Master key corta:** `ROOT_TOO_SHORT`. Debe tener al menos 32 bytes.
- **Versión retirada o mal estado:** `Keyring.deriveForIssue` exige estado `active`; `deriveForValidation` acepta `active` y `verify-only`. Una versión `retired` no valida.
- **`INSECURE_URL`:** `UrlConnectionTransport` y los clientes remotos rechazan `http` fuera de loopback; el cuarto argumento del constructor (`allowInsecureHttp`) lo habilita solo para desarrollo.
- **`EnvMasterKeyProvider` es solo para desarrollo:** emite una advertencia. En producción usá `FileMasterKeyProvider` o `Pkcs11MasterKeyProvider`. Las variables son `<PREFIJO>_V<versión>` en hexadecimal (por ejemplo `GUARDIAN_ROOT_V1`).
- **Secretos como `byte[]` o `char[]`:** las clases del core los borran tras usarlos (`wipe()`); no los conviertas a `String` si no hace falta.

---

## Spring Boot 3

### Cuándo usarlo

Tu servicio es Spring Boot **3.x** (Java 17, 18 o 21, `jakarta.servlet`, Spring Security 6) y querés protegerlo con tokens de guardian, API keys, Basic o firmas GRS-1, con scopes y permisos en `@PreAuthorize`. El starter se compila contra Spring Boot 3.4.1.

### Instalación

Con Maven, sobre el parent de Spring Boot, más `spring-boot-starter-web` y `spring-boot-starter-security` (los aporta tu aplicación):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>

  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.4.1</version>
    <relativePath/>
  </parent>

  <groupId>com.example</groupId>
  <artifactId>java-maven-boot3</artifactId>
  <version>0.0.1</version>

  <properties>
    <java.version>17</java.version>
    <!-- Versión lockstep de guardian: la publicada en GitHub Packages o la de publishToMavenLocal. -->
    <guardian.version>0.0.0-SNAPSHOT</guardian.version>
  </properties>

  <dependencies>
    <dependency>
      <groupId>io.github.josepanz.guardian</groupId>
      <artifactId>guardian-spring-boot3-starter</artifactId>
      <version>${guardian.version}</version>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-security</artifactId>
    </dependency>
  </dependencies>

  <build>
    <plugins>
      <plugin>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-maven-plugin</artifactId>
      </plugin>
    </plugins>
  </build>
</project>
```

La propiedad `guardian.version` del ejemplo vale `0.0.0-SNAPSHOT` (el `publishToMavenLocal` de desarrollo); con el paquete publicado usá `1.1.0` y el repositorio de [la sección de instalación](#instalación-desde-github-packages).

Con Gradle (Kotlin DSL):

```kotlin
plugins {
    java
    id("org.springframework.boot") version "3.4.1"
    id("io.spring.dependency-management") version "1.1.7"
}

group = "com.example"
version = "0.0.1"

java {
    sourceCompatibility = JavaVersion.VERSION_17
}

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

dependencies {
    implementation("io.github.josepanz.guardian:guardian-spring-boot3-starter:1.1.0")
    implementation("org.springframework.boot:spring-boot-starter-web")
    implementation("org.springframework.boot:spring-boot-starter-security")
}
```

Con Gradle (Groovy DSL) es lo mismo con `implementation '...'` y `sourceCompatibility = JavaVersion.VERSION_17`.

### Qué configura solo

La autoconfiguración (`GuardianAutoConfiguration`, `GuardianSecurityAutoConfiguration`, `GuardianMvcAutoConfiguration`, registradas en `META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports`) crea estos beans. Los marcados con (*) se pueden reemplazar declarando un bean propio del mismo tipo (`@ConditionalOnMissingBean`).

| Bean                                                                                                                                                      | Se crea cuando                                                    | Efecto                                                                                                |
| --------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| `HttpTransport` (*)                                                                                                                                       | siempre                                                           | `UrlConnectionTransport` con timeouts de 5 s y tope de 1 MiB; respeta `guardian.allow-insecure-http`. |
| `PrincipalResolver` (*)                                                                                                                                   | siempre                                                           | `DefaultPrincipalResolver`.                                                                           |
| `Clock` (*)                                                                                                                                               | siempre                                                           | `Clock.systemUTC()`.                                                                                  |
| `Keyring` (*)                                                                                                                                             | hay `guardian.master-keys`                                        | Master keys para el modo local.                                                                       |
| `RemoteJwkSource` (*)                                                                                                                                     | `guardian.jwks.uri`                                               | Caché de la JWKS.                                                                                     |
| `IntrospectionClient` (*)                                                                                                                                 | `guardian.introspection.endpoint`                                 | Tokens opacos (RFC 7662).                                                                             |
| `RemoteCredentialClient` (*)                                                                                                                              | modo `remote` y `guardian.credentials.verify-url`                 | Cliente de `credentials/verify` (sin redirecciones, tope de 256 KiB).                                 |
| Tres `CredentialVerifier` remotos                                                                                                                         | ídem                                                              | `api_key`, `basic` y `grs1` verificados en el auth-server.                                            |
| `RevocationFeed`                                                                                                                                          | `guardian.credentials.feed.enabled=true`                          | Feed de revocaciones que invalida la caché. Se arranca y se cierra con el contexto.                   |
| `CredentialVerifier` de Bearer                                                                                                                            | hay JWKS o introspección                                          | JWT y/o tokens opacos; con DPoP/mTLS si están configurados.                                           |
| `CredentialPipeline` (*)                                                                                                                                  | siempre; **falla el arranque si no hay ningún verificador**       | Registra extractores según los verificadores presentes.                                               |
| `GuardianAuthoritiesConverter`, `GuardianAuthenticationProvider`, `GuardianAuthenticationEntryPoint`, `GuardianAuthenticationFilter`, `guardianAuthz` (*) | Spring Security en el classpath                                   | Authorities `SCOPE_*` y `PERM_*`; respuestas 401 y 503; helper `@guardianAuthz`.                      |
| `SecurityFilterChain` (*)                                                                                                                                 | **no definiste otra**                                             | Stateless, CSRF desactivado, `anyRequest().authenticated()`, y `public-paths` abiertas.               |
| `@EnableMethodSecurity`                                                                                                                                   | `guardian.security.method-security` (default `true`)              | Habilita `@PreAuthorize`.                                                                             |
| `StepUpInterceptor`                                                                                                                                       | Spring MVC                                                        | Aplica `@RequireStepUp`.                                                                              |
| `CaptchaSiteverifyClient` (*)                                                                                                                             | `guardian.captcha.siteverify-url` **y** `guardian.captcha.secret` | Cliente de `siteverify`.                                                                              |
| `CaptchaInterceptor`                                                                                                                                      | Spring MVC (siempre)                                              | Aplica `@RequireCaptcha`; sin cliente de captcha, `503`.                                              |

### Propiedades `guardian.*`

Las propiedades las define `GuardianProperties` (`@ConfigurationProperties(prefix = "guardian")`) y son **idénticas en Boot 2.7 y Boot 3**. Los secretos se cargan por variable de entorno o gestor de secretos, nunca en el repositorio. Spring Boot hace _relaxed binding_: `GUARDIAN_JWKS_URI` equivale a `guardian.jwks.uri`.

**Generales**

| Propiedad                      | Default   | Efecto                                                                                                                                                                                                                                                                                                                                |
| ------------------------------ | --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `guardian.enabled`             | `true`    | Interruptor general. Con `true` y ningún modo configurado, el arranque falla (fallo cerrado). Con `false` no se registra nada.                                                                                                                                                                                                        |
| `guardian.mode`                | `enforce` | `off`, `shadow` o `enforce` ([modos](#modos-java)). Con `shadow` se verifica y se registra pero nunca se rechaza; con `off` no se verifica. Lo heredan el captcha y las reglas de email salvo que fijen el suyo. Un valor inválido impide arrancar.                                                                                   |
| `guardian.issuer`              | —         | `iss` esperado. Obligatorio con JWKS.                                                                                                                                                                                                                                                                                                 |
| `guardian.audience`            | —         | `aud` esperada. Obligatoria con JWKS.                                                                                                                                                                                                                                                                                                 |
| `guardian.leeway-seconds`      | `0`       | Tolerancia de reloj para `exp`, `nbf` e `iat`.                                                                                                                                                                                                                                                                                        |
| `guardian.profile`             | `classic` | Perfil criptográfico del verificador de JWT: `classic` (ES256), `hybrid` (ES256 **y** ML-DSA-65) o `pq` (ML-DSA-65). Un token al que le falta una firma del perfil se rechaza (fallo cerrado). Debe coincidir con el perfil del cliente en el auth-server ([5.18](05-flujos.md#518-perfiles-de-firma-de-tokens-classic-hybrid-y-pq)). |
| `guardian.allow-insecure-http` | `false`   | Permite `http` hacia hosts que no son loopback. Solo desarrollo.                                                                                                                                                                                                                                                                      |
| `guardian.max-body-bytes`      | `1048576` | Tope del cuerpo que se lee para verificar firmas GRS-1; si se excede, `413`.                                                                                                                                                                                                                                                          |

**Tokens (JWT y opacos)**

| Propiedad                              | Default | Efecto                                                                       |
| -------------------------------------- | ------- | ---------------------------------------------------------------------------- |
| `guardian.jwks.uri`                    | —       | URL de `/.well-known/jwks.json`. Activa la verificación de JWT.              |
| `guardian.jwks.ttl-seconds`            | `300`   | Vida de la caché de la JWKS.                                                 |
| `guardian.jwks.cooldown-seconds`       | `30`    | Separación mínima entre descargas (limita el impacto de `kid` desconocidos). |
| `guardian.introspection.endpoint`      | —       | URL de `/oauth2/introspect`. Activa los tokens opacos.                       |
| `guardian.introspection.client-id`     | —       | Cliente confidencial que consulta.                                           |
| `guardian.introspection.client-secret` | —       | Secreto de ese cliente.                                                      |
| `guardian.introspection.cache-seconds` | `30`    | Vida máxima de una respuesta activa en caché.                                |

**Tokens ligados a una clave (`cnf`)**

> **DPoP necesita un store de `jti`.** `dpop.enabled` es `true` por defecto, pero solo opera si hay un bean `NonceStore` compartido o `dpop.memory-store=true` (un solo nodo). Sin store, los tokens con `cnf` se rechazan (fallo cerrado) y el arranque registra un warning.

| Propiedad                                    | Default | Efecto                                                                                                                                                                                     |
| -------------------------------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `guardian.confirmation.dpop.enabled`         | `true`  | Habilita DPoP (RFC 9449), pero **solo se activa si hay un store de `jti`**: un bean `NonceStore` o `memory-store=true`. Sin eso, los tokens con `cnf` se rechazan (`UNSUPPORTED_BINDING`). |
| `guardian.confirmation.dpop.memory-store`    | `false` | Store de `jti` en memoria. Solo un nodo; emite una advertencia.                                                                                                                            |
| `guardian.confirmation.dpop.max-age-seconds` | `60`    | Antigüedad máxima y tolerancia a futuro del `iat` de la prueba.                                                                                                                            |
| `guardian.confirmation.dpop.public-base-url` | —       | Base pública (por ejemplo `https://api.example.com`) para comparar `htu` detrás de un proxy.                                                                                               |
| `guardian.confirmation.mtls.enabled`         | `false` | Habilita mTLS (RFC 8705): compara `x5t#S256` con el thumbprint del bean `MtlsThumbprintProvider` o, si no hay, con el certificado que valida el contenedor.                                |

**Credenciales de API Clients: modo remoto (default)**

| Propiedad                                         | Default                                | Efecto                                                                                                                                                                                          |
| ------------------------------------------------- | -------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `guardian.credentials.mode`                       | `remote`                               | `remote`: el auth-server verifica `api_key`, `basic` y `grs1`; el servicio no conoce secretos. `local`: baja latencia, con master keys y registros propios. Otro valor hace fallar el arranque. |
| `guardian.credentials.verify-url`                 | —                                      | URL de `POST /v1/credentials/verify`. Sin ella, en modo remoto no hay verificadores.                                                                                                            |
| `guardian.credentials.validator-client-id`        | —                                      | API Client de **este servicio** con scope `credentials:verify`.                                                                                                                                 |
| `guardian.credentials.validator-client-secret`    | —                                      | Su secreto.                                                                                                                                                                                     |
| `guardian.credentials.cache-seconds`              | `60`                                   | Caché positiva de `api_key` y `basic`. Tope 60. `0` la desactiva. `grs1` nunca se cachea.                                                                                                       |
| `guardian.credentials.feed.enabled`               | `false`                                | Activa el feed de revocaciones. Exige modo remoto y `verify-url` (las URL se derivan de ella). Usa el validador (scope `credentials:read`).                                                     |
| `guardian.credentials.feed.url`                   | `<verify-url sin /verify>/revocations` | URL de polling.                                                                                                                                                                                 |
| `guardian.credentials.feed.stream-url`            | `<url del feed>/stream`                | URL del push SSE.                                                                                                                                                                               |
| `guardian.credentials.feed.stream-enabled`        | `true`                                 | `false` deja solo polling.                                                                                                                                                                      |
| `guardian.credentials.feed.poll-interval-seconds` | `5`                                    | Intervalo de polling mientras el stream no está conectado.                                                                                                                                      |

**API keys y prefijo (aplican a los dos modos)**

| Propiedad                 | Default     | Efecto                                                                                                           |
| ------------------------- | ----------- | ---------------------------------------------------------------------------------------------------------------- |
| `guardian.api-key.prefix` | `gdn`       | Prefijo esperado de las keys (`[a-z]{2,8}`); una key con otro prefijo se rechaza antes de llamar al auth-server. |
| `guardian.api-key.header` | `x-api-key` | Header que trae la key.                                                                                          |

**Modo local (`guardian.credentials.mode=local`)**

| Propiedad                                                          | Default       | Efecto                                                                                                                                                              |
| ------------------------------------------------------------------ | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `guardian.master-keys[].version`                                   | —             | Número de versión de la master key.                                                                                                                                 |
| `guardian.master-keys[].root-base64`                               | —             | Raíz de 32 bytes en base64. Solo por entorno o gestor de secretos.                                                                                                  |
| `guardian.master-keys[].state`                                     | `verify-only` | `active` o `verify-only`.                                                                                                                                           |
| `guardian.api-key.enabled`                                         | `false`       | Valida API keys GAK-1 derivadas con la master key y `credentials/status`. Exige `master-keys`, `tenant` y `status-url`. **En modo remoto hace fallar el arranque.** |
| `guardian.api-key.env`                                             | —             | Entorno esperado (`live`, `test`...); vacío para no exigirlo.                                                                                                       |
| `guardian.api-key.tenant`                                          | —             | Tenant con el que se derivaron las keys.                                                                                                                            |
| `guardian.api-key.status-url`                                      | —             | URL de `/v1/credentials/status`.                                                                                                                                    |
| `guardian.api-key.cache-seconds`                                   | `60`          | Caché positiva (máximo 60).                                                                                                                                         |
| `guardian.api-key.validator-client-id` / `validator-client-secret` | —             | Cliente con scope `credentials:read`.                                                                                                                               |
| `guardian.grs1.enabled`                                            | `false`       | Verifica firmas GRS-1 localmente. Exige beans `Grs1KeyRegistry` y `NonceStore` (o `memory-nonce-store`). En modo remoto hace fallar el arranque.                    |
| `guardian.grs1.skew-seconds`                                       | `300`         | Tolerancia de reloj de `ts`.                                                                                                                                        |
| `guardian.grs1.memory-nonce-store`                                 | `false`       | Store de nonces en memoria. Solo un nodo; emite una advertencia.                                                                                                    |

Además, `Basic` en modo local se activa solo si hay un bean `Keyring` (por `master-keys`) **y** un bean `ClientSecretRegistry` tuyo.

**Captcha y seguridad**

| Propiedad                         | Default               | Efecto                                                                                                                                                                    |
| --------------------------------- | --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `guardian.captcha.siteverify-url` | —                     | URL de `siteverify` (compatible con Turnstile).                                                                                                                           |
| `guardian.captcha.secret`         | —                     | Secreta del sitio. Sin `siteverify-url` **y** `secret`, un handler con `@RequireCaptcha` responde `503` (fallo cerrado).                                                  |
| `guardian.captcha.header`         | `x-captcha-token`     | Header con el token del widget.                                                                                                                                           |
| `guardian.captcha.mode`           | el de `guardian.mode` | `off`, `shadow` o `enforce` solo para el captcha.                                                                                                                         |
| `guardian.captcha.hostnames`      | —                     | Hostnames aceptados (exactos o `*.dominio`, sin el apex); vacío = no se exige.                                                                                            |
| `guardian.captcha.fail-mode`      | `closed`              | `open` deja pasar solo si `siteverify` no responde (red, 5xx, timeout); un token ausente o rechazado se rechaza igual. Por handler: `@RequireCaptcha(failMode = "open")`. |

Desde 1.13.0 `CaptchaSiteverifyClient` envía una `idempotency_key` nueva (UUID) en cada verificación; `verify(response, remoteIp, action, idempotencyKey)` permite fijarla (no la tomes de datos del usuario final). `CaptchaPayload.customData()` expone el `cdata` opcional de GCT-1. `check(response, remoteIp, CaptchaPolicy)` exige acción y hostnames, admite `CaptchaFailMode.OPEN` y devuelve un `CaptchaVerification` con `action`, `hostname`, `customData` (`cdata`), `provider` y `failOpen`.
| `guardian.security.public-paths` | vacío | Rutas Ant sin credencial (`/actuator/health`). |
| `guardian.security.method-security` | `true` | Habilita `@PreAuthorize`. |

### Ejemplo completo de punta a punta

`application.yml` (el del ejemplo `java-maven-boot3`; apunta a un auth-server local y todo se pisa por variable de entorno):

```yaml
# Apunta al auth-server del docker compose de guardian; todo se puede pisar por variable de entorno.
guardian:
  issuer: ${GUARDIAN_ISSUER:http://localhost:3000}
  audience: ${GUARDIAN_AUDIENCE:api://example}
  jwks:
    uri: ${GUARDIAN_JWKS_URI:http://localhost:3000/.well-known/jwks.json}
  # API key GAK-1 verificada por el auth-server (modo remoto, el default): el servicio no conoce la master key.
  # El validador es un API Client de este servicio con el scope credentials:verify (y credentials:read para el feed).
  credentials:
    verify-url: ${GUARDIAN_VERIFY_URL:http://localhost:3000/v1/credentials/verify}
    validator-client-id: ${GUARDIAN_VALIDATOR_ID}
    validator-client-secret: ${GUARDIAN_VALIDATOR_SECRET}
    feed:
      enabled: true
  api-key:
    prefix: ${GUARDIAN_API_KEY_PREFIX:gdn}
  # Tokens ligados por cnf (DPoP): store de jti en memoria, solo para un nodo.
  confirmation:
    dpop:
      memory-store: true
  security:
    public-paths: /actuator/health
server:
  port: 8081
```

Código (`Application.java`, el mismo del ejemplo; en Boot 2.7 solo cambia el import de `RequireStepUp`):

```java
package com.example.demo;

import io.github.josepanz.guardian.core.pipeline.Principal;
import io.github.josepanz.guardian.spring.boot3.RequireStepUp;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Servicio de ejemplo protegido por guardian: JWT del auth-server, API key GAK-1, scopes y step-up. */
@SpringBootApplication
public class Application {

  public static void main(String[] args) {
    SpringApplication.run(Application.class, args);
  }

  @RestController
  public static class DemoController {

    /** Requiere el scope items:read en el token. */
    @GetMapping("/items")
    @PreAuthorize("hasAuthority('SCOPE_items:read')")
    public Map<String, Object> items(Authentication auth) {
      Map<String, Object> out = new LinkedHashMap<String, Object>();
      out.put("subject", auth.getName());
      out.put("items", new String[] {"a", "b"});
      return out;
    }

    /** API key GAK-1 (header x-api-key) con el scope exports:read, verificada en el auth-server. */
    @GetMapping("/exports")
    @PreAuthorize("hasAuthority('SCOPE_exports:read')")
    public Map<String, Object> exports(Authentication auth) {
      Principal p = (Principal) auth.getPrincipal();
      Map<String, Object> out = new LinkedHashMap<String, Object>();
      out.put("client", p.clientId());
      out.put("tenant", p.tenantId());
      out.put("exports", new String[] {"daily", "monthly"});
      return out;
    }

    /** Cualquier credencial válida; muestra el principal resuelto. */
    @GetMapping("/me")
    public Map<String, Object> me(Authentication auth) {
      Principal p = (Principal) auth.getPrincipal();
      Map<String, Object> out = new LinkedHashMap<String, Object>();
      out.put("subject", p.subject());
      out.put("tenant", p.tenantId());
      out.put("scopes", p.scopes());
      out.put("permissions", p.permissions());
      return out;
    }

    /** Operación sensible: exige MFA reciente (401 RFC 9470 si el token no alcanza). */
    @GetMapping("/transfers")
    @RequireStepUp(acr = "urn:guardian:acr:2", maxAge = 300)
    @PreAuthorize("hasAuthority('PERM_transfers:create')")
    public Map<String, String> transfers() {
      return java.util.Collections.singletonMap("status", "ok");
    }
  }
}
```

Qué pasa con cada endpoint:

| Endpoint         | Credencial                                                                         | Resultado                                                                                    |
| ---------------- | ---------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| `GET /items`     | JWT con scope `items:read`                                                         | `200`; sin token, `401`; con token sin el scope, `403`.                                      |
| `GET /exports`   | API key GAK-1 (`x-api-key`) con scope `exports:read`, verificada en el auth-server | `200`; key revocada o inexistente, `401`.                                                    |
| `GET /me`        | Cualquiera válida                                                                  | `200` con el principal resuelto.                                                             |
| `GET /transfers` | JWT con permiso `transfers:create` y `acr` 2 reciente                              | Si el `acr` no alcanza o la autenticación es vieja: `401` con `WWW-Authenticate` (RFC 9470). |

Para probarlo, un token del auth-server (client credentials) y `curl`:

```bash
TOKEN=$(curl -s -u mi-cliente:$SECRETO -d grant_type=client_credentials -d scope=items:read \
  https://auth.example.com/oauth2/token | jq -r .access_token)
curl -i http://localhost:8081/items -H "Authorization: Bearer $TOKEN"
```

### Autorización

El provider convierte permisos y scopes del `Principal` en authorities de Spring: `PERM_recurso:acción` y `SCOPE_dominio:acción`.

```java
@PreAuthorize("hasAuthority('SCOPE_items:read')")          // coincidencia exacta
@PreAuthorize("hasAuthority('PERM_users:read')")
@PreAuthorize("@guardianAuthz.hasScope('items:read')")      // con comodín: items:* cubre items:read
@PreAuthorize("@guardianAuthz.hasPermission('users:read')")
```

- `@guardianAuthz.hasResourcePermission('orders:items:read')`: para los permisos del catálogo de **tu API registrada como recurso** (04b sección 22). Usa la gramática de recurso (1 a 4 segmentos, `[a-z0-9_-]`, comodín `*` solo al final y por prefijo: `orders:*` cubre `orders:items:read`), que `hasPermission` no acepta (mantiene la de dos segmentos de la administración). La **audiencia** la valida el resource server (configurá `guardian.audience` con el identificador del recurso, obligatorio con JWKS) y el claim `permissions` llega como `PERM_*`. En `guardian-core`, `Principal.hasResourcePermission(...)` y `Permissions.resourceMatches/resourceCovers` hacen lo mismo sin Spring.
- `hasAuthority` compara **exacto**: un permiso `users:*` figura como `PERM_users:*` y no cubre `PERM_users:read`. Usá `@guardianAuthz` si tus tokens llevan comodines. El comodín `recurso:*` cubre solo ese recurso; nunca otro recurso ni un comodín total.
- Los dos starters (Boot 2.7 y 3) prueban `GuardianAuthz` sin contexto de Spring (`GuardianAuthzTest`): exacto, comodín final del mismo recurso, nunca otro recurso ni un prefijo parecido, `SHADOW` que registra el rechazo simulado y `OFF`.
- `Authentication.getPrincipal()` devuelve el `io.github.josepanz.guardian.core.pipeline.Principal`; `getName()` devuelve `subject()`.
- `@RequireStepUp(acr = "urn:guardian:acr:2", maxAge = 300)` (método o clase): si el token no alcanza, `401` con `WWW-Authenticate: Bearer error="insufficient_user_authentication"` y cuerpo `{"error":"insufficient_user_authentication"}` (RFC 9470). `acr` vacío no lo exige; `maxAge` `-1` no exige antigüedad.
- `@RequireCaptcha(action = "login")`: canjea el token del header por `siteverify`. Sin token, `403` `captcha_required`; token inválido o ya canjeado, `403` `captcha_invalid`; servidor de captcha caído o captcha sin configurar, `503`. Corre **después** de la cadena de Spring Security, así que una request sin credencial válida no consume el captcha.

Respuestas de rechazo del starter:

| Situación                              | Estado                            | Cuerpo                            |
| -------------------------------------- | --------------------------------- | --------------------------------- |
| Credencial ausente, ambigua o inválida | `401`, `WWW-Authenticate: Bearer` | `{"error":"unauthorized"}`        |
| Emisor o store de nonces caído         | `503`                             | `{"error":"service_unavailable"}` |
| Cuerpo GRS-1 mayor a `max-body-bytes`  | `413`                             | —                                 |
| Autenticado pero sin la authority      | `403`                             | (el de Spring Security)           |

### Extender el pipeline

Un tipo de credencial propio se suma declarando un bean `CredentialVerifier` y un bean `CredentialExtractor`: el pipeline los registra solo. **Dos verificadores del mismo tipo hacen fallar el arranque.** Para mapear claims propios, declará tu `PrincipalResolver`.

### Tu propia `SecurityFilterChain`

Si definís un `SecurityFilterChain`, el starter no impone el suyo y tenés que enganchar el filtro y el entry point de guardian. El filtro ya está registrado como bean pero **desactivado** como filtro de servlet (para no ejecutarse dos veces):

```java
package com.example.m2m;

import io.github.josepanz.guardian.spring.boot3.GuardianAuthenticationEntryPoint;
import io.github.josepanz.guardian.spring.boot3.GuardianAuthenticationFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

/**
 * Cadena propia: si la aplicación define un {@link SecurityFilterChain}, el starter no impone la
 * suya y hay que enganchar el filtro y el entry point de guardian a mano.
 */
@Configuration(proxyBeanMethods = false)
@Profile("custom-chain")
public class CustomChainConfig {

  @Bean
  SecurityFilterChain apiChain(
      HttpSecurity http,
      GuardianAuthenticationFilter guardianFilter,
      GuardianAuthenticationEntryPoint entryPoint)
      throws Exception {
    http.csrf(c -> c.disable())
        .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .exceptionHandling(e -> e.authenticationEntryPoint(entryPoint))
        .authorizeHttpRequests(
            a ->
                a.requestMatchers("/actuator/health", "/public/**")
                    .permitAll()
                    .anyRequest()
                    .authenticated())
        .addFilterBefore(guardianFilter, UsernamePasswordAuthenticationFilter.class);
    return http.build();
  }
}
```

### Errores comunes de Spring Boot 3

| Síntoma                                                                                  | Causa                                                                                                                                                    | Solución                                                                                    |
| ---------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| La aplicación no arranca: "guardian está habilitado pero no hay ningún modo configurado" | Ni `jwks.uri`, ni `introspection.endpoint`, ni `credentials.verify-url` (modo remoto), ni modo local.                                                    | Configurá un modo, o `guardian.enabled=false` si realmente no querés protección.            |
| No arranca: "`guardian.api-key.enabled` solo aplica con `mode=local`" (o `grs1.enabled`) | Mezcla de modos.                                                                                                                                         | En modo remoto quitá `api-key.enabled` y `grs1.enabled`; el prefijo y el header sí aplican. |
| No arranca: "`feed.enabled` exige el modo remoto con `verify-url`"                       | Feed sin `verify-url`.                                                                                                                                   | Configurá `verify-url` y `validator-*`.                                                     |
| No arranca: "falta client-id o client-secret del cliente confidencial"                   | `validator-client-id` o `validator-client-secret` sin definir (variable de entorno vacía).                                                               | Cargá las dos variables.                                                                    |
| `401` con un JWT correcto                                                                | `issuer` o `audience` no coinciden con `iss` y `aud` del token; la JWKS no declara `alg`/`kid`; reloj desfasado.                                         | Comparalos con el token decodificado; ajustá `leeway-seconds` (0 a 60 recomendado).         |
| `401` con `x-api-key` y `Authorization` a la vez                                         | Dos credenciales en la request: `AMBIGUOUS_CREDENTIALS`.                                                                                                 | Mandá una sola.                                                                             |
| `401` con un token `DPoP`/`cnf`                                                          | No hay store de `jti`.                                                                                                                                   | Un bean `NonceStore` compartido, o `confirmation.dpop.memory-store=true` con un solo nodo.  |
| `403` con un permiso comodín                                                             | `hasAuthority` es exacto.                                                                                                                                | Usá `@guardianAuthz`.                                                                       |
| `503`                                                                                    | El auth-server (JWKS, `credentials/verify`, introspección) o el store de nonces no responde. Se rechaza siempre, nunca se acepta (sin _stale-if-error_). | Revisá conectividad; la caché positiva de credenciales dura como máximo 60 s.               |
| Error `INSECURE_URL`                                                                     | URL `http` que no es loopback.                                                                                                                           | Usá `https`; `allow-insecure-http` solo en desarrollo.                                      |
| `@RequireCaptcha` responde `503` `captcha_not_configured`                                | Faltan `captcha.siteverify-url` o `captcha.secret`: el starter falla cerrado y rechaza el handler anotado.                                               | Configurá las dos propiedades.                                                              |
| `@PreAuthorize` no se aplica                                                             | `guardian.security.method-security=false` o tu propia configuración.                                                                                     | Dejá el default `true`.                                                                     |
| Un endpoint público da `401`                                                             | `anyRequest().authenticated()`.                                                                                                                          | Agregalo a `guardian.security.public-paths` (patrones Ant).                                 |
| Con varios pods fallan DPoP o GRS-1                                                      | `memory-store` o `memory-nonce-store` son por nodo.                                                                                                      | Un `NonceStore` compartido (Redis `SET NX PX`).                                             |

---

## Spring Boot 2.7

### Cuándo usarlo

Tu servicio es Spring Boot **2.7** (Spring Security 5.7, `javax.servlet`) con Java 8, 11 o 17 (la matriz de CI los prueba). Es el mismo starter que el de Boot 3: las propiedades `guardian.*`, los beans, las anotaciones (`@RequireStepUp`, `@RequireCaptcha`), `guardianAuthz` y las respuestas son **idénticos**; solo cambia el paquete (`io.github.josepanz.guardian.spring.boot2`) y la API de Spring Security (el starter usa `authorizeRequests()`/`antMatchers` y `@EnableGlobalMethodSecurity(prePostEnabled = true)`).

Usa la autoconfiguración por `META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports`, que Spring Boot 2.7 soporta. Con versiones anteriores a 2.7 no se registra sola.

### Instalación

Maven, Java 8 (para Java 11 cambiá `java.version` a `11`):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>

  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>2.7.18</version>
    <relativePath/>
  </parent>

  <groupId>com.example</groupId>
  <artifactId>java-maven-boot2</artifactId>
  <version>0.0.1</version>

  <properties>
    <java.version>1.8</java.version>
    <!-- Versión lockstep de guardian: la publicada en GitHub Packages o la de publishToMavenLocal. -->
    <guardian.version>0.0.0-SNAPSHOT</guardian.version>
  </properties>

  <dependencies>
    <dependency>
      <groupId>io.github.josepanz.guardian</groupId>
      <artifactId>guardian-spring-boot2-starter</artifactId>
      <version>${guardian.version}</version>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-security</artifactId>
    </dependency>
  </dependencies>

  <build>
    <plugins>
      <plugin>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-maven-plugin</artifactId>
      </plugin>
    </plugins>
  </build>
</project>
```

Gradle (Kotlin DSL), Java 8 (para Java 11, `JavaVersion.VERSION_11`):

```kotlin
plugins {
    java
    id("org.springframework.boot") version "2.7.18"
    id("io.spring.dependency-management") version "1.1.7"
}

group = "com.example"
version = "0.0.1"

java {
    sourceCompatibility = JavaVersion.VERSION_1_8
}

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

dependencies {
    implementation("io.github.josepanz.guardian:guardian-spring-boot2-starter:1.1.0")
    implementation("org.springframework.boot:spring-boot-starter-web")
    implementation("org.springframework.boot:spring-boot-starter-security")
}
```

(En los ejemplos del repositorio la versión es `0.0.0-SNAPSHOT` y el repositorio es `mavenLocal()`.)

### Ejemplo completo

La configuración `application.yml` es la de Boot 3 (ver la sección anterior, tabla completa de propiedades). El código de `examples/java-maven-boot2` y `examples/java-gradle-boot2` es el de Boot 3 con un único cambio:

```java
import io.github.josepanz.guardian.spring.boot2.RequireStepUp;
```

y el resto de los imports (`org.springframework.security.access.prepost.PreAuthorize`, `Authentication`, etc.) idénticos. Controlador mínimo:

```java
@GetMapping("/items")
@PreAuthorize("hasAuthority('SCOPE_items:read')")
public Map<String, Object> items(Authentication auth) {
  Map<String, Object> out = new LinkedHashMap<String, Object>();
  out.put("subject", auth.getName());
  return out;
}

@GetMapping("/transfers")
@RequireStepUp(acr = "urn:guardian:acr:2", maxAge = 300)
@PreAuthorize("hasAuthority('PERM_transfers:create')")
public Map<String, String> transfers() {
  return java.util.Collections.singletonMap("status", "ok");
}
```

Compilar y correr (Java 8 u 11):

```bash
./mvnw -q package
./mvnw spring-boot:run
```

### Diferencias respecto de Boot 3

| Tema                                | Boot 2.7                                                                                                                                            | Boot 3.x                                                |
| ----------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------- |
| Paquete del starter                 | `io.github.josepanz.guardian.spring.boot2`                                                                                                          | `io.github.josepanz.guardian.spring.boot3`              |
| Servlet                             | `javax.servlet` (arrastra `guardian-servlet-javax`)                                                                                                 | `jakarta.servlet` (arrastra `guardian-servlet-jakarta`) |
| Java mínimo                         | 8                                                                                                                                                   | 17                                                      |
| Seguridad de métodos                | `@EnableGlobalMethodSecurity(prePostEnabled = true)`                                                                                                | `@EnableMethodSecurity`                                 |
| Cadena por defecto                  | `authorizeRequests()` + `antMatchers`                                                                                                               | `authorizeHttpRequests` + `requestMatchers`             |
| Si definís tu `SecurityFilterChain` | Enganchá `GuardianAuthenticationFilter` y `GuardianAuthenticationEntryPoint` con `addFilterBefore(..., UsernamePasswordAuthenticationFilter.class)` | Ídem                                                    |

### Errores comunes (propios de Boot 2.7)

- **Importar el paquete equivocado:** `spring.boot3.RequireStepUp` no existe en el starter de Boot 2.
- **Spring Boot 2.6 o anterior:** la autoconfiguración usa el archivo `AutoConfiguration.imports` (Boot 2.7+); en versiones anteriores no se carga.
- **Java 21 con Boot 2.7:** la CI no lo prueba (sin matriz). Para Java 17 o superior con soporte oficial, usá Boot 3.
- Los demás errores (modos, `INSECURE_URL`, `@RequireCaptcha` ignorado sin configuración, `NonceStore`, etc.) son los de la tabla de [Spring Boot 3](#errores-comunes-de-spring-boot-3).

---

## Servlet

### Cuándo usarlo

Cuando tu aplicación corre en un contenedor servlet **sin Spring Boot** (Tomcat o Jetty, embebidos o desplegados, o un servlet propio) o con Spring pero sin querer el starter. `GuardianFilter` ejecuta el pipeline, aplica reglas por ruta (scopes, permisos, step-up) y falla cerrado.

| Módulo                     | Paquete                                       | Contenedor                            | Java |
| -------------------------- | --------------------------------------------- | ------------------------------------- | ---- |
| `guardian-servlet-javax`   | `io.github.josepanz.guardian.servlet.javax`   | Tomcat 9, Jetty 9, Boot 2 sin starter | 8+   |
| `guardian-servlet-jakarta` | `io.github.josepanz.guardian.servlet.jakarta` | Tomcat 10+, Jetty 11+                 | 11+  |

Las dos API son **idénticas**; solo cambia el paquete y el tipo de `HttpServletRequest`. Ambos traen `guardian-core`; la API servlet la aporta tu contenedor.

### Instalación

```xml
<dependency>
  <groupId>io.github.josepanz.guardian</groupId>
  <artifactId>guardian-servlet-jakarta</artifactId>
  <version>1.1.0</version>
</dependency>
```

```kotlin
implementation("io.github.josepanz.guardian:guardian-servlet-jakarta:1.1.0")
// o guardian-servlet-javax para Tomcat 9 / Jetty 9
```

### Opciones del builder

`GuardianFilter.builder(pipeline)` devuelve un `Builder`. El filtro es inmutable una vez construido.

| Método                                                         | Default              | Efecto                                                                                                                                                                                                                                                                               |
| -------------------------------------------------------------- | -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `builder(CredentialPipeline)`                                  | obligatorio          | El pipeline (extractores, verificadores, resolver). `null` lanza `IllegalArgumentException`.                                                                                                                                                                                         |
| `publicPath(String pattern)`                                   | ninguna ruta pública | Ruta sin credencial. `"/x/**"` cubre el prefijo (y `/x` exacta); cualquier otro valor es coincidencia **exacta**. El patrón se compara sin el _context path_.                                                                                                                        |
| `require(pattern, scopes, permissions, minAcr, maxAgeSeconds)` | sin reglas           | Exige **todos** los scopes y permisos listados (con comodines), un `acr` mínimo (`urn:guardian:acr:N`, o `null`) y una antigüedad máxima de la autenticación en segundos (`Long` o `null`). **Gana la primera regla que coincide.** Una ruta sin regla solo exige credencial válida. |
| `mode(GuardianMode)`                                           | `ENFORCE`            | `OFF` (no verifica ni expone principal), `SHADOW` (verifica y registra, **nunca rechaza**) o `ENFORCE` ([modos](#modos-java)). `null` lanza.                                                                                                                                         |
| `mode(pattern, GuardianMode)`                                  | sin reglas           | Modo para las rutas que coinciden (gana la primera; sin coincidencia rige el modo por defecto). Permite pasar a `SHADOW`/`ENFORCE` de a una ruta.                                                                                                                                    |
| `allowClients(pattern, Collection<String>)`                    | sin restricción      | Solo esos clientes M2M (`clientId`) pueden llamar a las rutas que coinciden (gana la primera). Lista vacía = **nadie**; una entrada vacía o `null` lanza. `ENFORCE`: 403 `forbidden`; `SHADOW`: registra y deja pasar.                                                               |
| `eventLog(GuardianEventLog)`                                   | `java.util.logging`  | Destino de los eventos de `SHADOW` (una línea JSON, sin secretos).                                                                                                                                                                                                                   |
| `maxBodyBytes(int)`                                            | `1048576`            | Tope del cuerpo que se lee para GRS-1; si se excede, `413`.                                                                                                                                                                                                                          |
| `clock(Clock)`                                                 | `Clock.systemUTC()`  | Reloj (tests).                                                                                                                                                                                                                                                                       |
| `build()`                                                      | —                    | Construye el filtro.                                                                                                                                                                                                                                                                 |

Respuestas del filtro (cuerpo JSON `{"error":"..."}`, siempre con `Cache-Control: no-store`):

| Situación                            | Estado | `error`                            | Header                                     |
| ------------------------------------ | ------ | ---------------------------------- | ------------------------------------------ |
| Sin credencial, ambigua o inválida   | `401`  | `unauthorized`                     | `WWW-Authenticate: Bearer`                 |
| Faltan scopes o permisos de la regla | `403`  | `forbidden`                        | —                                          |
| Step-up insuficiente                 | `401`  | `insufficient_user_authentication` | `WWW-Authenticate` con el desafío RFC 9470 |
| Emisor o store de nonces caído       | `503`  | `service_unavailable`              | —                                          |
| Cuerpo GRS-1 demasiado grande        | `413`  | `payload_too_large`                | —                                          |
| Error inesperado                     | `500`  | `server_error`                     | —                                          |

Con éxito, el filtro:

- fija los atributos de request `GuardianAttributes.PRINCIPAL` (`io.github.josepanz.guardian.principal`), `SCOPES` y `PERMISSIONS`; `GuardianAttributes.principal(request)` devuelve el `Principal` (o `null` en una ruta pública);
- envuelve la request: `getUserPrincipal().getName()` devuelve el `subject` e `isUserInRole(x)` responde `true` si `x` es un scope o permiso concedido.

Si la request firmada con GRS-1 trae cuerpo, el filtro lo lee (hasta `maxBodyBytes`) y lo entrega de nuevo a tu servlet con un `CachedBodyRequest`: tu código puede seguir leyendo `getInputStream()`.

### Ejemplo completo: Jetty 9, Java 8, `javax`

`examples/java-plain-java8` (`ServerMain.java`). Dependencias del ejemplo: `guardian-servlet-javax`, `guardian-client`, `jetty-servlet` 9.4.56 y `javax.servlet-api` 4.0.1 (`compileOnly`).

```java
package com.example.plain;

import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.jwks.RemoteJwkSource;
import io.github.josepanz.guardian.core.pipeline.BearerCredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import io.github.josepanz.guardian.core.pipeline.CredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.DefaultPrincipalResolver;
import io.github.josepanz.guardian.core.pipeline.Extractors;
import io.github.josepanz.guardian.core.pipeline.Principal;
import io.github.josepanz.guardian.servlet.javax.GuardianAttributes;
import io.github.josepanz.guardian.servlet.javax.GuardianFilter;
import java.io.IOException;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import javax.servlet.DispatcherType;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.servlet.FilterHolder;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;

/** Java 8 plano: Jetty embebido con el GuardianFilter de servlet javax, sin Spring. */
public final class ServerMain {

  public static void main(String[] args) throws Exception {
    String issuer = env("GUARDIAN_ISSUER", "http://localhost:3000");
    String audience = env("GUARDIAN_AUDIENCE", "api://example");
    String jwksUri = env("GUARDIAN_JWKS_URI", "http://localhost:3000/.well-known/jwks.json");

    RemoteJwkSource jwks =
        new RemoteJwkSource(
            new UrlConnectionTransport(5000, 5000, 1 << 20, false),
            URI.create(jwksUri),
            Duration.ofMinutes(5),
            Duration.ofSeconds(30),
            Clock.systemUTC());
    CredentialPipeline pipeline =
        new CredentialPipeline(
            Arrays.asList(Extractors.bearer()),
            Arrays.<CredentialVerifier>asList(new BearerCredentialVerifier(jwks, issuer, audience, 0, null)),
            new DefaultPrincipalResolver());

    GuardianFilter filter =
        GuardianFilter.builder(pipeline)
            .publicPath("/health")
            .require("/items/**", Arrays.asList("items:read"), Collections.<String>emptyList(), null, null)
            .build();

    ServletContextHandler ctx = new ServletContextHandler();
    ctx.addFilter(new FilterHolder(filter), "/*", EnumSet.of(DispatcherType.REQUEST));
    ctx.addServlet(new ServletHolder(new ItemsServlet()), "/*");

    Server server = new Server(8082);
    server.setHandler(ctx);
    server.start();
    System.out.println("Escuchando en http://localhost:8082 (GET /items con Bearer)");
    server.join();
  }

  static final class ItemsServlet extends HttpServlet {
    private static final long serialVersionUID = 1L;

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
      Principal p = GuardianAttributes.principal(req);
      res.setContentType("application/json");
      res.getWriter().print("{\"subject\":\"" + (p == null ? "anonymous" : p.subject()) + "\"}");
    }
  }

  private static String env(String name, String fallback) {
    String v = System.getenv(name);
    return v == null || v.isEmpty() ? fallback : v;
  }

  private ServerMain() {}
}
```

### Ejemplo completo: Jetty 11, Java 11+, `jakarta`

`examples/java-plain-jakarta`. Además de la regla por scope, muestra una regla de step-up en `/transfers/**`.

`build.gradle.kts`:

```kotlin
plugins {
    application
}

group = "com.example"
version = "0.0.1"

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
}

repositories {
    // Los artefactos de guardian salen de `./gradlew publishToMavenLocal` (o de GitHub Packages, ver docs/install-java.md).
    mavenLocal()
    mavenCentral()
}

dependencies {
    implementation("io.github.josepanz.guardian:guardian-servlet-jakarta:0.0.0-SNAPSHOT")
    implementation("org.eclipse.jetty:jetty-servlet:11.0.24")
    compileOnly("jakarta.servlet:jakarta.servlet-api:5.0.0")
}

application {
    mainClass.set("com.example.plain.JakartaServerMain")
}
```

`JakartaServerMain.java`:

```java
package com.example.plain;

import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.jwks.RemoteJwkSource;
import io.github.josepanz.guardian.core.pipeline.BearerCredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import io.github.josepanz.guardian.core.pipeline.CredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.DefaultPrincipalResolver;
import io.github.josepanz.guardian.core.pipeline.Extractors;
import io.github.josepanz.guardian.core.pipeline.Principal;
import io.github.josepanz.guardian.servlet.jakarta.GuardianAttributes;
import io.github.josepanz.guardian.servlet.jakarta.GuardianFilter;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.servlet.FilterHolder;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;

/** Java 11+: Jetty 11 embebido con el GuardianFilter de servlet jakarta, sin Spring. */
public final class JakartaServerMain {

  public static void main(String[] args) throws Exception {
    String issuer = env("GUARDIAN_ISSUER", "http://localhost:3000");
    String audience = env("GUARDIAN_AUDIENCE", "api://example");
    String jwksUri = env("GUARDIAN_JWKS_URI", "http://localhost:3000/.well-known/jwks.json");

    // allowInsecureHttp=true solo porque la JWKS por defecto es http://localhost: en producción, https.
    RemoteJwkSource jwks =
        new RemoteJwkSource(
            new UrlConnectionTransport(5000, 5000, 1 << 20, true),
            URI.create(jwksUri),
            Duration.ofMinutes(5),
            Duration.ofSeconds(30),
            Clock.systemUTC());
    CredentialPipeline pipeline =
        new CredentialPipeline(
            Arrays.asList(Extractors.bearer()),
            Arrays.<CredentialVerifier>asList(
                new BearerCredentialVerifier(jwks, issuer, audience, 0, null)),
            new DefaultPrincipalResolver());

    GuardianFilter filter =
        GuardianFilter.builder(pipeline)
            .publicPath("/health")
            .require(
                "/items/**",
                Arrays.asList("items:read"),
                Collections.<String>emptyList(),
                null,
                null)
            .require(
                "/transfers/**",
                Collections.<String>emptyList(),
                Arrays.asList("transfers:create"),
                "urn:guardian:acr:2", // step-up: exige MFA
                300L) // autenticación de menos de 5 minutos
            .build();

    ServletContextHandler ctx = new ServletContextHandler();
    ctx.addFilter(new FilterHolder(filter), "/*", EnumSet.of(DispatcherType.REQUEST));
    ctx.addServlet(new ServletHolder(new WhoAmIServlet()), "/*");

    Server server = new Server(8084);
    server.setHandler(ctx);
    server.start();
    System.out.println("Escuchando en http://localhost:8084 (GET /items con Bearer)");
    server.join();
  }

  static final class WhoAmIServlet extends HttpServlet {
    private static final long serialVersionUID = 1L;

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
      Principal p = GuardianAttributes.principal(req);
      res.setContentType("application/json");
      res.getWriter().print("{\"subject\":\"" + (p == null ? "anonymous" : p.subject()) + "\"}");
    }
  }

  private static String env(String name, String fallback) {
    String v = System.getenv(name);
    return v == null || v.isEmpty() ? fallback : v;
  }

  private JakartaServerMain() {}
}
```

### Registrar el filtro en Tomcat u otro contenedor

`GuardianFilter` no tiene constructor público sin argumentos, así que **no se puede declarar con `<filter-class>` en el `web.xml`**. Registralo por código con un `ServletContextListener`:

```java
package com.example.plain;

import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.jwks.RemoteJwkSource;
import io.github.josepanz.guardian.core.pipeline.BearerCredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import io.github.josepanz.guardian.core.pipeline.CredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.DefaultPrincipalResolver;
import io.github.josepanz.guardian.core.pipeline.Extractors;
import io.github.josepanz.guardian.servlet.jakarta.GuardianFilter;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletContextEvent;
import jakarta.servlet.ServletContextListener;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;

/**
 * Registro en un Tomcat 10+ (o cualquier contenedor) sin Jetty embebido: el GuardianFilter se arma
 * con el builder y se agrega por código. {@code <filter-class>} en el web.xml no sirve porque el
 * contenedor necesita un constructor público sin argumentos y el filtro se crea con {@code
 * GuardianFilter.builder(...)}. Declaralo con {@code <listener>} en el web.xml o con {@code
 * @WebListener}.
 */
public final class GuardianContextListener implements ServletContextListener {

  @Override
  public void contextInitialized(ServletContextEvent event) {
    ServletContext ctx = event.getServletContext();
    RemoteJwkSource jwks =
        new RemoteJwkSource(
            new UrlConnectionTransport(5000, 5000, 1 << 20, false),
            URI.create(System.getenv("GUARDIAN_JWKS_URI")),
            Duration.ofMinutes(5),
            Duration.ofSeconds(30),
            Clock.systemUTC());
    CredentialPipeline pipeline =
        new CredentialPipeline(
            Arrays.asList(Extractors.bearer()),
            Arrays.<CredentialVerifier>asList(
                new BearerCredentialVerifier(
                    jwks, System.getenv("GUARDIAN_ISSUER"), System.getenv("GUARDIAN_AUDIENCE"), 0, null)),
            new DefaultPrincipalResolver());
    GuardianFilter filter =
        GuardianFilter.builder(pipeline)
            .publicPath("/health")
            .require("/items/**", Arrays.asList("items:read"), Collections.<String>emptyList(), null, null)
            .build();
    ctx.addFilter("guardian", filter)
        .addMappingForUrlPatterns(EnumSet.of(DispatcherType.REQUEST), false, "/*");
  }
}
```

El listener se declara en el `web.xml` con `<listener><listener-class>...</listener-class></listener>` o con `@WebListener`. En Spring Boot sin starter se usa un `FilterRegistrationBean<GuardianFilter>`.

### Errores comunes del filtro servlet

| Síntoma                                                                       | Causa                                                                                                                    | Solución                                                                    |
| ----------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------- |
| `NoClassDefFoundError: javax/servlet/...` (o `jakarta/...`)                   | Módulo servlet que no corresponde al contenedor.                                                                         | Tomcat 9 y anteriores: `javax`; Tomcat 10+: `jakarta`.                      |
| Todo da `401`, incluso `/health`                                              | No declaraste `publicPath("/health")`.                                                                                   | Fallo cerrado: toda ruta no pública exige credencial.                       |
| La regla no se aplica                                                         | El patrón no coincide (los patrones exactos no son prefijos) o otra regla anterior ya coincidió.                         | Usá `"/items/**"` para el prefijo; poné las reglas más específicas primero. |
| Con la aplicación desplegada bajo `/app`, la regla de `/items/**` no coincide | El patrón se compara contra la ruta **sin** el _context path_.                                                           | Escribí el patrón sin `/app`.                                               |
| Un scope comodín `items:*` no alcanza                                         | `Permissions` solo cubre el mismo recurso (`items:*` cubre `items:read`, no `orders:read`) y nunca hay un comodín total. | Pedí al emisor el scope del recurso correcto.                               |
| `500 server_error`                                                            | Excepción inesperada (no de credencial) en el pipeline o un verificador propio.                                          | Mirá el log (`SEVERE`, solo la clase de la excepción).                      |
| `GuardianFilter solo soporta HTTP`                                            | Registraste el filtro en un contenedor no HTTP.                                                                          | Solo request/response HTTP.                                                 |

---

<a id="modos-java"></a>

## Modos `off`, `shadow` y `enforce` y clientes permitidos por ruta

Sirven para migrar un servicio **sin cortar el tráfico** y para limitar qué clientes M2M pueden llamar a cada ruta. Sin configurar nada, todo se comporta exactamente como antes (`enforce`, sin restricción de clientes).

| Modo (`GuardianMode`) | Verifica | Rechaza   | Expone el principal                                                  | Registra                  |
| --------------------- | -------- | --------- | -------------------------------------------------------------------- | ------------------------- |
| `ENFORCE` (default)   | sí       | sí        | sí                                                                   | no                        |
| `SHADOW`              | sí       | **nunca** | sí si la verificación pasó; si falló, la request sigue sin principal | sí, un evento por request |
| `OFF`                 | no       | no        | no                                                                   | no                        |

Mismos nombres y semántica que las reglas de email (`EmailRulesMode`) y que las librerías Node ([9.6.2](09-librerias-node.md#962-modos-off-shadow-y-enforce-y-clientes-permitidos)). El evento de `SHADOW` es una línea JSON con `check` (`access`, `allowed-clients` o `captcha`), `result` (`allow` o `deny`), `reason` (código estable como `NO_CREDENTIALS`, `INVALID_CREDENTIAL`, `FORBIDDEN`, `STEP_UP_REQUIRED`, `CLIENT_NOT_ALLOWED`, `CAPTCHA_INVALID`), `status` (el HTTP que habría devuelto `ENFORCE`), `route` (`METHOD /ruta`, sin query ni ids de consulta) y, si se conocen, `credentialType` y `clientId`. **Nunca** lleva tokens, secretos ni el cuerpo. Sale por `java.util.logging` (logger `io.github.josepanz.guardian.shadow`: `WARNING` si habría rechazado, `INFO` si habría pasado) o por tu propio `GuardianEventLog` (por ejemplo, para incrementar un contador de Micrometer: el core no trae métricas propias).

### Clientes permitidos: qué cuenta como "cliente M2M"

Solo pasa una identidad de máquina: `sub == client_id` (API key, Basic, GRS-1 o token `client_credentials`). El `clientId` debe estar en la lista. **Fallo cerrado:** lista vacía = nadie; un usuario (aunque su token traiga `client_id` de la aplicación) no pasa; sin principal no pasa; una lista mal armada (entrada vacía o `null`) rechaza en vez de degradar a "cualquiera". En `ENFORCE` responde `403 {"error":"forbidden"}` sin decir por qué.

### Spring Boot 2 y 3

```yaml
guardian:
  mode: shadow # off | shadow | enforce (default enforce)
  captcha:
    mode: enforce # opcional: el captcha ya está validado, el resto sigue en shadow
  security:
    public-paths: /actuator/health
```

```java
import io.github.josepanz.guardian.spring.boot3.GuardianAllowedClients; // boot2: ...spring.boot2...
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@GuardianAllowedClients({"svc-reportes", "svc-facturacion"}) // por defecto para toda la clase
class ReportesController {

  @GetMapping("/reportes")
  @PreAuthorize("@guardianAuthz.hasScope('reports:read')")
  String reportes() { return "ok"; } // svc-reportes y svc-facturacion

  @GetMapping("/reportes/internos")
  @GuardianAllowedClients("svc-reportes") // el del método REEMPLAZA al de la clase
  @PreAuthorize("@guardianAuthz.hasScope('reports:read')")
  String internos() { return "ok"; } // solo svc-reportes

  @GetMapping("/reportes/cerrado")
  @GuardianAllowedClients({}) // vacío = nadie (útil para cerrar una ruta sin borrarla)
  String cerrado() { return "nunca"; }
}
```

Qué hace cada pieza con el modo (`guardian.mode`):

- **`GuardianAuthenticationFilter`**: en `SHADOW` registra el rechazo y deja pasar sin principal; en `OFF` ni verifica. La cadena `SecurityFilterChain` por defecto del starter solo exige `authenticated()` en `ENFORCE`; con otro modo hace `permitAll()`. **Si definís tu propia cadena**, aplicá lo mismo (`props.resolveMode() == GuardianMode.ENFORCE`) o tu regla `authenticated()` rechazará igual.
- **`@guardianAuthz.hasScope/hasPermission`**: en `SHADOW` registran (ruta `method-security`) y devuelven `true`; en `OFF` devuelven `true`.
- **`@RequireStepUp`** y **`@RequireCaptcha`**: `SHADOW` registra y deja pasar; `OFF` no comprueba. El captcha puede tener modo propio (`guardian.captcha.mode`).
- **`@GuardianAllowedClients`**: método > clase; `SHADOW` registra y deja pasar; `OFF` no comprueba.
- **Reglas de email**: heredan `guardian.mode` salvo que fijes `guardian.email-rules.mode`.

Para recibir los eventos en tu propio destino, declará un bean `GuardianEventLog` (el starter usa `java.util.logging` si no hay):

```java
@Bean
GuardianEventLog guardianEventLog(MeterRegistry meters) {
  return e -> meters.counter("guardian.shadow", "check", e.check().label(),
      "result", e.denied() ? "deny" : "allow", "reason", String.valueOf(e.reason())).increment();
}
```

Límites que conviene conocer: las expresiones **nativas** de Spring Security (`hasAuthority`, `hasRole`, `isAuthenticated()`) no pasan por guardian y **siguen aplicándose** en `SHADOW`/`OFF`; para observarlas sin bloquear usá `@guardianAuthz`. Con `OFF`/`SHADOW` un `@PreAuthorize("isAuthenticated()")` rechaza a la request anónima. No hay modo por ruta en Spring (el filtro corre antes de resolver el handler): para eso usá el filtro servlet.

### Filtro servlet (`javax` y `jakarta`)

El filtro admite modo **por patrón de ruta** y clientes permitidos por patrón (gana la primera regla que coincide):

```java
import io.github.josepanz.guardian.core.mode.GuardianEvent;
import io.github.josepanz.guardian.core.mode.GuardianMode;
import io.github.josepanz.guardian.servlet.jakarta.GuardianFilter; // javax: ...servlet.javax...
import java.util.Arrays;
import java.util.Collections;

GuardianFilter filter =
    GuardianFilter.builder(pipeline)
        .publicPath("/health")
        .mode(GuardianMode.ENFORCE)                       // por defecto de todo el filtro
        .mode("/legacy/**", GuardianMode.SHADOW)          // esta zona: observar sin bloquear
        .mode("/interno/ping", GuardianMode.OFF)          // esta ruta: sin verificación
        .allowClients("/reportes/internos", Arrays.asList("svc-reportes")) // la específica, primero
        .allowClients("/reportes/**", Arrays.asList("svc-reportes", "svc-facturacion"))
        .allowClients("/cerrado", Collections.<String>emptyList())          // nadie
        .eventLog(e -> System.out.println(e.toJson()))    // por defecto: java.util.logging
        .build();
```

Como gana la primera regla que coincide, escribí **las más específicas primero** (en el ejemplo, `/reportes/internos` va antes que `/reportes/**`; al revés, la general taparía a la específica). En `SHADOW` los errores de tu aplicación (aguas abajo del filtro) se propagan igual que siempre: el filtro solo deja de rechazar.

### Migración progresiva

`OFF` → `SHADOW` → `ENFORCE`, con criterios de salida en cada paso: ver [10.7](10-modos-de-integracion.md#107-migración-progresiva-off--shadow--enforce).

---

## Cliente Java

### Cuándo usarlo

Tu servicio **llama** a otro servicio protegido por guardian (o al propio auth-server) y tiene que presentar una credencial: API key, Basic, Bearer fijo, token de client credentials renovado automáticamente o request firmado GRS-1. Funciona con cualquier framework. `guardian-client` usa `HttpURLConnection` (Java 8+) y trae `guardian-core`. **OkHttp no es una dependencia transitiva**: si querés `GuardianOkHttpInterceptor`, agregalo vos (el interceptor se compila contra OkHttp 3.14.9, Java puro).

### Instalación

```xml
<dependency>
  <groupId>io.github.josepanz.guardian</groupId>
  <artifactId>guardian-client</artifactId>
  <version>1.1.0</version>
</dependency>
```

```kotlin
implementation("io.github.josepanz.guardian:guardian-client:1.1.0")
```

### Estrategias de autenticación (`AuthStrategy`)

Cada estrategia decora la request saliente (`OutboundRequest`, con headers sin distinguir mayúsculas).

| Estrategia              | Constructor                                                                                                        | Qué agrega                                                                                                                                                                                                                                                                                     | Renovable       |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------- |
| `NoAuth`                | `new NoAuth()`                                                                                                     | Nada (endpoints públicos).                                                                                                                                                                                                                                                                     | No              |
| `ApiKeyAuth`            | `(byte[] key)` o `(String header, byte[] key)`                                                                     | La key GAK-1 en un header (default `x-api-key`).                                                                                                                                                                                                                                               | No              |
| `BasicAuth`             | `(String clientId, byte[] secret)`                                                                                 | `Authorization: Basic base64(client_id:secreto)` con el secreto `gcs1_...`.                                                                                                                                                                                                                    | No              |
| `BearerAuth`            | `(Supplier<String> token)`                                                                                         | `Authorization: Bearer <token>`; el proveedor se invoca en cada request.                                                                                                                                                                                                                       | No              |
| `ClientCredentialsAuth` | `(HttpTransport, URI tokenEndpoint, String clientId, byte[] secret, String scope, Clock, long refreshSkewSeconds)` | Pide un token en `/oauth2/token` (grant `client_credentials`, `client_secret_basic`), lo cachea y lo renueva `refreshSkewSeconds` antes de vencer (a lo sumo la mitad de su vida). Renovación **single-flight**: con muchos hilos y el token vencido, una sola llamada. Un fallo no se cachea. | Sí              |
| `Grs1Auth`              | `(String kid, Grs1Key key, String... extraSignedHeaders)` o `(kid, key, Clock, extraSignedHeaders)`                | `Authorization: GRS1-<esquema> kid=...,ts=...,nonce=...,headers=...,sig=...`. Firma `host` más los headers extra que indiques (en minúscula) y el hash del cuerpo.                                                                                                                             | Sí              |
| `CompositeAuth`         | `(AuthStrategy... parts)`                                                                                          | Aplica varias en orden. Las que firman (GRS-1) van **al final**, para que la firma cubra los headers agregados antes.                                                                                                                                                                          | Si alguna lo es |

La interfaz también define `invalidate()` (descarta lo cacheado), `refreshable()` y `needsBody()` (true para GRS-1: el cuerpo entra en la firma).

### Clientes HTTP

| Clase                                                                    | Uso                                                                                                                                                                                                                         |
| ------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GuardianHttpClient(HttpTransport, AuthStrategy)` o `(AuthStrategy)`     | `get(URI)` y `send(method, uri, headers, body)`. Aplica la estrategia a cada request y, ante un `401` con estrategia renovable, **invalida y reintenta una vez**. Devuelve `HttpReply` (`status()`, `headers()`, `body()`). |
| `GuardianOkHttpInterceptor(AuthStrategy)`                                | Interceptor de OkHttp. Lee el cuerpo solo si la estrategia lo necesita (GRS-1) y reintenta una vez ante `401` con estrategia renovable.                                                                                     |
| `UrlConnectionTransport(connectMs, readMs, maxBytes, allowInsecureHttp)` | Transporte base: sin redirecciones; rechaza `http` fuera de loopback salvo `allowInsecureHttp=true` (solo desarrollo).                                                                                                      |

### Ejemplo completo: client credentials

`ClientMain.java` de `examples/java-plain-java8` (Java 8, sin Spring; lee el secreto del entorno):

```java
package com.example.plain;

import io.github.josepanz.guardian.client.ClientCredentialsAuth;
import io.github.josepanz.guardian.client.GuardianHttpClient;
import io.github.josepanz.guardian.core.http.HttpReply;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;

/**
 * Java 8 plano: cliente que obtiene un token con client_credentials (caché y refresh automáticos) y
 * llama al servidor de ServerMain. El secreto sale del entorno, nunca del código.
 */
public final class ClientMain {

  public static void main(String[] args) {
    String secret = System.getenv("GUARDIAN_CLIENT_SECRET");
    if (secret == null) {
      System.err.println("Definí GUARDIAN_CLIENT_SECRET (y opcionalmente GUARDIAN_CLIENT_ID)");
      System.exit(2);
    }
    UrlConnectionTransport http = new UrlConnectionTransport(5000, 5000, 1 << 20, false);
    ClientCredentialsAuth auth =
        new ClientCredentialsAuth(
            http,
            URI.create(env("GUARDIAN_TOKEN_URL", "http://localhost:3000/oauth2/token")),
            env("GUARDIAN_CLIENT_ID", "example-client"),
            secret.getBytes(StandardCharsets.UTF_8),
            "items:read",
            Clock.systemUTC(),
            30);
    HttpReply r = new GuardianHttpClient(http, auth).get(URI.create(env("TARGET_URL", "http://localhost:8082/items")));
    System.out.println("HTTP " + r.status() + " " + new String(r.body(), StandardCharsets.UTF_8));
  }

  private static String env(String name, String fallback) {
    String v = System.getenv(name);
    return v == null || v.isEmpty() ? fallback : v;
  }

  private ClientMain() {}
}
```

Con OkHttp (`OkHttpClientMain.java`):

```java
package com.example.plain;

import io.github.josepanz.guardian.client.ClientCredentialsAuth;
import io.github.josepanz.guardian.client.GuardianOkHttpInterceptor;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

/**
 * Si tu aplicación ya usa OkHttp: el interceptor aplica la estrategia a cada request y, ante un 401
 * con estrategia renovable, invalida y reintenta una vez.
 */
public final class OkHttpClientMain {

  public static void main(String[] args) throws IOException {
    ClientCredentialsAuth auth =
        new ClientCredentialsAuth(
            new UrlConnectionTransport(5000, 5000, 1 << 20, false),
            URI.create("https://auth.example.com/oauth2/token"),
            "billing",
            System.getenv("GUARDIAN_CLIENT_SECRET").getBytes(StandardCharsets.UTF_8),
            "items:read",
            Clock.systemUTC(),
            30);
    OkHttpClient http = new OkHttpClient.Builder().addInterceptor(new GuardianOkHttpInterceptor(auth)).build();
    try (Response r = http.newCall(new Request.Builder().url("https://api.example.com/items").build()).execute()) {
      System.out.println("HTTP " + r.code());
    }
  }

  private OkHttpClientMain() {}
}
```

```mermaid
sequenceDiagram
    autonumber
    participant App as Tu servicio
    participant G as GuardianHttpClient
    participant CC as ClientCredentialsAuth
    participant A as auth-server (/oauth2/token)
    participant T as Servicio destino

    App->>G: get(https://api.example.com/items)
    G->>CC: apply(request)
    alt token vigente en caché
        CC-->>G: Authorization: Bearer (cacheado)
    else vencido o por vencer
        CC->>A: POST grant_type=client_credentials<br/>Basic client_id:secreto
        A-->>CC: access_token, expires_in
        CC-->>G: Authorization: Bearer (nuevo)
    end
    G->>T: GET /items
    alt 401 y estrategia renovable
        T-->>G: 401
        G->>CC: invalidate()
        G->>CC: apply() (pide token nuevo)
        G->>T: GET /items (reintento único)
    end
    T-->>G: 200
    G-->>App: HttpReply
```

### Errores comunes del cliente

| Síntoma                                   | Causa                                                                                                                                                                | Solución                                                                                                             |
| ----------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `GuardianException: TOKEN_REQUEST_FAILED` | El endpoint de token no devolvió `200` con `access_token`, `token_type: bearer` y `expires_in` numérico.                                                             | Revisá `tokenEndpoint`, cliente, secreto y scopes. El detalle (`HTTP 401`, `respuesta inválida`) sale en el mensaje. |
| `INSECURE_URL`                            | `http` hacia un host que no es loopback.                                                                                                                             | `https`; el cuarto argumento de `UrlConnectionTransport` solo en desarrollo.                                         |
| `401` con GRS-1 firmado                   | El `host` firmado no es el que envía el cliente HTTP: **no escribas el puerto por defecto (80/443) en la URL**. Reloj desfasado (`TS_OUT_OF_SKEW`) o nonce repetido. | URL sin el puerto por defecto; reloj sincronizado (NTP); `Grs1Auth` firma otra vez en cada reintento.                |
| La firma GRS-1 no cubre `content-type`    | Solo se firman `host` y los headers que pasás.                                                                                                                       | `new Grs1Auth(kid, key, "content-type")` y mandá siempre ese header.                                                 |
| Con OkHttp, la firma no coincide          | OkHttp agrega `Content-Type` después de los interceptores de aplicación; el interceptor lo anticipa si el cuerpo lo declara.                                         | Usá el interceptor de aplicación (`addInterceptor`), no el de red.                                                   |
| Secretos en logs                          | —                                                                                                                                                                    | `toString()` de las estrategias enmascara las credenciales; no loguees los `byte[]`.                                 |
| Secreto como `String` en el código        | —                                                                                                                                                                    | Leelo del entorno o de un gestor y pasalo como `byte[]`.                                                             |

---

<a id="m2m-java"></a>

## Reglas de email en Java

`EmailRulesClient` (en `guardian-core`, paquete `io.github.josepanz.guardian.core.emailrules`) consulta [`POST /v1/email-rules/evaluate`](04a-api-publica.md#post-v1email-rulesevaluate) para decidir si un email puede, por ejemplo, registrarse en tu sistema. El API Client necesita el scope `email-rules:evaluate`. Java 8+, sin dependencias nuevas; es seguro entre hilos.

| Comportamiento | Detalle                                                                                                                                                                                           |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Modo           | `OFF` (no consulta, permite), `SHADOW` (consulta y registra, **nunca bloquea**, ni siquiera por una falla del servicio) o `ENFORCE` (aplica la decisión). Default `ENFORCE`.                      |
| Fail mode      | Si el servicio no responde y no hay caché: `CLOSED` (default, bloquea) u `OPEN` (permite).                                                                                                        |
| Caché          | LRU por (ruleset, email): un allow se cachea hasta 300 s y un deny hasta 60 s (el `cacheTtl` del servidor puede acortarlo). Una `version` nueva del ruleset descarta lo cacheado con la anterior. |
| Stale-if-error | Si el servicio falla, una entrada vencida se sirve hasta 3600 s después (`staleSeconds`; `0` lo desactiva).                                                                                       |
| Single-flight  | Consultas simultáneas por el mismo (ruleset, email) comparten una sola llamada.                                                                                                                   |
| Timeout        | 2000 ms por consulta (`timeoutMillis`); vencido cuenta como falla.                                                                                                                                |
| Errores        | `assertAllowed` lanza `EmailNotAllowedException` (`status()` 422) **genérica**: sin regla ni motivo. El email nunca se escribe en los logs.                                                       |

### Spring Boot 2 y 3: propiedades `guardian.email-rules.*`

Los dos starters registran el bean `EmailRulesClient` solo si está `guardian.email-rules.base-url`, de forma independiente del pipeline de credenciales (sirve también a un servicio que no verifica nada con guardian y por eso puede llevar `guardian.enabled=false`). Fallo cerrado: sin `client-id` o `client-secret`, o con un `mode` o `fail-mode` inválido, el arranque falla.

| Propiedad                                | Default                           | Efecto                                                                |
| ---------------------------------------- | --------------------------------- | --------------------------------------------------------------------- |
| `guardian.email-rules.base-url`          | —                                 | URL base de guardian (https). Activa el bean.                         |
| `guardian.email-rules.client-id`         | —                                 | API Client (Basic) con el scope `email-rules:evaluate`.               |
| `guardian.email-rules.client-secret`     | —                                 | Su secreto (variable de entorno o gestor de secretos, nunca el repo). |
| `guardian.email-rules.mode`              | el de `guardian.mode` (`enforce`) | `off`, `shadow` o `enforce`. Si no lo fijás, hereda `guardian.mode`.  |
| `guardian.email-rules.fail-mode`         | `closed`                          | `closed` o `open`.                                                    |
| `guardian.email-rules.allow-ttl-seconds` | `300`                             | TTL máximo de un allow en caché.                                      |
| `guardian.email-rules.deny-ttl-seconds`  | `60`                              | TTL máximo de un deny en caché.                                       |
| `guardian.email-rules.stale-seconds`     | `3600`                            | Cuánto después de vencer se sirve una entrada si el servicio falla.   |
| `guardian.email-rules.max-entries`       | `10000`                           | Tope de la caché.                                                     |
| `guardian.email-rules.timeout-ms`        | `2000`                            | Timeout de conexión, lectura y total de cada consulta.                |

```yaml
guardian:
  enabled: false # este servicio no verifica credenciales con guardian, solo valida emails
  email-rules:
    base-url: https://auth.example.com
    client-id: svc-altas
    client-secret: ${GUARDIAN_EMAIL_RULES_SECRET}
    mode: shadow # primero observá; pasá a enforce cuando las decisiones te cierren
    fail-mode: closed
```

```java
import io.github.josepanz.guardian.core.emailrules.EmailNotAllowedException;
import io.github.josepanz.guardian.core.emailrules.EmailRulesClient;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
class AltaController {

  private final EmailRulesClient emailRules;
  private final UsuarioService usuarios; // tu servicio

  AltaController(EmailRulesClient emailRules, UsuarioService usuarios) {
    this.emailRules = emailRules;
    this.usuarios = usuarios;
  }

  record Alta(String email, String nombre) {} // Java 17; en Java 8 usá una clase

  @PostMapping("/usuarios")
  @ResponseStatus(HttpStatus.CREATED)
  void alta(@RequestBody Alta body) {
    emailRules.assertAllowed("alta-usuarios", body.email()); // 422 si no está permitido
    usuarios.crear(body.email(), body.nombre());
  }

  @ExceptionHandler(EmailNotAllowedException.class)
  @ResponseStatus(HttpStatus.UNPROCESSABLE_ENTITY)
  java.util.Map<String, String> noPermitido() {
    return java.util.Collections.singletonMap("error", "email_not_allowed"); // genérico
  }
}
```

### Sin Spring

```java
import io.github.josepanz.guardian.core.emailrules.*;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import java.net.URI;
import java.util.Base64;

EmailRulesClient emailRules =
    EmailRulesClient.builder(
            new UrlConnectionTransport(),
            URI.create("https://auth.example.com/v1/email-rules/evaluate"),
            () -> "Basic " + Base64.getEncoder().encodeToString(
                (System.getenv("GUARDIAN_CLIENT_ID") + ":" + System.getenv("GUARDIAN_CLIENT_SECRET"))
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8)))
        .mode(EmailRulesMode.ENFORCE)
        .failMode(EmailRulesFailMode.CLOSED)
        .build();

EmailRulesDecision d = emailRules.evaluate("alta-usuarios", "ana@example.com");
if (!d.allowed()) {
  // rechazá el alta con un mensaje genérico (no muestres d.ruleId() ni d.reason())
}
```

`EmailRulesDecision` expone además, **opcionales** (`null` si el servidor es anterior o no hubo respuesta), `matchedBy()` (`alias-policy`, `rule`, `default`, `malformed` o `ruleset-suspended`) y `canonicalEmail()` (el email sin `+etiqueta`; es un dato personal, no lo registres). `reason()` puede ser ahora también `alias-not-allowed` (el ruleset tiene la política de alias en `deny` y el email lleva `+etiqueta`); el `toString()` y el log de `SHADOW` incluyen `matchedBy` pero nunca el email. Ver [4a](04a-api-publica.md#post-v1email-rulesevaluate).

El cliente usa `Authorization` Basic; para otro esquema (API key, Bearer) pasá un `Supplier<String>` que devuelva el valor del header. Para migrar con seguridad: `shadow` (compará `decisionIsAllow()` con lo que hacías antes y mirá el log, que no incluye emails), después `enforce` con `fail-mode: closed`.

## M2M en Java

M2M (machine to machine) es la comunicación entre servicios sin usuario. En guardian hay **tres mecanismos** para que un servicio se identifique ante otro; el servicio que **expone** los acepta con el mismo starter o filtro y el que **consume** los presenta con `guardian-client`.

| Mecanismo              | La credencial                                                                 | Cuándo conviene                                                                   | Lado cliente (`guardian-client`) | Lado servidor                                             |
| ---------------------- | ----------------------------------------------------------------------------- | --------------------------------------------------------------------------------- | -------------------------------- | --------------------------------------------------------- |
| **API key GAK-1**      | Una key `gdn_<env>_<kid>_<secreto>_<crc>` en `x-api-key`                      | Integraciones simples, terceros, scripts. Rotable (con gracia) y revocable.       | `ApiKeyAuth`                     | `api_key`: verificada en el auth-server (default) o local |
| **Client credentials** | JWT de acceso (`Authorization: Bearer`) emitido por el auth-server            | Servicio a servicio dentro de tu plataforma; scopes por cliente; vida corta.      | `ClientCredentialsAuth`          | `bearer`: verificación local contra la JWKS               |
| **Firma GRS-1**        | Request firmado (`Authorization: GRS1-...`): HMAC, ES256, Ed25519 o ML-DSA-65 | Integridad del request y no repudio; ningún secreto viaja; anti-replay con nonce. | `Grs1Auth`                       | `grs1`: verificada en el auth-server (default) o local    |

El cliente Basic (`BasicAuth` con un secreto `gcs1_`) existe para clientes que no pueden hacer OAuth; prefiere los tres anteriores.

### Cómo se verifica en el servidor

```mermaid
sequenceDiagram
    autonumber
    participant C as Servicio cliente
    participant S as Tu servicio (starter o filtro)
    participant R as RemoteCredentialClient (caché 60 s)
    participant A as auth-server<br/>POST /v1/credentials/verify
    participant F as RevocationFeed

    C->>S: GET /exports  x-api-key: gdn_live_...
    S->>S: Gak1.parse: formato, CRC y prefijo
    S->>R: verify(api_key)
    alt en caché y no revocada
        R-->>S: principal (cliente, tenant, scopes)
    else
        R->>A: credential y client_ip (Authorization: Basic del validador)
        A-->>R: active, client_id, tenant, scopes, exp
        R-->>S: principal
    end
    S->>S: scopes exigidos y @PreAuthorize
    S-->>C: 200
    Note over F,R: Feed SSE con polling de respaldo:<br/>al revocarse una key o cliente,<br/>invalida la caché de inmediato
```

Fallo cerrado: si el auth-server responde `5xx`, expira o el propio validador recibe `401/403/429`, la request se rechaza (`503` o `401`); **nunca** se acepta una credencial por "último estado conocido".

### Firma GRS-1

```mermaid
sequenceDiagram
    autonumber
    participant C as Cliente (Grs1Auth)
    participant S as Servidor
    participant A as auth-server (verify, scheme grs1)

    C->>C: canonical = GRS1, método, ruta, query ordenada,<br/>headers firmados, ts, nonce, SHA-256 del cuerpo
    C->>C: sig = firma(canonical) con la clave del kid
    C->>S: POST /events<br/>Authorization: GRS1-ED25519 kid=...,ts=...,nonce=...,headers=host,sig=...
    S->>S: reconstruye el canonical con el request recibido
    S->>A: kid, scheme, canonical, signature
    A->>A: firma válida, ts dentro de la tolerancia,<br/>nonce no visto (anti-replay)
    A-->>S: active, client_id, tenant, scopes
    S-->>C: 200
```

Esquemas: `GRS1-HMAC-SHA256`, `GRS1-ES256`, `GRS1-ED25519`, `GRS1-MLDSA65`. En modo local, `Grs1CredentialVerifier` hace lo mismo con tu `Grs1KeyRegistry` y tu `NonceStore`, en este orden: parsear, `kid` conocido, esquema coincide con la clave, `ts` dentro de `skew-seconds`, **firma** y recién después consumir el nonce (así un atacante sin la clave no llena el store).

### Ejemplo completo: microservicio que expone y consume (Spring Boot 3)

`examples/java-m2m-boot3` (Gradle, Java 17). **Expone** `GET /reports` (scope `reports:read`) aceptando JWT, API key GAK-1, Basic o GRS-1, y **consume** un servicio de inventario con client credentials o, si definís `M2M_GRS1_KID`, con firma GRS-1 Ed25519.

`build.gradle.kts` (dependencias; en el repositorio la versión es `0.0.0-SNAPSHOT` y se resuelve de `mavenLocal()`):

```kotlin
dependencies {
    implementation("io.github.josepanz.guardian:guardian-spring-boot3-starter:1.1.0")
    implementation("io.github.josepanz.guardian:guardian-client:1.1.0")
    implementation("org.springframework.boot:spring-boot-starter-web")
    implementation("org.springframework.boot:spring-boot-starter-security")
}
```

`application.yml`:

```yaml
# Servicio de reportes: EXPONE una API protegida por guardian y CONSUME otra con M2M.
guardian:
  # Entrada 1: JWT del auth-server (client credentials de otros servicios o tokens de usuario).
  issuer: ${GUARDIAN_ISSUER:http://localhost:3000}
  audience: ${GUARDIAN_AUDIENCE:api://reports}
  jwks:
    uri: ${GUARDIAN_JWKS_URI:http://localhost:3000/.well-known/jwks.json}
  # Entrada 2: API key GAK-1, Basic gcs1_ y firma GRS-1, verificadas por el auth-server (modo remoto).
  credentials:
    verify-url: ${GUARDIAN_VERIFY_URL:http://localhost:3000/v1/credentials/verify}
    validator-client-id: ${GUARDIAN_VALIDATOR_ID}
    validator-client-secret: ${GUARDIAN_VALIDATOR_SECRET}
    feed:
      enabled: true
  allow-insecure-http: ${GUARDIAN_ALLOW_INSECURE_HTTP:false} # true solo en desarrollo local
  security:
    public-paths: /actuator/health

# Salida: cómo este servicio se autentica ante el servicio de inventario.
m2m:
  inventory-url: ${INVENTORY_URL:http://localhost:8090}
  token-url: ${GUARDIAN_TOKEN_URL:http://localhost:3000/oauth2/token}
  client-id: ${M2M_CLIENT_ID:reports-service}
  client-secret: ${M2M_CLIENT_SECRET:}
  scope: inventory:read
  # Alternativa: request firmado GRS-1 (Ed25519). Se activa con m2m.grs1.kid.
  grs1:
    kid: ${M2M_GRS1_KID:}
    seed-hex: ${M2M_GRS1_SEED_HEX:}
server:
  port: 8085
```

`M2mProperties.java` es una clase `@ConfigurationProperties(prefix = "m2m")` con getters y setters para `inventoryUrl`, `tokenUrl`, `clientId`, `clientSecret`, `scope` y el grupo `grs1` (`kid`, `seedHex`); se habilita con `@EnableConfigurationProperties(M2mProperties.class)` en `Application`. El código completo está en `examples/java-m2m-boot3`.

`OutboundConfig.java` (lado consumidor):

```java
package com.example.m2m;

import io.github.josepanz.guardian.client.AuthStrategy;
import io.github.josepanz.guardian.client.ClientCredentialsAuth;
import io.github.josepanz.guardian.client.Grs1Auth;
import io.github.josepanz.guardian.client.GuardianHttpClient;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.grs.Grs1Key;
import io.github.josepanz.guardian.core.http.HttpTransport;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Lado consumidor: una estrategia de autenticación y un cliente HTTP que la aplica. */
@Configuration(proxyBeanMethods = false)
public class OutboundConfig {

  @Bean
  HttpTransport m2mTransport(@Value("${guardian.allow-insecure-http:false}") boolean insecure) {
    return new UrlConnectionTransport(5000, 5000, 1 << 20, insecure);
  }

  /**
   * Con {@code m2m.grs1.kid} firma cada request con GRS-1 (Ed25519); si no, pide un token con
   * client credentials, lo cachea y lo renueva 30 s antes de que venza.
   */
  @Bean
  AuthStrategy m2mAuth(HttpTransport transport, M2mProperties p) {
    if (p.getGrs1().getKid() != null && !p.getGrs1().getKid().isEmpty()) {
      Grs1Key key = Grs1Key.ed25519Seed(Hex.decode(p.getGrs1().getSeedHex()));
      return new Grs1Auth(p.getGrs1().getKid(), key);
    }
    return new ClientCredentialsAuth(
        transport,
        URI.create(p.getTokenUrl()),
        p.getClientId(),
        p.getClientSecret().getBytes(StandardCharsets.UTF_8),
        p.getScope(),
        Clock.systemUTC(),
        30);
  }

  @Bean
  GuardianHttpClient inventoryClient(HttpTransport transport, AuthStrategy m2mAuth) {
    return new GuardianHttpClient(transport, m2mAuth);
  }
}
```

`ReportsController.java` (lado servidor):

```java
package com.example.m2m;

import io.github.josepanz.guardian.client.GuardianHttpClient;
import io.github.josepanz.guardian.core.http.HttpReply;
import io.github.josepanz.guardian.core.pipeline.Principal;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** Lado servidor: acepta JWT, API key GAK-1, Basic o GRS-1 y llama al inventario con M2M. */
@RestController
public class ReportsController {

  private final GuardianHttpClient inventory;
  private final M2mProperties props;

  ReportsController(GuardianHttpClient inventory, M2mProperties props) {
    this.inventory = inventory;
    this.props = props;
  }

  /** Requiere el scope reports:read, venga de un JWT o de una API key / firma verificada. */
  @GetMapping("/reports")
  @PreAuthorize("hasAuthority('SCOPE_reports:read')")
  public Map<String, Object> reports(Authentication auth) {
    Principal caller = (Principal) auth.getPrincipal();
    HttpReply reply = inventory.get(URI.create(props.getInventoryUrl() + "/stock"));
    if (reply.status() != 200) {
      throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "inventario no disponible");
    }
    Map<String, Object> out = new LinkedHashMap<String, Object>();
    out.put("caller", caller.clientId() != null ? caller.clientId() : caller.subject());
    out.put("credential", caller.credentialType());
    out.put("stock", new String(reply.body(), StandardCharsets.UTF_8));
    return out;
  }
}
```

`Application.java`:

```java
package com.example.m2m;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

/** Microservicio que expone una API protegida por guardian y consume otra con credenciales M2M. */
@SpringBootApplication
@EnableConfigurationProperties(M2mProperties.class)
public class Application {

  public static void main(String[] args) {
    SpringApplication.run(Application.class, args);
  }
}
```

Qué necesitás del auth-server (ver el capítulo del auth-server): un API Client **validador** de este servicio con los scopes `credentials:verify` (y `credentials:read` para el feed), un API Client **consumidor** con el scope `inventory:read` (secreto o clave pública GRS-1 registrada con su `kid`) y, para quien te llame con API key o firma, un API Client con el scope `reports:read`.

Probar los tres tipos de entrada:

```bash
# JWT de client credentials
curl -i http://localhost:8085/reports -H "Authorization: Bearer $TOKEN"
# API key GAK-1
curl -i http://localhost:8085/reports -H "x-api-key: $API_KEY"
# Basic con secreto gcs1_
curl -i -u mi-cliente:$GCS1_SECRET http://localhost:8085/reports
```

### Variantes de plano Java (sin Spring)

`examples/java-plain-java8` incluye el cliente M2M con API key o GRS-1 (`M2mClientMain`) y el servidor con verificación remota (`RemoteServerMain`, ver el [caso 5](#caso-5-verificación-remota-de-credenciales)):

```java
package com.example.plain;

import io.github.josepanz.guardian.client.ApiKeyAuth;
import io.github.josepanz.guardian.client.AuthStrategy;
import io.github.josepanz.guardian.client.Grs1Auth;
import io.github.josepanz.guardian.client.GuardianHttpClient;
import io.github.josepanz.guardian.core.grs.Grs1Key;
import io.github.josepanz.guardian.core.http.HttpReply;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Collections;

/**
 * Cliente M2M de Java 8 con credencial propia: API key GAK-1 en un header o request firmado GRS-1
 * (Ed25519). Las dos llaman al servicio de RemoteServerMain. Los secretos salen del entorno.
 */
public final class M2mClientMain {

  public static void main(String[] args) {
    String target = env("TARGET_URL", "http://localhost:8083/exports");
    AuthStrategy auth;
    if (System.getenv("GUARDIAN_API_KEY") != null) {
      auth = new ApiKeyAuth(System.getenv("GUARDIAN_API_KEY").getBytes(StandardCharsets.UTF_8));
    } else {
      // Firma GRS-1: el kid y la clave pública los registró el operador en el auth-server.
      byte[] seed = hex(required("GUARDIAN_GRS1_SEED_HEX")); // semilla Ed25519 de 32 bytes
      auth = new Grs1Auth(required("GUARDIAN_GRS1_KID"), Grs1Key.ed25519Seed(seed));
    }
    GuardianHttpClient http =
        new GuardianHttpClient(new UrlConnectionTransport(5000, 5000, 1 << 20, true), auth);
    HttpReply r = http.send("GET", URI.create(target), Collections.<String, String>emptyMap(), null);
    System.out.println("HTTP " + r.status() + " " + new String(r.body(), StandardCharsets.UTF_8));
  }

  private static byte[] hex(String s) {
    return io.github.josepanz.guardian.core.codec.Hex.decode(s);
  }

  private static String required(String name) {
    String v = System.getenv(name);
    if (v == null || v.isEmpty()) {
      throw new IllegalStateException("Definí " + name);
    }
    return v;
  }

  private static String env(String name, String fallback) {
    String v = System.getenv(name);
    return v == null || v.isEmpty() ? fallback : v;
  }

  private M2mClientMain() {}
}
```

### Modo local (opcional)

Con `guardian.credentials.mode=local` el servicio verifica sin llamar al auth-server por cada request: para GRS-1 aporta un `Grs1KeyRegistry` y un `NonceStore`, para Basic un `ClientSecretRegistry` y master keys, y para API keys `guardian.api-key.enabled=true` (valida con `credentials/status`). Es una optimización de latencia; la complejidad operativa es tuya (claves, nonces compartidos, rotación). Ejemplo de registro de claves GRS-1:

```java
package com.example.m2m;

import io.github.josepanz.guardian.core.grs.Grs1Key;
import io.github.josepanz.guardian.core.grs.MemoryNonceStore;
import io.github.josepanz.guardian.core.grs.NonceStore;
import io.github.josepanz.guardian.core.pipeline.Grs1Identity;
import io.github.josepanz.guardian.core.pipeline.Grs1KeyRegistry;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Modo local ({@code guardian.credentials.mode=local}): el servicio verifica las firmas GRS-1 sin
 * llamar al auth-server, así que aporta el registro de claves públicas y el store de nonces. Con
 * varios pods el {@link NonceStore} debe ser compartido (por ejemplo Redis {@code SET NX PX}).
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "guardian.credentials", name = "mode", havingValue = "local")
public class LocalModeConfig {

  /** Tus claves públicas registradas por kid; acá, un mapa en memoria de ejemplo. */
  @Bean
  Grs1KeyRegistry grs1KeyRegistry() {
    final Map<String, Grs1Identity> byKid = new HashMap<String, Grs1Identity>();
    byte[] ed25519Public = new byte[32]; // la clave pública del cliente, de tu base de datos
    byKid.put(
        "billing-1",
        new Grs1Identity(
            Grs1Key.ed25519Public(ed25519Public),
            "billing",
            "acme",
            Collections.singleton("reports:read")));
    return new Grs1KeyRegistry() {
      @Override
      public Grs1Identity find(String kid) {
        return byKid.get(kid);
      }
    };
  }

  /** Solo desarrollo o un nodo: usa Redis u otro store compartido en producción. */
  @Bean
  NonceStore grs1NonceStore() {
    return new MemoryNonceStore();
  }
}
```

### Errores comunes en M2M

| Síntoma                                          | Causa                                                                                                                           | Solución                                                                        |
| ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| `401` con API key válida                         | Prefijo distinto de `guardian.api-key.prefix`; header distinto; la key llega junto a otra credencial (`AMBIGUOUS_CREDENTIALS`). | Alineá prefijo y header; mandá una sola credencial.                             |
| `503` en el servicio expuesto                    | `credentials/verify` no responde, o el validador recibe `401/403/429`.                                                          | Revisá `validator-client-id/secret` y los scopes del validador.                 |
| Una key revocada sigue funcionando unos segundos | Caché positiva (máximo 60 s).                                                                                                   | Activá `guardian.credentials.feed.enabled=true` para invalidación inmediata.    |
| `401` en el cliente tras rotar el secreto        | Token cacheado con el secreto viejo.                                                                                            | `auth.invalidate()` o esperá el reintento automático ante `401`.                |
| GRS-1: `TS_OUT_OF_SKEW` o `REPLAYED_NONCE`       | Reloj desfasado más de `skew-seconds` (300) o request reenviado idéntico.                                                       | NTP en ambos lados; cada request firma con un nonce nuevo (lo hace `Grs1Auth`). |
| GRS-1 con varios pods en modo local              | `memory-nonce-store` es por nodo.                                                                                               | `NonceStore` compartido.                                                        |

---

## Casos completos paso a paso

Los casos usan `https://auth.example.com` como auth-server y `https://api.example.com` como tu API. Antes de empezar, instalá el acceso a GitHub Packages ([instalación](#instalación-desde-github-packages)).

### Caso 1: API Spring Boot 3 (Java 17 o 21) protegida con tokens y permisos

1. **Auth-server.** Tené a mano el `issuer`, la audiencia que el auth-server pone en `aud` para tu API (acá `api://orders`) y un API Client de prueba con el scope `items:read`. El permiso `transfers:create` del paso 4 lo asigna el auth-server al usuario o cliente (ver el capítulo del auth-server).
2. **Proyecto.** Spring Boot 3.4 con `spring-boot-starter-web`, `spring-boot-starter-security` y `guardian-spring-boot3-starter:1.1.0` (pom o `build.gradle.kts` de [Spring Boot 3](#spring-boot-3)). Java 17 o 21.
3. **Configuración mínima (`application.yml`).**

   ```yaml
   guardian:
     issuer: https://auth.example.com
     audience: api://orders
     jwks:
       uri: https://auth.example.com/.well-known/jwks.json
     security:
       public-paths: /actuator/health
   ```

4. **Código.** El controlador de `Application.java` (scopes con `@PreAuthorize("hasAuthority('SCOPE_items:read')")`, permisos con `@PreAuthorize("@guardianAuthz.hasPermission('transfers:create')")` y MFA con `@RequireStepUp`).
5. **Arrancar.** `./mvnw spring-boot:run` (o `./gradlew bootRun`). En el log aparece `guardian: modos de credencial activos = [bearer]`. Si ves el error "no hay ningún modo configurado", falta `jwks.uri`.
6. **Probar.**

   ```bash
   curl -i https://api.example.com/items                                   # 401
   TOKEN=$(curl -s -u mi-cliente:$SECRETO -d grant_type=client_credentials \
     -d scope=items:read https://auth.example.com/oauth2/token | jq -r .access_token)
   curl -i https://api.example.com/items -H "Authorization: Bearer $TOKEN"  # 200
   curl -i https://api.example.com/transfers -H "Authorization: Bearer $TOKEN"  # 403 (falta el permiso)
   ```

7. **Producción.** `https` siempre (nunca `allow-insecure-http`), un solo proxy delante, `leeway-seconds` ≤ 60 y el servicio detrás de TLS.

### Caso 2: Spring Boot 2.7 con Java 8 u 11

Idéntico al caso 1 con estos cambios:

1. Dependencia `guardian-spring-boot2-starter:1.1.0` y parent `spring-boot-starter-parent:2.7.18` (o el plugin de Gradle `2.7.18`).
2. `java.version` `1.8` (Java 8) u `11` (Java 11).
3. Import `io.github.josepanz.guardian.spring.boot2.RequireStepUp`.
4. El código no puede usar `var`, `record` ni APIs posteriores a tu Java (los ejemplos usan `new LinkedHashMap<String, Object>()` para compilar en 8).
5. Compilar con `./mvnw -B -ntp -q package` (`examples/java-maven-boot2`) o `./gradlew build` (`examples/java-gradle-boot2`).

### Caso 3: servlet puro (`javax` y `jakarta`)

**3a. `javax` (Tomcat 9 o Jetty 9, Java 8).**

1. Dependencia `guardian-servlet-javax:1.1.0`; la API servlet queda `compileOnly` (`javax.servlet:javax.servlet-api:4.0.1`).
2. Armá `RemoteJwkSource`, `BearerCredentialVerifier`, `CredentialPipeline` y `GuardianFilter.builder(...)` como en `ServerMain.java` (sección [Servlet](#servlet)).
3. Registrá el filtro con `FilterHolder` (Jetty) o con un `ServletContextListener` (Tomcat).
4. `./gradlew run` en `examples/java-plain-java8` y probá `GET http://localhost:8082/items` con y sin `Authorization: Bearer`.

**3b. `jakarta` (Tomcat 10+ o Jetty 11+, Java 11+).**

1. Dependencia `guardian-servlet-jakarta:1.1.0` y `jakarta.servlet-api:5.0.0` (`compileOnly`; Jetty 11 y Tomcat 10 usan 5.0 o 6.0).
2. Mismo código con el paquete `io.github.josepanz.guardian.servlet.jakarta` (`JakartaServerMain.java`).
3. `./gradlew run` en `examples/java-plain-jakarta` y probá `/items`, `/transfers` (step-up) y `/health`.

### Caso 4: microservicio que consume y expone M2M

1. **Auth-server.** Creá tres API Clients: el **validador** del servicio (`credentials:verify`, `credentials:read`), el **consumidor** hacia inventario (scope `inventory:read`) y uno que llame a tu servicio (scope `reports:read`).
2. **Proyecto.** `examples/java-m2m-boot3` (sección [M2M en Java](#m2m-java)).
3. **Variables.** `GUARDIAN_VALIDATOR_ID` y `GUARDIAN_VALIDATOR_SECRET`, `M2M_CLIENT_ID` y `M2M_CLIENT_SECRET`, `INVENTORY_URL`, y opcionalmente `M2M_GRS1_KID` y `M2M_GRS1_SEED_HEX` para firmar con GRS-1 en vez de client credentials. Los secretos van por variables de entorno o el gestor de secretos del pipeline.
4. **Elegir el mecanismo** según la tabla de M2M: API key para integraciones simples, client credentials entre servicios, GRS-1 si querés integridad del request.
5. **Probar.** `./gradlew bootRun`, llamá a `/reports` con cada tipo de credencial y verificá que `inventoryClient` obtiene su token (una sola llamada a `/oauth2/token` aunque haya concurrencia) y llega a inventario.
6. **Revocar.** Revocá una API key en el auth-server: con `feed.enabled=true` el servicio deja de aceptarla en el instante; sin feed, en 60 s como máximo.

### Caso 5: verificación remota de credenciales

El servicio **no conoce** master keys, secretos ni claves públicas: pregunta al auth-server (`POST /v1/credentials/verify`). Es el modo por defecto de los starters; sin Spring se arma a mano (`examples/java-plain-java8`, `RemoteServerMain.java`, Java 8, `javax`):

```java
package com.example.plain;

import io.github.josepanz.guardian.core.credverify.RemoteCredentialClient;
import io.github.josepanz.guardian.core.credverify.RemoteCredentialVerifier;
import io.github.josepanz.guardian.core.feed.RevocationFeed;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.pipeline.CredentialExtractor;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import io.github.josepanz.guardian.core.pipeline.CredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.DefaultPrincipalResolver;
import io.github.josepanz.guardian.core.pipeline.Extractors;
import io.github.josepanz.guardian.core.pipeline.Principal;
import io.github.josepanz.guardian.servlet.javax.GuardianAttributes;
import io.github.josepanz.guardian.servlet.javax.GuardianFilter;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumSet;
import java.util.function.Supplier;
import javax.servlet.DispatcherType;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.servlet.FilterHolder;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;

/**
 * Verificación remota de credenciales (API key GAK-1, Basic gcs1_ y firma GRS-1): el servicio no
 * conoce master keys ni secretos; delega en {@code POST /v1/credentials/verify} del auth-server y
 * mantiene un feed de revocaciones que invalida la caché. Java 8, servlet javax, sin Spring.
 */
public final class RemoteServerMain {

  public static void main(String[] args) throws Exception {
    final String validatorId = required("GUARDIAN_VALIDATOR_ID");
    final String validatorSecret = required("GUARDIAN_VALIDATOR_SECRET");
    String verifyUrl = env("GUARDIAN_VERIFY_URL", "http://localhost:3000/v1/credentials/verify");

    // Credencial del propio servicio ante el auth-server (API Client con scope credentials:verify).
    Supplier<String> authorization =
        () ->
            "Basic "
                + Base64.getEncoder()
                    .encodeToString(
                        (validatorId + ":" + validatorSecret).getBytes(StandardCharsets.UTF_8));

    // allowInsecureHttp=true solo porque la URL por defecto es http://localhost: en producción, https.
    RemoteCredentialClient client =
        new RemoteCredentialClient(
            new UrlConnectionTransport(5000, 5000, 256 * 1024, true),
            URI.create(verifyUrl),
            authorization,
            60, // caché positiva de api_key y basic (máximo 60 s); grs1 nunca se cachea
            true,
            Clock.systemUTC());

    // Feed de revocaciones: SSE con polling de respaldo; invalida la caché del cliente al instante.
    RevocationFeed feed =
        RevocationFeed.builder(URI.create(verifyUrl.replaceFirst("/verify$", "/revocations")), authorization)
            .target(client)
            .allowInsecureHttp(true)
            .build();
    feed.start();

    CredentialPipeline pipeline =
        new CredentialPipeline(
            Arrays.<CredentialExtractor>asList(
                Extractors.apiKey("x-api-key"), Extractors.basic(), Extractors.grs1()),
            Arrays.<CredentialVerifier>asList(
                RemoteCredentialVerifier.apiKey(client, "gdn"),
                RemoteCredentialVerifier.basic(client),
                RemoteCredentialVerifier.grs1(client)),
            new DefaultPrincipalResolver());

    GuardianFilter filter =
        GuardianFilter.builder(pipeline)
            .publicPath("/health")
            .require(
                "/exports/**",
                Arrays.asList("exports:read"),
                java.util.Collections.<String>emptyList(),
                null,
                null)
            .build();

    ServletContextHandler ctx = new ServletContextHandler();
    ctx.addFilter(new FilterHolder(filter), "/*", EnumSet.of(DispatcherType.REQUEST));
    ctx.addServlet(new ServletHolder(new ExportsServlet()), "/*");

    Server server = new Server(8083);
    server.setHandler(ctx);
    Runtime.getRuntime().addShutdownHook(new Thread(feed::close));
    server.start();
    System.out.println("Escuchando en http://localhost:8083 (GET /exports con x-api-key, Basic o GRS-1)");
    server.join();
  }

  static final class ExportsServlet extends HttpServlet {
    private static final long serialVersionUID = 1L;

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
      Principal p = GuardianAttributes.principal(req);
      res.setContentType("application/json");
      res.getWriter()
          .print("{\"client\":\"" + (p == null ? "anonymous" : p.clientId()) + "\"}");
    }
  }

  private static String required(String name) {
    String v = System.getenv(name);
    if (v == null || v.isEmpty()) {
      throw new IllegalStateException("Definí " + name);
    }
    return v;
  }

  private static String env(String name, String fallback) {
    String v = System.getenv(name);
    return v == null || v.isEmpty() ? fallback : v;
  }

  private RemoteServerMain() {}
}
```

Pasos:

1. Creá el API Client **validador** con los scopes `credentials:verify` y, para el feed, `credentials:read`.
2. Exportá `GUARDIAN_VALIDATOR_ID` y `GUARDIAN_VALIDATOR_SECRET` (obligatorias en el ejemplo) y, opcional, `GUARDIAN_VERIFY_URL`.
3. `./gradlew runRemote` en `examples/java-plain-java8` (puerto 8083) y llamá a `/exports` con `x-api-key`, `Authorization: Basic` o una firma GRS-1.
4. Verificá el rechazo: una key inexistente o revocada da `401`; con el auth-server detenido, `503` (nunca `200`).

Con Spring Boot es solo configuración:

```yaml
guardian:
  credentials:
    verify-url: https://auth.example.com/v1/credentials/verify
    validator-client-id: ${GUARDIAN_VALIDATOR_ID}
    validator-client-secret: ${GUARDIAN_VALIDATOR_SECRET}
    cache-seconds: 60
    feed:
      enabled: true
```

### Caso 6: solo guardian-core, sin auth-server

Cuando tus usuarios, roles y claves son **100 % tuyos** y no querés operar un auth-server, `guardian-core` te da las piezas: claves derivadas (GKD-1) de una master key, JWT ES256, API keys GAK-1, firma GRS-1 y perfil post-cuántico híbrido. Vos guardás los usuarios, los roles y los registros; guardian aporta la criptografía y el pipeline.

```mermaid
flowchart LR
    M["Master key<br/>(env, archivo o PKCS 11)"] --> K["Keyring<br/>(versiones active, verify-only, retired)"]
    K --> D["Gkd1 / deriveForIssue<br/>propósito + contexto"]
    D --> CSRF["CSRF, refresh, OTP, GEE-1..."]
    D --> GAK["API keys GAK-1<br/>(sin guardar el secreto)"]
    D --> GRS["Clave HMAC GRS-1<br/>de un webhook"]
    EC["Clave EC P-256<br/>(la generás y custodiás vos)"] --> JWT["AccessTokenSigner<br/>y AccessTokenVerifier"]
    EC --> HY["HybridJws<br/>ES256 + ML-DSA-65"]
```

`examples/java-plain-java8/.../CoreOnlyMain.java` (corre en Java 8, 11, 17 y 21; `./gradlew runCore`):

```java
package com.example.plain;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.gak.ApiKeyRecord;
import io.github.josepanz.guardian.core.gak.ApiKeyValidator;
import io.github.josepanz.guardian.core.gak.Gak1;
import io.github.josepanz.guardian.core.gak.GeneratedApiKey;
import io.github.josepanz.guardian.core.gkd.EnvMasterKeyProvider;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.Purpose;
import io.github.josepanz.guardian.core.gkd.VersionState;
import io.github.josepanz.guardian.core.grs.Grs1;
import io.github.josepanz.guardian.core.grs.Grs1Key;
import io.github.josepanz.guardian.core.grs.Grs1Request;
import io.github.josepanz.guardian.core.grs.Grs1Verifier;
import io.github.josepanz.guardian.core.grs.MemoryNonceStore;
import io.github.josepanz.guardian.core.pq.HybridJws;
import io.github.josepanz.guardian.core.pq.MlDsa65;
import io.github.josepanz.guardian.core.pipeline.Credential;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import io.github.josepanz.guardian.core.pipeline.CredentialRequest;
import io.github.josepanz.guardian.core.pipeline.CredentialType;
import io.github.josepanz.guardian.core.pipeline.CredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.DefaultPrincipalResolver;
import io.github.josepanz.guardian.core.pipeline.Extractors;
import io.github.josepanz.guardian.core.pipeline.Principal;
import io.github.josepanz.guardian.core.pipeline.VerifiedCredential;
import io.github.josepanz.guardian.core.pq.PqProfile;
import io.github.josepanz.guardian.core.token.AccessTokenClaims;
import io.github.josepanz.guardian.core.token.AccessTokenSigner;
import io.github.josepanz.guardian.core.token.AccessTokenVerifier;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Supplier;

/**
 * Solo guardian-core, sin auth-server: claves derivadas GKD-1 de una master key, JWT ES256, API key
 * GAK-1, request firmado GRS-1 y JWS híbrido (ES256 + ML-DSA-65). Corre en Java 8 o superior.
 */
public final class CoreOnlyMain {

  public static void main(String[] args) throws Exception {
    // 1. Master key: en producción sale de GUARDIAN_ROOT_V1 (hex de 32+ bytes) o de un archivo/HSM.
    Map<String, String> env = new HashMap<String, String>(System.getenv());
    if (!env.containsKey("GUARDIAN_ROOT_V1")) {
      byte[] random = new byte[32];
      new SecureRandom().nextBytes(random);
      env.put("GUARDIAN_ROOT_V1", Hex.encode(random)); // solo para correr el ejemplo
    }
    byte[] root = new EnvMasterKeyProvider("GUARDIAN_ROOT", env).load(1);
    try (Keyring keyring = Keyring.builder().add(1, root, VersionState.ACTIVE).build()) {
      derivedKeys(keyring);
      jwt();
      apiKey(keyring);
      signedRequest(keyring);
      hybridJws();
    }
  }

  /** GKD-1: cada propósito y contexto da una clave distinta; la master key nunca se usa directa. */
  static void derivedKeys(Keyring keyring) {
    byte[] csrfKey = keyring.deriveForIssue(Purpose.CSRF, 1, "tenant:acme");
    byte[] otherTenant = keyring.deriveForIssue(Purpose.CSRF, 1, "tenant:globex");
    System.out.println("GKD-1: claves distintas por tenant = " + !Arrays.equals(csrfKey, otherTenant));
  }

  /** JWT de acceso ES256 (typ at+jwt) firmado y verificado con las clases del core. */
  static void jwt() throws Exception {
    ECKey key =
        new ECKeyGenerator(Curve.P_256)
            .keyID("k1")
            .algorithm(JWSAlgorithm.ES256)
            .generate();
    long now = System.currentTimeMillis() / 1000L;
    JWTClaimsSet claims =
        new JWTClaimsSet.Builder()
            .issuer("https://auth.example.com")
            .audience("api://orders")
            .subject("user-1")
            .jwtID("jti-1")
            .issueTime(new Date(now * 1000L))
            .notBeforeTime(new Date(now * 1000L))
            .expirationTime(new Date((now + 300) * 1000L))
            .claim("tid", "acme")
            .claim("client_id", "web")
            .claim("scope", "items:read")
            .claim("permissions", Arrays.asList("users:read"))
            .build();
    String token = new AccessTokenSigner(key).sign(claims);

    AccessTokenVerifier verifier =
        new AccessTokenVerifier(new JWKSet(key.toPublicJWK()), "https://auth.example.com", "api://orders", 0);
    AccessTokenClaims verified = verifier.verify(token, now);
    System.out.println("JWT: sub=" + verified.subject() + " tid=" + verified.tenantId());

    // El mismo verificador dentro del pipeline: así lo usan los filtros servlet y los starters.
    CredentialPipeline pipeline =
        new CredentialPipeline(
            Arrays.asList(Extractors.bearer()),
            Arrays.<CredentialVerifier>asList(new InMemoryJwtVerifier(verifier)),
            new DefaultPrincipalResolver());
    CredentialRequest request =
        new CredentialRequest(
            "GET",
            "/items",
            Collections.singletonList(new String[] {"Authorization", "Bearer " + token}),
            new Supplier<byte[]>() {
              @Override
              public byte[] get() {
                return new byte[0];
              }
            },
            "203.0.113.7");
    Principal principal = pipeline.authenticate(request, now);
    System.out.println(
        "Pipeline: " + principal.subject() + " scopes=" + principal.scopes()
            + " permisos=" + principal.permissions());
  }

  /** Verificador propio del tipo bearer: valida con un JWKSet en memoria, sin servir una JWKS. */
  static final class InMemoryJwtVerifier implements CredentialVerifier {
    private final AccessTokenVerifier verifier;

    InMemoryJwtVerifier(AccessTokenVerifier verifier) {
      this.verifier = verifier;
    }

    @Override
    public String type() {
      return CredentialType.BEARER;
    }

    @Override
    public VerifiedCredential verify(Credential credential, long now) {
      String token = new String(credential.value(), StandardCharsets.US_ASCII);
      return new VerifiedCredential(type(), verifier.verify(token, now).all());
    }
  }

  /** GAK-1: se emite una key derivada (sin guardar el secreto) y se valida contra un registro. */
  static void apiKey(Keyring keyring) {
    GeneratedApiKey generated = Gak1.generate(keyring, "gdn", "live", 1, "acme", "billing", 1);
    final ApiKeyRecord record =
        new ApiKeyRecord(generated.kid(), "live", 1, "acme", "billing", 1, "active", null, null);
    ApiKeyValidator validator =
        new ApiKeyValidator(
            keyring,
            "gdn",
            "live",
            new ApiKeyValidator.Registry() {
              @Override
              public ApiKeyRecord find(String kid) {
                return record.kid().equals(kid) ? record : null; // tu base de datos
              }
            });
    ApiKeyValidator.ApiKeyValidation ok =
        validator.validate(generated.key(), System.currentTimeMillis() / 1000L);
    System.out.println("GAK-1: client=" + ok.record().client() + " generación=" + ok.generation());
    generated.wipe();
  }

  /** GRS-1: firma HMAC con una clave derivada de la master key y verificación con anti-replay. */
  static void signedRequest(Keyring keyring) {
    byte[] hmac = Grs1.webhookKey(keyring, 1, "acme", "endpoint-1");
    Grs1Key key = Grs1Key.hmac(hmac);
    Grs1Request request =
        new Grs1Request(
            "POST",
            "/events?b=2&a=1",
            Collections.singletonList(new String[] {"host", "api.example.com"}),
            "{\"ok\":true}".getBytes(StandardCharsets.UTF_8));
    long now = System.currentTimeMillis() / 1000L;
    Grs1.Signed signed = Grs1.sign(key, "endpoint-1", now, request, Arrays.asList("host"));

    Map<String, Grs1Key> keys = new HashMap<String, Grs1Key>();
    keys.put("endpoint-1", key);
    Grs1Verifier verifier = new Grs1Verifier(keys, 300, new MemoryNonceStore());
    Grs1Verifier.Result result = verifier.verify(request, signed.authorization(), now);
    System.out.println("GRS-1: firmó " + result.kid());
  }

  /** Perfil post-cuántico híbrido: el token lleva ES256 y ML-DSA-65 y se exigen las dos. */
  static void hybridJws() throws Exception {
    ECKey es = new ECKeyGenerator(Curve.P_256).keyID("es-1").generate();
    byte[] seed = new byte[32];
    new SecureRandom().nextBytes(seed);
    final byte[] pqPublic = MlDsa65.keyPairFromSeed(seed).publicKey();
    byte[] payload = "{\"sub\":\"user-1\"}".getBytes(StandardCharsets.UTF_8);

    String jws =
        HybridJws.signJson(
            payload,
            "at+jwt",
            HybridJws.EsSigner.of("es-1", es.toECPrivateKey()),
            HybridJws.PqSigner.of("pq-1", seed));

    final byte[] x = es.getX().decode();
    final byte[] y = es.getY().decode();
    HybridJws.Verified verified =
        HybridJws.verify(
            jws,
            PqProfile.HYBRID,
            new HybridJws.KeyResolver() {
              @Override
              public HybridJws.VerifyKey resolve(String kid) {
                if ("es-1".equals(kid)) {
                  return HybridJws.VerifyKey.es256(x, y);
                }
                return "pq-1".equals(kid) ? HybridJws.VerifyKey.mlDsa65(pqPublic) : null;
              }
            });
    System.out.println("PQ híbrido: algoritmos verificados = " + verified.algorithms());
  }

  private CoreOnlyMain() {}
}
```

Qué hace cada bloque y qué tenés que reemplazar:

| Bloque         | Qué ilustra                                                                                                                                                                                                                                                                                                                                                     | En producción                                                                                                                                                                  |
| -------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Master key     | `EnvMasterKeyProvider("GUARDIAN_ROOT", env).load(1)` lee `GUARDIAN_ROOT_V1` (hex de 32 bytes o más); el `Keyring` guarda versiones con estado.                                                                                                                                                                                                                  | `FileMasterKeyProvider` o `Pkcs11MasterKeyProvider`; nunca la clave en el repositorio. Rotá agregando una versión `active` y pasando la anterior a `verify-only`.              |
| GKD-1          | `keyring.deriveForIssue(Purpose.CSRF, 1, "tenant:acme")`: una clave por propósito y contexto; contextos distintos dan claves distintas.                                                                                                                                                                                                                         | Los propósitos son una lista cerrada (`Purpose`): `kek`, `apikey`, `apikey-lookup`, `refresh`, `captcha`, `csrf`, `otp`, `webhook`, `session`, `audit-chain`.                  |
| JWT y pipeline | `AccessTokenSigner(ecKey).sign(claims)` y `AccessTokenVerifier(jwks, iss, aud, leeway).verify(token, now)`. El token exige `iss`, `aud`, `sub`, `jti`, `exp`, `iat`, `nbf`, `tid` y `client_id`; la clave debe declarar `kid` y `alg` (`ES256`). El `InMemoryJwtVerifier` y el `CredentialPipeline` del ejemplo resuelven el `Principal` con scopes y permisos. | La clave privada EC P-256 la generás, custodiás y rotás vos; publicá las públicas (JWKS) para los verificadores.                                                               |
| GAK-1          | `Gak1.generate(...)` deriva la key sin guardar el secreto; `ApiKeyValidator` la valida contra tu `Registry` (`ApiKeyRecord`: kid, entorno, versión de master key, tenant, cliente, generación, estado, vencimientos).                                                                                                                                           | Tu `Registry` consulta tu base (con caché de 60 s como máximo, sin _stale-if-error_ para keys revocadas). Rotá con `Gak1.reissue` (mismo `kid`, `generation + 1`, con gracia). |
| GRS-1          | `Grs1.sign` y `Grs1Verifier` con una clave HMAC derivada (`Grs1.webhookKey`) y anti-replay con `NonceStore`. Para recibir eventos de negocio de guardian (webhooks), ejemplo de servlet en el [capítulo 14](14-eventos-webhooks.md#1410-receptor-en-java-con-webhookverifier).                                                                                  | `NonceStore` compartido (Redis `SET NX PX`); `MemoryNonceStore` solo para un nodo.                                                                                             |
| PQ híbrido     | `HybridJws.signJson` con ES256 y ML-DSA-65; `verify(..., PqProfile.HYBRID, resolver)` exige **las dos** firmas.                                                                                                                                                                                                                                                 | El perfil lo fijás vos por tenant o cliente con `PqPolicy`; ML-DSA-65 y X-Wing están implementados en el core (en Java con BouncyCastle).                                      |

Para exponerlo como servicio sin auth-server, el `CredentialPipeline` del ejemplo usa `Extractors.bearer()` y un `CredentialVerifier` propio (`InMemoryJwtVerifier`) que valida con `AccessTokenVerifier` y un `JWKSet` en memoria. Es el mismo contrato que usan los verificadores estándar: lo podés pasar a `GuardianFilter.builder(pipeline)` (servlet) o declararlo como bean en el starter. Si tus roles viven en tu base, implementá un `PrincipalResolver` que los traduzca a scopes y permisos. (`BearerCredentialVerifier` es la opción cuando la JWKS se sirve por URL; necesita una `RemoteJwkSource`.)

Errores comunes del caso:

- `ROOT_TOO_SHORT`: la master key debe tener al menos 32 bytes.
- `UNKNOWN_KID` al verificar un JWT: la clave pública del `JWKSet` no declara `alg` (`ES256`) o `kid`.
- `ALG_MISMATCH`, `BAD_TYP`: el token no es `at+jwt` ES256 emitido por `AccessTokenSigner`.
- GAK-1: `ENV_MISMATCH`, `KID_NOT_FOUND`, `KEY_REVOKED`, `KEY_EXPIRED`, `INVALID_SECRET`, `GENERATION_EXPIRED`: son los códigos de las capas de `ApiKeyValidator`; hacia el cliente respondé siempre un `401` uniforme.
- Una versión de master key `retired` ya no valida; mantené `verify-only` hasta que vencieron todas las credenciales derivadas de ella.
