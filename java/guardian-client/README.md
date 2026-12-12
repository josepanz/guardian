# guardian-client

Cliente saliente de guardian en Java: estrategias de autenticación (`BasicAuth`, `ApiKeyAuth`, `BearerAuth`, `ClientCredentialsAuth` con caché y renovación, `Grs1Auth`, `CompositeAuth`, `NoAuth`) sobre `HttpURLConnection`, y un interceptor OkHttp opcional. Bytecode Java 8; funciona en 8, 11, 17, 18 y 21.

## Instalación

Se publica en GitHub Packages (`https://maven.pkg.github.com/josepanz/guardian`), que exige autenticarse incluso para leer; la configuración de `settings.xml` o `gradle.properties` está en [`docs/install-java.md`](../../docs/install-java.md). Reemplazá `VERSION` por la versión publicada (todos los módulos comparten versión).

Maven:

```xml
<dependency>
  <groupId>io.github.josepanz.guardian</groupId>
  <artifactId>guardian-client</artifactId>
  <version>VERSION</version>
</dependency>
```

Gradle (Kotlin DSL):

```kotlin
implementation("io.github.josepanz.guardian:guardian-client:VERSION")
```

Depende de `guardian-core`. OkHttp **no** es dependencia transitiva: si querés `GuardianOkHttpInterceptor`, agregalo vos.

## Uso mínimo

```java
UrlConnectionTransport http = new UrlConnectionTransport(5000, 5000, 1 << 20, false);
ClientCredentialsAuth auth =
    new ClientCredentialsAuth(
        http,
        URI.create("https://auth.example.com/oauth2/token"),
        "billing",
        secretBytes, // leído del entorno, nunca del código
        "items:read",
        Clock.systemUTC(),
        30); // renueva 30 s antes de vencer

HttpReply reply = new GuardianHttpClient(http, auth).get(URI.create("https://api.example.com/items"));
```

Con OkHttp: `new OkHttpClient.Builder().addInterceptor(new GuardianOkHttpInterceptor(auth)).build()`. Ejemplo completo en [`examples/java-plain-java8`](../../examples/java-plain-java8/README.md).

## Configuración

Sin variables propias. `GuardianHttpClient.send(method, uri, headers, body)` cubre métodos distintos de GET.

## Más información

- [Instalación de las librerías Java](../../docs/install-java.md)
- [Arquitectura](../../docs/ARCHITECTURE.md) y [modelo de seguridad](../../docs/SECURITY-MODEL.md)
- [Ejemplo Java plano](../../examples/java-plain-java8/README.md)
- [Guía para asistentes de código](../../AGENTS.md)
- Licencia Apache-2.0 ([`LICENSE`](../../LICENSE)).
