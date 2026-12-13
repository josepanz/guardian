# guardian-servlet-javax

Filtro servlet `GuardianFilter` (`javax.servlet`) que ejecuta el pipeline de credenciales de [`guardian-core`](../guardian-core/README.md) sin Spring: extrae la credencial, la verifica, resuelve el `Principal` y aplica reglas de scopes, permisos y step-up por ruta. Bytecode Java 8; Tomcat 9, Jetty 9 o Spring Boot 2 sin starter. Falla cerrado: una ruta no declarada como pública exige credencial válida.

## Instalación

Se publica en GitHub Packages (`https://maven.pkg.github.com/josepanz/guardian`), que exige autenticarse incluso para leer; la configuración de `settings.xml` o `gradle.properties` está en [`docs/install-java.md`](../../docs/install-java.md). Reemplazá `VERSION` por la versión publicada (todos los módulos comparten versión).

Maven:

```xml
<dependency>
  <groupId>io.github.josepanz.guardian</groupId>
  <artifactId>guardian-servlet-javax</artifactId>
  <version>VERSION</version>
</dependency>
```

Gradle (Kotlin DSL):

```kotlin
implementation("io.github.josepanz.guardian:guardian-servlet-javax:VERSION")
```

Trae `guardian-core` como dependencia; el contenedor servlet lo aporta tu aplicación (`compileOnly`).

## Uso mínimo

```java
import io.github.josepanz.guardian.servlet.javax.GuardianFilter;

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
// Registrarlo por código: FilterHolder (Jetty), FilterRegistrationBean (Spring Boot) o
// ServletContext.addFilter("guardian", filter) desde un ServletContextListener. No sirve
// <filter-class> en el web.xml: el filtro se crea con el builder y no tiene constructor sin argumentos.
```

`GuardianAttributes.principal(request)` devuelve el `Principal` resuelto desde el controlador o servlet. `maxBodyBytes` acota el cuerpo que se lee para GRS-1. Ejemplo completo en [`examples/java-plain-java8`](../../examples/java-plain-java8/README.md).

## Configuración

Sin variables propias: todo llega por el `Builder` (`publicPath`, `require`, `maxBodyBytes`).

## Más información

- [Instalación de las librerías Java](../../docs/install-java.md)
- [Arquitectura](../../docs/ARCHITECTURE.md) y [modelo de seguridad](../../docs/SECURITY-MODEL.md)
- [Ejemplo Java plano](../../examples/java-plain-java8/README.md)
- [Guía para asistentes de código](../../AGENTS.md)
- Licencia Apache-2.0 ([`LICENSE`](../../LICENSE)).
