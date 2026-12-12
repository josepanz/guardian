# guardian-core

Core de guardian en Java: los mismos algoritmos que `@josepanz/guardian-core` (GKD-1, GAK-1, GRS-1, GEE-1, GCT-1, GKB-1, GHE-1, SSS-1, OTP, tokens y perfiles post-cuánticos) y el pipeline de credenciales. Bytecode Java 8 (`--release 8`) que funciona en 8, 11, 17, 18 y 21; Ed25519 usa BouncyCastle antes de Java 15 y JCA nativo después. Produce los mismos bytes que Node: ambos se validan contra los vectores de [`spec/`](../../spec/README.md).

## Instalación

Se publica en GitHub Packages (`https://maven.pkg.github.com/josepanz/guardian`), que exige autenticarse incluso para leer; la configuración de `settings.xml` o `gradle.properties` está en [`docs/install-java.md`](../../docs/install-java.md). Reemplazá `VERSION` por la versión publicada (todos los módulos comparten versión).

Maven:

```xml
<dependency>
  <groupId>io.github.josepanz.guardian</groupId>
  <artifactId>guardian-core</artifactId>
  <version>VERSION</version>
</dependency>
```

Gradle (Kotlin DSL):

```kotlin
implementation("io.github.josepanz.guardian:guardian-core:VERSION")
```

## Uso mínimo

Cifrado en reposo con contexto (GEE-1) sobre un `Keyring`:

```java
import io.github.josepanz.guardian.core.gee.Gee1;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.VersionState;

// En producción la ROOT sale de un MasterKeyProvider (env, archivo, PKCS#11), nunca del código.
try (Keyring keyring = Keyring.builder().add(1, rootBytes, VersionState.ACTIVE).build()) {
  String blob = Gee1.encrypt(keyring, 1, "user.email", "u-123", "ana@example.com".getBytes(UTF_8));
  byte[] plain = Gee1.decrypt(keyring, blob, "user.email", "u-123");
}
```

## Paquetes principales

| Paquete                 | Contenido                                                                             |
| ----------------------- | ------------------------------------------------------------------------------------- |
| `core.gkd`              | `Gkd1`, `Keyring`, `MasterKeyProvider` (`EnvMasterKeyProvider`, `FileMasterKeyProvider`, `Pkcs11MasterKeyProvider`) |
| `core.gak`, `core.grs`  | API keys GAK-1 (`Gak1`) y firma de requests GRS-1 (`Grs1`, `Grs1Verifier`)             |
| `core.gee`, `core.gct`, `core.gkb` | GEE-1, captcha GCT-1 y key blocks GKB-1                                    |
| `core.pq`               | Perfiles `classic`, `hybrid`, `pq`: ML-KEM, X-Wing, ML-DSA, SLH-DSA y GHE-1             |
| `core.token`            | Verificación y firma de access tokens, refresh, CSRF, cookies y política de origen     |
| `core.pipeline`         | `CredentialPipeline`, extractors, verifiers, `Principal`, `StepUp`                      |
| `core.credverify`       | Verificación remota de credenciales (`RemoteCredentialClient`) y caché                  |
| `core.ceremony`         | `KeyCeremonyCli`: ceremonia de claves con SSS-1                                         |

## Configuración

Sin variables propias: la configuración se inyecta por constructores. `EnvMasterKeyProvider` recibe el prefijo y el mapa de entorno que le pase quien integra.

## Más información

- [Instalación de las librerías Java](../../docs/install-java.md)
- [Arquitectura](../../docs/ARCHITECTURE.md) y [modelo de seguridad](../../docs/SECURITY-MODEL.md)
- Especificaciones: [GKD-1](../../spec/GKD-1.md), [GAK-1](../../spec/GAK-1.md), [GRS-1](../../spec/GRS-1.md), [GEE-1](../../spec/GEE-1.md), [GCT-1](../../spec/GCT-1.md), [GKB-1](../../spec/GKB-1.md), [GHE-1](../../spec/GHE-1.md), [PQ-PROFILES](../../spec/PQ-PROFILES.md)
- [Guía para asistentes de código](../../AGENTS.md)
- Licencia Apache-2.0 ([`LICENSE`](../../LICENSE)).
