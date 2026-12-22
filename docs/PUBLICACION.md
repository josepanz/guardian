# Publicar en registros públicos

Por defecto, cada release publica **solo en registros privados**: npm y Maven en GitHub Packages e imágenes en `ghcr.io/josepanz/guardian-*`. Los registros públicos (npmjs, Maven Central) están **apagados** hasta que el dueño cargue credenciales y active una variable de repo. El chart de Helm se publica como OCI en `ghcr.io/josepanz/charts` en todos los canales.

| Destino                        | Interruptor (variable de repo) | Secretos                                                                              |
| ------------------------------ | ------------------------------ | ------------------------------------------------------------------------------------- |
| GitHub Packages (npm y Maven)  | siempre activo                 | `GITHUB_TOKEN` (automático)                                                           |
| ghcr (imágenes y chart OCI)    | siempre activo                 | `GITHUB_TOKEN` (automático)                                                           |
| npmjs.org                      | `PUBLISH_NPMJS=true`           | `NPM_TOKEN`                                                                           |
| Maven Central (Central Portal) | `PUBLISH_MAVEN_CENTRAL=true`   | `MAVEN_CENTRAL_USERNAME`, `MAVEN_CENTRAL_PASSWORD`, `SIGNING_KEY`, `SIGNING_PASSWORD` |

Si el interruptor está en `true` y falta un secreto, el job falla con un mensaje claro (no publica a medias). Los canales siguen la rama: `develop` → `beta`, `qa` → `next` (`-rc.N`), `master` → `latest`.

> **Irreversible.** Maven Central **nunca borra** una versión publicada. En npm, `npm unpublish` solo se permite durante las primeras 72 horas y con condiciones (sin dependientes); después solo se puede `npm deprecate`. Un paquete de GitHub Packages o de ghcr hecho público **no vuelve a privado**. Probá primero con una prerelease (`beta`) y recién después activá el estable.

## Checklist del dueño

### npmjs

1. Crear la cuenta/organización **`josepanz`** en npmjs.com (el scope `@josepanz` debe ser tuyo) y activar 2FA.
2. Generar un token **granular** (Access Tokens → Granular): permiso _Read and write_ sobre los paquetes `@josepanz/guardian-*` (o sobre el scope), con expiración. Alternativa: token _Automation_ (no pide OTP).
3. Cargarlo como secreto de repo `NPM_TOKEN` (Settings → Secrets and variables → Actions).
4. Crear la variable de repo `PUBLISH_NPMJS` = `true`.

El job publica los seis paquetes de `node/packages/*` con `--access public --provenance` y el dist-tag del canal. Las apps (`node/apps/*`) son `private` y nunca se publican. `--provenance` exige que `repository.url` de cada `package.json` coincida con el repo que corre el workflow (ya coincide: `github.com/josepanz/guardian`) y, para el badge de provenance en npmjs, que el repo sea **público**.

### Maven Central (Central Portal de Sonatype)

1. Crear la cuenta en <https://central.sonatype.com> (no el OSSRH legado).
2. **Verificar el namespace `io.github.josepanz`**: Namespaces → Add Namespace. El portal muestra una clave de verificación; creá un repositorio **público temporal** en tu cuenta de GitHub llamado exactamente como esa clave y pulsá _Verify Namespace_. Cuando quede _Verified_, borrá el repo temporal.
3. Generar el token de usuario: View Account → _Generate User Token_. Da un par usuario/contraseña → secretos `MAVEN_CENTRAL_USERNAME` y `MAVEN_CENTRAL_PASSWORD`.
4. Generar la clave GPG (no uses tu clave personal):

   ```bash
   gpg --full-generate-key                      # RSA 4096, sin expiración o 2 años, tu email
   gpg --list-secret-keys --keyid-format LONG   # anotá el ID (después de rsa4096/)
   gpg --keyserver keyserver.ubuntu.com --send-keys <ID>
   gpg --keyserver keys.openpgp.org --send-keys <ID>   # keys.openpgp.org pide verificar el email por correo
   gpg --armor --export-secret-keys <ID>        # salida completa → secreto SIGNING_KEY
   ```

   La passphrase va en el secreto `SIGNING_PASSWORD`. Guardá una copia de la clave y su certificado de revocación fuera del repo.

5. Crear la variable de repo `PUBLISH_MAVEN_CENTRAL` = `true`.

El job corre `./gradlew centralBundle` (firma cada artefacto con `SIGNING_KEY` en memoria, genera `.asc` y checksums, y comprime `java/build/central-bundle/central-bundle.zip`) y lo sube a `https://central.sonatype.com/api/v1/publisher/upload` con `publishingType=AUTOMATIC`, esperando el estado `PUBLISHING`/`PUBLISHED`. Los módulos incluyen jar, `-sources.jar`, `-javadoc.jar` y un POM completo (nombre, descripción, URL, licencia Apache-2.0, developers, scm), como exige Central. Sin `SIGNING_KEY`, los builds normales (`check`, `publishToMavenLocal`, `publish` a GitHub Packages) **no firman y no fallan**.

Para probar a mano el bundle sin subirlo:

```bash
cd java
SIGNING_KEY="$(cat clave.asc)" SIGNING_PASSWORD=... ./gradlew centralBundle -Pversion=1.2.3
unzip -l build/central-bundle/central-bundle.zip
```

Para revisar antes de publicar, cambiá `publishingType=AUTOMATIC` por `USER_MANAGED` en el workflow: el deployment queda en _Deployments_ del portal esperando tu botón _Publish_.

### Imágenes ghcr públicas (manual, no se automatiza)

Las imágenes nacen **privadas**. Cambiar la visibilidad es una acción de la UI del dueño (no se hace con un token en CI):

1. GitHub → tu perfil → **Packages** → elegir `guardian-standalone` (y cada `guardian-*`).
2. **Package settings** → _Danger Zone_ → **Change package visibility** → _Public_ → escribir el nombre para confirmar.
3. Repetir para `guardian-auth-server`, `guardian-auth-server-migrate`, `guardian-login-ui`, `guardian-admin-console` y para el chart (`charts/guardian`).

Notas: los paquetes de contenedor admiten visibilidad **independiente del repo** (según la documentación de GitHub, ghcr es de los registros con permisos granulares), así que se pueden publicar aunque el repo siga privado. Los paquetes npm y Maven de **GitHub Packages heredan** la visibilidad del repo: para que sean públicos el repo debe ser público (por eso existen npmjs y Maven Central). Verificá en la UI de cada paquete que aparezca la opción antes de contar con ella. Hacerlo público es irreversible.

## Cómo se instala desde cada registro

```bash
# npm (npmjs, sin .npmrc ni token)
npm install @josepanz/guardian-nestjs@latest        # canales: @next (rc), @beta

# Docker
docker pull ghcr.io/josepanz/guardian-standalone:1.2.3

# Helm (OCI)
helm install guardian oci://ghcr.io/josepanz/charts/guardian --version 1.2.3 -f values.yaml
cosign verify ghcr.io/josepanz/charts/guardian:1.2.3 \
  --certificate-identity-regexp 'https://github.com/josepanz/guardian/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Maven (Central, sin repositorio extra):

```xml
<dependency>
  <groupId>io.github.josepanz.guardian</groupId>
  <artifactId>guardian-spring-boot3-starter</artifactId>
  <version>1.2.3</version>
</dependency>
```

Gradle:

```kotlin
repositories { mavenCentral() }
dependencies { implementation("io.github.josepanz.guardian:guardian-spring-boot3-starter:1.2.3") }
```

Mientras los registros públicos estén apagados, se siguen usando GitHub Packages con token (ver [librerías Node](install-node.md) y [librerías Java](install-java.md)). Las prereleases del chart usan la versión exacta (`--version 1.11.0-rc.1`; Helm no las elige sin `--devel` o versión explícita).

## Qué queda sin validar hasta la primera publicación real

El workflow se validó con `actionlint` y los pasos locales (`gradlew centralBundle`, `pnpm pack`, `helm package`); las subidas reales a npmjs, Central Portal y ghcr solo se comprueban ejecutando un release con los interruptores activos (conviene empezar por `develop`/`beta`).
