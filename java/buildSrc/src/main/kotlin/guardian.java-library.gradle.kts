// Convention plugin `guardian.java-library`.
// Patrón: convention plugin (DRY). Un solo lugar define compilación, calidad, javadoc/sources y publicación.
import org.gradle.api.tasks.testing.logging.TestExceptionFormat

plugins {
    `java-library`
    `maven-publish`
    signing
    id("com.diffplug.spotless")
}

val guardian = extensions.create<GuardianJavaExtension>("guardian")
guardian.release.convention(8)
guardian.matrixJdk18.convention(true)

repositories {
    mavenCentral()
}

// Cada módulo compila con el toolchain de su propio nivel (8, 11, 17): JDK 8 real para los módulos de release 8,
// de modo que la API disponible es exactamente la de Java 8. Con un toolchain >= 9 se añade además `--release`.
// Gradle corre sobre JDK 21; los demás JDK los provisiona foojay (ver settings.gradle.kts).
java {
    withSourcesJar()
    withJavadocJar()
}

afterEvaluate {
    val release = guardian.release.get()
    java.toolchain.languageVersion.set(JavaLanguageVersion.of(release))
    tasks.withType<JavaCompile>().configureEach {
        if (release > 8) {
            options.release.set(release)
        }
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
    options.compilerArgs.add("-Xlint:all")
}

tasks.withType<Javadoc>().configureEach {
    options.encoding = "UTF-8"
    (options as StandardJavadocDocletOptions).addStringOption("Xdoclint:all,-missing", "-quiet")
}

// JDK con el que corren los tests: -PtestJdk=8|11|17|18|21. Por defecto, el toolchain de compilación.
val testJdk = providers.gradleProperty("testJdk").orNull
tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    if (testJdk != null) {
        javaLauncher.set(
            javaToolchains.launcherFor {
                languageVersion.set(JavaLanguageVersion.of(testJdk.toInt()))
            }
        )
    }
    testLogging {
        events("failed")
        exceptionFormat = TestExceptionFormat.FULL
    }
}

// Matriz local de JDK: `testJdk<N>` corre los tests del módulo en el JDK N (solo N >= release del módulo, porque el
// bytecode no corre en un JDK más viejo). `testJdkMatrix` las agrupa; no forma parte de `check` (provisiona JDKs).
afterEvaluate {
    val release = guardian.release.get()
    val matrix = tasks.register("testJdkMatrix") {
        group = "verification"
        description = "Corre los tests del módulo en cada JDK de la matriz (8, 11, 17, 18, 21)."
    }
    // El 18 no es LTS: solo lo prueban los módulos que lo declaran (los de la línea javax/Boot 2 quedan sin él).
    val jdks = if (guardian.matrixJdk18.get()) listOf(8, 11, 17, 18, 21) else listOf(8, 11, 17, 21)
    jdks.filter { it >= release }.forEach { jdk ->
        val task = tasks.register<Test>("testJdk$jdk") {
            group = "verification"
            description = "Tests del módulo ejecutados con JDK $jdk."
            val main = sourceSets["test"]
            testClassesDirs = main.output.classesDirs
            classpath = main.runtimeClasspath
            javaLauncher.set(
                javaToolchains.launcherFor {
                    languageVersion.set(JavaLanguageVersion.of(jdk))
                }
            )
        }
        matrix.configure { dependsOn(task) }
    }
}

dependencies {
    testImplementation(platform("org.junit:junit-bom:5.11.4"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testImplementation("org.assertj:assertj-core:3.26.3")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

spotless {
    lineEndings = com.diffplug.spotless.LineEnding.UNIX
    java {
        // Gradle corre sobre JDK 21, así que se usa google-java-format actual.
        googleJavaFormat("1.25.2")
        target("src/**/*.java")
    }
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            from(components["java"])
            pom {
                name.set(project.name)
                description.set(guardian.description.orElse("Módulo ${project.name} de guardian"))
                url.set("https://github.com/josepanz/guardian")
                licenses {
                    license {
                        name.set("Apache License, Version 2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                    }
                }
                developers {
                    developer {
                        id.set("josepanz")
                        name.set("José Panza")
                    }
                }
                scm {
                    url.set("https://github.com/josepanz/guardian")
                    connection.set("scm:git:https://github.com/josepanz/guardian.git")
                    developerConnection.set("scm:git:ssh://git@github.com/josepanz/guardian.git")
                }
                issueManagement {
                    system.set("GitHub")
                    url.set("https://github.com/josepanz/guardian/issues")
                }
            }
        }
    }
    repositories {
        // Staging local para Maven Central (Central Portal): `publishAllPublicationsToCentralStagingRepository`
        // deja el layout Maven con checksums; el workflow de release lo comprime y lo sube (docs/PUBLICACION.md).
        maven {
            name = "CentralStaging"
            url = uri(rootProject.layout.buildDirectory.dir("central-staging"))
        }
        maven {
            name = "GitHubPackages"
            url = uri("https://maven.pkg.github.com/josepanz/guardian")
            credentials {
                username = System.getenv("GITHUB_ACTOR")
                password = System.getenv("GITHUB_TOKEN")
            }
        }
    }
}

// Firma GPG (Maven Central la exige). Solo con SIGNING_KEY (armored) en el entorno o -PsigningKey; sin clave
// (builds locales y CI normales) la firma se omite y nada falla.
val signingKey = providers.environmentVariable("SIGNING_KEY").orElse(providers.gradleProperty("signingKey"))
val signingPassword = providers.environmentVariable("SIGNING_PASSWORD").orElse(providers.gradleProperty("signingPassword"))
signing {
    isRequired = signingKey.isPresent
    if (signingKey.isPresent) {
        useInMemoryPgpKeys(signingKey.get(), signingPassword.orNull)
    }
    sign(publishing.publications["maven"])
}
