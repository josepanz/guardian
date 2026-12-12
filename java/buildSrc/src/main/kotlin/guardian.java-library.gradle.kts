// Convention plugin `guardian.java-library`.
// Patrón: convention plugin (DRY). Un solo lugar define compilación, calidad, javadoc/sources y publicación.
import org.gradle.api.tasks.testing.logging.TestExceptionFormat

plugins {
    `java-library`
    `maven-publish`
    id("com.diffplug.spotless")
}

val guardian = extensions.create<GuardianJavaExtension>("guardian")
guardian.release.convention(8)

repositories {
    mavenCentral()
}

// Módulos con target 8: se compilan con el JDK que corre Gradle (puede ser 8). Si ese JDK es >= 9 se usa
// `--release 8`, que además verifica la API disponible. Módulos con target > 8: toolchain de esa versión
// (auto-provisioning con foojay); ver TODO en settings.gradle.kts.
java {
    withSourcesJar()
    withJavadocJar()
}

afterEvaluate {
    val release = guardian.release.get()
    if (release > 8) {
        java.toolchain.languageVersion.set(JavaLanguageVersion.of(release))
    }
    tasks.withType<JavaCompile>().configureEach {
        if (release > 8 || JavaVersion.current().isJava9Compatible) {
            options.release.set(release)
        } else {
            sourceCompatibility = "1.8"
            targetCompatibility = "1.8"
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

// JDK con el que corren los tests: -PtestJdk=8|11|17|18|21 (matriz de CI). Por defecto, el de compilación.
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

dependencies {
    testImplementation(platform("org.junit:junit-bom:5.11.4"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

spotless {
    lineEndings = com.diffplug.spotless.LineEnding.UNIX
    java {
        // 1.7 es la última versión de google-java-format que corre sobre JDK 8.
        googleJavaFormat("1.7")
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
                }
            }
        }
    }
    repositories {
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
