plugins {
    id("guardian.java-library")
}

guardian {
    release.set(17)
    description.set("Starter de Spring Boot 3.x para guardian (Java 17+).")
}

val boot = "3.4.1"

dependencies {
    api(project(":guardian-core"))
    api(project(":guardian-servlet-jakarta"))

    // Spring es compileOnly: lo aporta la aplicación consumidora, nunca llega transitivo.
    compileOnly(platform("org.springframework.boot:spring-boot-dependencies:$boot"))
    compileOnly("org.springframework.boot:spring-boot-autoconfigure")
    compileOnly("org.springframework.boot:spring-boot")
    compileOnly("org.springframework:spring-webmvc")
    compileOnly("org.springframework.security:spring-security-config")
    compileOnly("org.springframework.security:spring-security-web")
    compileOnly("jakarta.servlet:jakarta.servlet-api")

    testImplementation(platform("org.springframework.boot:spring-boot-dependencies:$boot"))
    testImplementation("org.springframework.boot:spring-boot-starter-web")
    testImplementation("org.springframework.boot:spring-boot-starter-security")
    testImplementation("org.springframework.boot:spring-boot-starter-test")
}
