plugins {
    id("guardian.java-library")
}

guardian {
    release.set(11)
    description.set("Filtro de guardian para jakarta.servlet (Java 11+, Spring Boot 3.x, Tomcat 10+).")
}

dependencies {
    api(project(":guardian-core"))
    // La API del contenedor nunca es transitiva: la aporta Tomcat/Jetty del consumidor.
    compileOnly("jakarta.servlet:jakarta.servlet-api:6.1.0")

    testImplementation("jakarta.servlet:jakarta.servlet-api:6.1.0")
    testImplementation("org.eclipse.jetty:jetty-servlet:11.0.24")
}
