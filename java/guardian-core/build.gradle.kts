plugins {
    id("guardian.java-library")
}

guardian {
    release.set(8)
    description.set("Core criptográfico de guardian (GKD-1, GAK-1, GRS-1, GEE-1, GCT-1, GKB-1, SSS-1, OTP, tokens). Bytecode Java 8.")
}

dependencies {
    // `api`: nimbus aparece en la firma pública (JWKSet, ECKey, JWTClaimsSet) de AccessTokenVerifier/Signer.
    api("com.nimbusds:nimbus-jose-jwt:10.11.1")
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")

    // Jackson solo en test: lee los vectores de ../spec/vectors.
    testImplementation("com.fasterxml.jackson.core:jackson-databind:2.23.0")
}

tasks.jar {
    manifest {
        attributes(
            "Main-Class" to "io.github.josepanz.guardian.core.ceremony.KeyCeremonyCli",
            "Automatic-Module-Name" to "io.github.josepanz.guardian.core",
        )
    }
}

tasks.withType<Test>().configureEach {
    // Los vectores se resuelven relativos al módulo: ../../spec/vectors desde java/guardian-core.
    systemProperty("guardian.vectors.dir", rootProject.projectDir.resolve("../spec/vectors").canonicalPath)
    inputs.files(fileTree(rootProject.projectDir.resolve("../spec/vectors")) { include("**/*.json") })
        .withPropertyName("specVectors")
}
