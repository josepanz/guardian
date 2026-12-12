plugins {
    id("guardian.java-library")
}

guardian {
    release.set(8)
    description.set("Core criptográfico de guardian (GKD-1, GAK-1, GRS-1, GEE-1, GCT-1). Bytecode Java 8.")
}

dependencies {
    // Dependencias previstas en el diseño; se usan a partir de la oleada 3.
    implementation("com.nimbusds:nimbus-jose-jwt:9.47")
    implementation("org.bouncycastle:bcprov-jdk18on:1.80")
}
