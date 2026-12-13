package com.example.m2m;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** Propiedades {@code m2m.*}: destino y credencial de salida. Los secretos llegan por entorno. */
@ConfigurationProperties(prefix = "m2m")
public class M2mProperties {

  private String inventoryUrl;
  private String tokenUrl;
  private String clientId;
  private String clientSecret;
  private String scope;
  private final Grs1 grs1 = new Grs1();

  /** Firma GRS-1 saliente (alternativa a client credentials). */
  public static class Grs1 {
    private String kid;
    private String seedHex;

    public String getKid() {
      return kid;
    }

    public void setKid(String kid) {
      this.kid = kid;
    }

    public String getSeedHex() {
      return seedHex;
    }

    public void setSeedHex(String seedHex) {
      this.seedHex = seedHex;
    }
  }

  public String getInventoryUrl() {
    return inventoryUrl;
  }

  public void setInventoryUrl(String inventoryUrl) {
    this.inventoryUrl = inventoryUrl;
  }

  public String getTokenUrl() {
    return tokenUrl;
  }

  public void setTokenUrl(String tokenUrl) {
    this.tokenUrl = tokenUrl;
  }

  public String getClientId() {
    return clientId;
  }

  public void setClientId(String clientId) {
    this.clientId = clientId;
  }

  public String getClientSecret() {
    return clientSecret;
  }

  public void setClientSecret(String clientSecret) {
    this.clientSecret = clientSecret;
  }

  public String getScope() {
    return scope;
  }

  public void setScope(String scope) {
    this.scope = scope;
  }

  public Grs1 getGrs1() {
    return grs1;
  }
}
