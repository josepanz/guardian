package io.github.josepanz.guardian.core.token;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.JWTClaimsSet;
import io.github.josepanz.guardian.core.GuardianException;

/**
 * Firma de access tokens ES256 con {@code typ: at+jwt} y {@code kid} (nimbus-jose-jwt). El
 * algoritmo es fijo por la clave: no admite {@code alg} elegido por el llamador.
 */
public final class AccessTokenSigner {

  private final ECDSASigner signer;
  private final String kid;

  /**
   * Crea el firmador.
   *
   * @param privateKey clave EC P-256 con parte privada y {@code kid}
   */
  public AccessTokenSigner(ECKey privateKey) {
    if (!privateKey.isPrivate() || privateKey.getKeyID() == null) {
      throw new GuardianException("INVALID_PARAMS", "se requiere clave privada con kid");
    }
    try {
      this.signer = new ECDSASigner(privateKey);
    } catch (JOSEException e) {
      throw new GuardianException("INVALID_KEY", "clave EC no usable para ES256", e);
    }
    this.kid = privateKey.getKeyID();
  }

  /**
   * Firma los claims.
   *
   * @param claims claims del token
   * @return JWS compacto
   */
  public String sign(JWTClaimsSet claims) {
    JWSHeader header =
        new JWSHeader.Builder(JWSAlgorithm.ES256)
            .keyID(kid)
            .type(new JOSEObjectType("at+jwt"))
            .build();
    JWSObject jws = new JWSObject(header, new Payload(claims.toJSONObject()));
    try {
      jws.sign(signer);
    } catch (JOSEException e) {
      throw new GuardianException("CRYPTO_FAILURE", "firma ES256 falló", e);
    }
    return jws.serialize();
  }
}
