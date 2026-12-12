package io.github.josepanz.guardian.core.gkd;

import io.github.josepanz.guardian.core.GuardianException;

/**
 * Provider {@code pkcs11} (Luna u otro HSM): declarado, sin implementar hasta la etapa HSM (falla
 * cerrado).
 */
public final class Pkcs11MasterKeyProvider implements MasterKeyProvider {

  @Override
  public String name() {
    return "pkcs11";
  }

  @Override
  public byte[] load(long version) {
    throw new GuardianException(
        "NOT_IMPLEMENTED", "el provider pkcs11 se implementa en la etapa HSM; use file o un KMS");
  }
}
