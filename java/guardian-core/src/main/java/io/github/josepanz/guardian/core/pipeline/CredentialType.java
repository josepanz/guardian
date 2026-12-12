package io.github.josepanz.guardian.core.pipeline;

/** Tipos de credencial conocidos por el pipeline (el registry admite cualquier otro texto). */
public final class CredentialType {

  /** {@code Authorization: Bearer} (JWT o token opaco). */
  public static final String BEARER = "bearer";

  /** {@code x-api-key} con una key GAK-1. */
  public static final String API_KEY = "api_key";

  /** {@code Authorization: Basic} con un secreto {@code gcs1_}. */
  public static final String BASIC = "basic";

  /** {@code Authorization: GRS1-*}, request firmado. */
  public static final String GRS1 = "grs1";

  private CredentialType() {}
}
