import { describe, expect, it } from "vitest";
import { parseRetryInterval, parseUiOptions } from "./options";

describe("opciones del widget", () => {
  it("acepta solo valores de los conjuntos cerrados", () => {
    expect(
      parseUiOptions({
        mode: "invisible",
        appearance: "interaction-only",
        execution: "execute",
        retry: "auto",
        retryInterval: "5000",
        refreshExpired: "manual",
        size: "compact",
        responseFieldName: "token_field",
      }),
    ).toEqual({
      mode: "invisible",
      appearance: "interaction-only",
      execution: "execute",
      retry: "auto",
      retryInterval: 5000,
      refreshExpired: "manual",
      size: "compact",
      responseFieldName: "token_field",
    });
    expect(
      parseUiOptions({
        mode: "popup",
        appearance: "x",
        execution: 1,
        retry: "sometimes",
        retryInterval: 5,
        refreshExpired: "yes",
        size: "huge",
        responseFieldName: "a b<script>",
      }),
    ).toEqual({});
  });

  it("el intervalo de reintento se acota a 1 s - 60 s", () => {
    expect(parseRetryInterval(999)).toBeUndefined();
    expect(parseRetryInterval(1000)).toBe(1000);
    expect(parseRetryInterval(60_000)).toBe(60_000);
    expect(parseRetryInterval(60_001)).toBeUndefined();
    expect(parseRetryInterval("abc")).toBeUndefined();
    expect(parseRetryInterval(1500.5)).toBeUndefined();
  });
});
