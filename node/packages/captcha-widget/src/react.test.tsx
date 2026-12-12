import { createElement } from "react";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { describe, expect, it } from "vitest";
import { GuardianCaptcha } from "./react";

Reflect.set(globalThis, "IS_REACT_ACT_ENVIRONMENT", true);

describe("adapter React", () => {
  it("monta el iframe y lo retira al desmontar", async () => {
    const container = document.createElement("div");
    document.body.append(container);
    const root = createRoot(container);
    await act(async () => {
      root.render(
        createElement(GuardianCaptcha, {
          sitekey: "gck_x",
          baseUrl: "https://captcha.example.com",
        }),
      );
      await Promise.resolve();
    });
    expect(container.querySelector("iframe")).not.toBeNull();
    await act(async () => {
      root.unmount();
      await Promise.resolve();
    });
    expect(container.querySelector("iframe")).toBeNull();
    container.remove();
  });
});
