import { describe, expect, it, vi } from "vitest";
import { DetachedTasks, InlineTasks } from "./detached-tasks";

describe("DetachedTasks", () => {
  it("run() vuelve sin esperar a la tarea y drain() la espera", async () => {
    const tasks = new DetachedTasks();
    let done = false;
    await tasks.run("lenta", async () => {
      await new Promise((r) => setTimeout(r, 40));
      done = true;
    });
    expect(done).toBe(false); // la respuesta no esperó a la tarea
    expect(await tasks.drain()).toBe(0);
    expect(done).toBe(true);
  });

  it("una tarea que falla no rechaza ni tumba al llamador, y solo se registra el nombre del error", async () => {
    const tasks = new DetachedTasks();
    const warn = vi.spyOn(
      (tasks as unknown as { logger: { warn: (m: string) => void } }).logger,
      "warn",
    );
    await expect(
      tasks.run("rota", () => Promise.reject(new TypeError("destinatario secreto@example.com"))),
    ).resolves.toBeUndefined();
    await tasks.drain();
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0]?.[0])).toContain("TypeError");
    expect(String(warn.mock.calls[0]?.[0])).not.toContain("secreto@example.com");
  });

  it("drain() respeta el tope de espera", async () => {
    const tasks = new DetachedTasks();
    await tasks.run("eterna", () => new Promise<void>(() => undefined));
    expect(await tasks.drain(30)).toBe(1);
  });

  it("InlineTasks ejecuta dentro de la petición y propaga el error (comportamiento previo de las pruebas)", async () => {
    let n = 0;
    await new InlineTasks().run("x", () => {
      n += 1;
      return Promise.resolve();
    });
    expect(n).toBe(1);
    await expect(
      new InlineTasks().run("x", () => Promise.reject(new Error("boom"))),
    ).rejects.toThrow("boom");
  });
});
