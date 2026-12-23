// Trabajo en segundo plano atado a la vida del proceso. Patrón: ejecutor de tareas "dispara y olvida"
// con registro de pendientes. Sirve a la anti-enumeración por TIEMPO: lo que solo ocurre para una
// cuenta real (emitir el token, enviar el correo —con SMTP son cientos de ms—, auditar) se saca de
// la respuesta, de modo que existir o no existir cuesta lo mismo ante el cliente. Reglas:
//  - la tarea nunca rechaza hacia afuera: un fallo se registra (solo el nombre del error, sin
//    datos personales) y no tumba el proceso;
//  - `drain()` espera las pendientes (apagado ordenado y pruebas);
//  - en las pruebas e2e se sustituye por `InlineTasks`, que la ejecuta dentro de la petición.
import { Injectable, Logger, type OnApplicationShutdown } from "@nestjs/common";

export interface TaskRunner {
  /** Programa `task`; la promesa devuelta NO espera a la tarea (salvo en `InlineTasks`). */
  run(label: string, task: () => Promise<void>): Promise<void>;
}

const DRAIN_TIMEOUT_MS = 5_000;

@Injectable()
export class DetachedTasks implements TaskRunner, OnApplicationShutdown {
  private readonly logger = new Logger(DetachedTasks.name);
  private readonly pending = new Set<Promise<void>>();

  run(label: string, task: () => Promise<void>): Promise<void> {
    const started: Promise<void> = Promise.resolve()
      .then(task)
      .catch((error: unknown) => {
        const name = error instanceof Error ? error.name : "Error";
        this.logger.warn(`tarea en segundo plano «${label}» fallida: ${name}`);
      })
      .finally(() => {
        this.pending.delete(started);
      });
    this.pending.add(started);
    return Promise.resolve();
  }

  /** Espera las tareas pendientes (con tope) y devuelve cuántas quedaban. */
  async drain(timeoutMs: number = DRAIN_TIMEOUT_MS): Promise<number> {
    const timer = new Promise<void>((resolve) => setTimeout(resolve, timeoutMs).unref());
    await Promise.race([Promise.allSettled([...this.pending]).then(() => undefined), timer]);
    return this.pending.size;
  }

  async onApplicationShutdown(): Promise<void> {
    await this.drain();
  }
}

/** Para las pruebas: ejecuta la tarea DENTRO de la petición (el estado queda listo al responder). */
export class InlineTasks implements TaskRunner {
  async run(_label: string, task: () => Promise<void>): Promise<void> {
    await task();
  }
}
