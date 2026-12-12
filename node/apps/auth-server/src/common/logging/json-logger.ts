// Logger estructurado en JSON (una línea por evento) con `traceId`. Patrón: adapter de
// `LoggerService` de Nest. Nunca recibe secretos, tokens ni PII: los llamadores pasan códigos y
// identificadores enmascarados; este logger no serializa objetos de error completos.
import type { LoggerService } from "@nestjs/common";
import { currentTraceId } from "../http/request-context";

export type LogLevel = "debug" | "info" | "warn" | "error";
const ORDER: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40 };

export class JsonLogger implements LoggerService {
  constructor(
    private readonly level: LogLevel = "info",
    private readonly write: (line: string) => void = (line) => {
      process.stdout.write(`${line}\n`);
    },
    private readonly clock: () => Date = () => new Date(),
  ) {}

  private emit(level: LogLevel, message: unknown, context?: unknown): void {
    if (ORDER[level] < ORDER[this.level]) return;
    const entry: Record<string, unknown> = {
      time: this.clock().toISOString(),
      level,
      msg: typeof message === "string" ? message : "[objeto omitido]",
    };
    if (typeof context === "string") entry["context"] = context;
    const traceId = currentTraceId();
    if (traceId !== undefined) entry["traceId"] = traceId;
    this.write(JSON.stringify(entry));
  }

  log(message: unknown, context?: unknown): void {
    this.emit("info", message, context);
  }
  error(message: unknown, ...rest: unknown[]): void {
    this.emit("error", message, rest[rest.length - 1]);
  }
  warn(message: unknown, context?: unknown): void {
    this.emit("warn", message, context);
  }
  debug(message: unknown, context?: unknown): void {
    this.emit("debug", message, context);
  }
  verbose(message: unknown, context?: unknown): void {
    this.emit("debug", message, context);
  }
  fatal(message: unknown, context?: unknown): void {
    this.emit("error", message, context);
  }
}
