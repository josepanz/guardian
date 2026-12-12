// Silencia los logs de Nest en los tests (los warnings esperados ensucian la salida).
import { Logger } from "@nestjs/common";

Logger.overrideLogger(false);
