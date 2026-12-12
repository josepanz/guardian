// Subpath `/passport`: `GuardianPassportStrategy`, UNA clase genérica que delega en el mismo
// pipeline que `GuardianGuard`. Uso con `@nestjs/passport`:
//   class AppStrategy extends PassportStrategy(GuardianPassportStrategy, "guardian") {}
// o directo: `passport.use(new GuardianPassportStrategy(pipeline))`. `passport` es peer opcional.
export { GuardianPassportStrategy, type GuardianPassportOptions } from "@josepanz/guardian-core";
