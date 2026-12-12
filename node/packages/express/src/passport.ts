// Subpath `/passport`: `GuardianPassportStrategy`, UNA clase genérica que delega en el mismo
// pipeline que los middlewares. Uso: `passport.use(new GuardianPassportStrategy(guardian.pipeline))`
// y `passport.authenticate("guardian", { session: false })`. `passport` es peer opcional.
export { GuardianPassportStrategy, type GuardianPassportOptions } from "@josepanz/guardian-core";
