## [1.16.0](https://github.com/josepanz/guardian/compare/v1.15.0...v1.16.0) (2026-12-31)

### Features

* **captcha-widget:** estados verificando y completo con spinner y escudo, tiempo mínimo y pie opcional por sitio ([5567b37](https://github.com/josepanz/guardian/commit/5567b371099c7f7bf86340ae97353b494e472e30))
* **captcha:** un sitio no puede exigir captcha en el login propio sin admitir el host de la login-ui ([b5c13fa](https://github.com/josepanz/guardian/commit/b5c13fa23f021407e6900420cb9be1fa0631b0bf))
* **config:** TRUSTED_PROXIES acepta cloudflare (rangos publicados) para PaaS con Cloudflare delante ([2aae4a9](https://github.com/josepanz/guardian/commit/2aae4a981655df5b256fa7bbfe5d4b7cffed053d))
* **oauth:** token-exchange con varias audiencias, freno de atestación por fallos y DPoP en el cliente ([743278a](https://github.com/josepanz/guardian/commit/743278a0ed8a9fac94a81ecf5b1282747e83492c))

## [1.15.0](https://github.com/josepanz/guardian/compare/v1.14.0...v1.15.0) (2026-12-31)

### Features

* **auth-server:** grant de atestación de app para tokens de cliente sin usuario ([8b6ffa7](https://github.com/josepanz/guardian/commit/8b6ffa768bace405fa46dc12a7aff9483af9d44f))
* **auth-server:** token-exchange agrega el issuer a aud cuando el scope trae openid ([2e788ae](https://github.com/josepanz/guardian/commit/2e788ae8ce40e503dca2144ade122c71b5e4262c))
* **auth-server:** token-exchange rechaza tokens por atestación de app ([5769879](https://github.com/josepanz/guardian/commit/5769879dadb2ef203a8f40c5139494f40a846c81))
* **client:** estrategia appAttestation y solicitud del token por atestación de app ([823a759](https://github.com/josepanz/guardian/commit/823a759de58939deefc05cb91cee2b2c28cad443))
* **core:** TTL mínimo configurable del access token y lectura tipada de los claims de atestación ([e145dc1](https://github.com/josepanz/guardian/commit/e145dc1188c77924d46f134d2ad2015c13668a50))

### Bug Fixes

* **client:** quitar regex polinomial al normalizar baseUrl; test de atributos determinista ([03f099d](https://github.com/josepanz/guardian/commit/03f099dafaae7341e73fc97a1b50a913d67a841c))

## [1.14.0](https://github.com/josepanz/guardian/compare/v1.13.0...v1.14.0) (2026-12-31)

### Features

* **admin-console:** cargar y reemplazar la secreta del proveedor gateway ([e26cb4e](https://github.com/josepanz/guardian/commit/e26cb4eeb985d2cd0a6522dba5688460af2d8144))
* **auth-server:** endpoint con step-up para reemplazar la secreta del proveedor gateway ([80a3ed8](https://github.com/josepanz/guardian/commit/80a3ed8dc301bc0c34fb76e80be9af581ba390c4))
* **captcha-widget:** tema, tamaño e idioma del proveedor en la página host ([b1561f9](https://github.com/josepanz/guardian/commit/b1561f91483204117338c840a55936d77ae67ea5))
* **seed:** plazos configurables de la transacción del seed ([8e3a79f](https://github.com/josepanz/guardian/commit/8e3a79f42a15aa251f2ea7dd0c5b55e59a40ec1d))

### Bug Fixes

* **auth-server:** POST y PATCH de captcha-sites exigen step-up cuando traen gatewaySecret ([70f3eb2](https://github.com/josepanz/guardian/commit/70f3eb263c7b4accb21154b015eef34b56fbc125))

## [1.13.0](https://github.com/josepanz/guardian/compare/v1.12.1...v1.13.0) (2026-12-30)

### Features

* **admin-console:** diseño sobrio, apariencia, etiquetas de estado y cargas ([86e7e09](https://github.com/josepanz/guardian/commit/86e7e09c5c89da5ca882c60b920b5d4b7e88810c))
* **admin-console:** observabilidad de captcha en la consola ([1042a03](https://github.com/josepanz/guardian/commit/1042a037ebc00b2585cdfd65b3ef821e06350d2b))
* **auth:** campo señuelo opcional en login, registro y reset ([da13967](https://github.com/josepanz/guardian/commit/da13967d7cfe9105e6ddcee2a608d5c24557f7e3))
* **captcha:** observabilidad de eventos, métricas y contrato para el widget ([74088dc](https://github.com/josepanz/guardian/commit/74088dc33a9c04957e2888abcc14311a2d4ca052))
* **core:** cdata en GCT-1 y opciones de acción, hostnames y failMode en siteverify ([59068fe](https://github.com/josepanz/guardian/commit/59068fe94c5a295a8ee05a70d0865d815ea558ee))
* **java:** siteverify con política de captcha, cdata en GCT-1 y fail-mode en Spring ([08f15d1](https://github.com/josepanz/guardian/commit/08f15d17c1cad21f780d0dc135b3c3ace2cde4e1))
* **login-ui:** estado del captcha, envío con espera, señuelo y diseño sobrio ([4542ca3](https://github.com/josepanz/guardian/commit/4542ca3ca0b3fc3e56e01943ee2d246673f18039))
* **nestjs,express:** acción y failMode por ruta en el guard de captcha ([904c360](https://github.com/josepanz/guardian/commit/904c360e113d10e57a4e076cbd1640a6b16fe5d4))
* **widget:** proveedor en la página host, callbacks por nombre y cdata ([1f04f1b](https://github.com/josepanz/guardian/commit/1f04f1b292a00cc90f57ea27fa8bb13b79b95904))

### Bug Fixes

* **login-ui:** no repetir a la vista el aviso de captcha verificado ([8717ba3](https://github.com/josepanz/guardian/commit/8717ba3bafbc4646fec20a411dd3671aa12e4497))
* **widget:** el script del proveedor en modo host se arma solo con la URL oficial ([5ef46f0](https://github.com/josepanz/guardian/commit/5ef46f085f0981da8b0f7172e08f862a590b027e))

## [1.12.1](https://github.com/josepanz/guardian/compare/v1.12.0...v1.12.1) (2026-12-24)

### Bug Fixes

* **auth-server:** el token exchange conserva acr, amr y auth_time del token propio ([5744199](https://github.com/josepanz/guardian/commit/57441998fedb88b4f68007ddd854e8737d90a16e))

## [1.12.0](https://github.com/josepanz/guardian/compare/v1.11.0...v1.12.0) (2026-12-23)

### Features

* **admin-console:** control de autoregistro en la pantalla del tenant ([b93f5ec](https://github.com/josepanz/guardian/commit/b93f5ecd4497fe2e4758c3607f511629b965f0e0))
* **admin-console:** diff de la auditoria de datos al estilo GitHub con resumen y contraste AA ([7be55ff](https://github.com/josepanz/guardian/commit/7be55ff01481572da20f078a111126eae1096401))
* **admin-console:** elegir los permisos del rol del catalogo y nombrar el permiso inexistente ([2b5f1ce](https://github.com/josepanz/guardian/commit/2b5f1ce2bf6d4444edf824d0eed38ebd490ca5f0))
* **admin-console:** pantalla Atributos, formularios generados y CSV de personas ([1a9a99e](https://github.com/josepanz/guardian/commit/1a9a99e03ce43da1017f335adc68ed7c72276752))
* **auth-server:** atributos extensibles por tenant en API admin, autoservicio, tokens y webhooks ([be1f045](https://github.com/josepanz/guardian/commit/be1f0458a3f451b37eae3eec4087b35e2319b392))
* **auth-server:** migraciones de atributos extensibles y contrato de lectura guardian_api ([3f7fa25](https://github.com/josepanz/guardian/commit/3f7fa2559abf5243dbfd1e0fbf03ddd5f8631c6c))
* **auth-server:** propaga ui_locales del authorize como lang hacia login-ui ([70ec277](https://github.com/josepanz/guardian/commit/70ec2777a53bdb00310f3942257f4860f9fc18bc))
* **auth-server:** razones cerradas en la validacion de la URL de un webhook ([d5b187c](https://github.com/josepanz/guardian/commit/d5b187c2d3c35a4254a2ef4fdd3a4902701517ec))
* **core:** acceso tipado a los atributos extensibles del token en core, express, nestjs y react ([fd04d38](https://github.com/josepanz/guardian/commit/fd04d3818f5489d55a0a43c4aa95ff2818352376))
* **deploy:** Cross-Origin-Embedder-Policy credentialless en las UIs ([2579dac](https://github.com/josepanz/guardian/commit/2579dac1b14d29ccea79a5932a81e06d73d22e13))
* **examples:** receptor de webhooks que mantiene una tabla espejo verificando GRS-1 ([63dec8c](https://github.com/josepanz/guardian/commit/63dec8c84cd12da6cfd2437f7084c1f8621d0773))
* **login-ui:** datos adicionales editables por la persona en Mi cuenta y en el alta ([8549060](https://github.com/josepanz/guardian/commit/854906033ab21ede1f220134133b17d73e21f025))

### Bug Fixes

* **admin-console:** 'operando sobre' muestra nombre y slug del tenant, no su id ([7c55815](https://github.com/josepanz/guardian/commit/7c558157ca50136de4f40c4150bed064dd7f8366))
* **admin-console:** el aviso de borrar un API client queda visible en la lista ([fd26144](https://github.com/josepanz/guardian/commit/fd26144ff6d7be518c4037f08ab8130cc368cf9f))
* **admin-console:** el aviso de borrar un ruleset de email queda visible en la lista ([4a732a9](https://github.com/josepanz/guardian/commit/4a732a93141ce6c1ca4839ee228d015c2efb5665))
* **admin-console:** el aviso de guardar la politica de alias o los duenos sobrevive a la recarga ([eb5c309](https://github.com/josepanz/guardian/commit/eb5c309ddc11e235f2b262ef8f51f12db64b0c34))
* **admin-console:** el diff de auditoria de datos se abre en un dialogo accesible ([9ea7afb](https://github.com/josepanz/guardian/commit/9ea7afb1ec75063cd9f7e77a171432fa80ca7f95))
* **admin-console:** el historial de webhooks muestra el estado HTTP real del receptor ([9c41c45](https://github.com/josepanz/guardian/commit/9c41c45e256cd80735d93ea8bb31420d1a42a185))
* **admin-console:** etiquetas legibles para las acciones de aprobacion ([181aecf](https://github.com/josepanz/guardian/commit/181aecf5e156b96e98ba116b7a3f86307c71284e))
* **admin-console:** la barra superior no se estira en las pantallas cortas ([18a69a8](https://github.com/josepanz/guardian/commit/18a69a8bd962b90d3fa29a02cd39f507362078b9))
* **admin-console:** la exportacion CSV reintenta con espera ante un 429 ([08db3d8](https://github.com/josepanz/guardian/commit/08db3d8e7cf0f66eba699a051760a60e87eb7222))
* **admin-console:** la lista de roles informa el resultado de guardar permisos y del ciclo de vida ([0bdb63f](https://github.com/josepanz/guardian/commit/0bdb63fe03ee477279f673297896a1029417660b))
* **admin-console:** las listas paginadas no mezclan paginas al cambiar de filtro ([51c287a](https://github.com/josepanz/guardian/commit/51c287a24afc2da697baef2719d34d64ff5b0838))
* **admin-console:** los titulos de tablas muestran el nombre del tenant, no su id ([9460e66](https://github.com/josepanz/guardian/commit/9460e66820ed66a05c89333f15642f210e0da4d7))
* **admin-console:** responsive con tablas en contenedor con scroll y menu en tira ([2aa067a](https://github.com/josepanz/guardian/commit/2aa067ad65e5d93d7c5bd1a57ecd00bf54223577))
* **admin-console:** sin duplicar la etiqueta de ayuda del selector de permisos ([d0e5ddc](https://github.com/josepanz/guardian/commit/d0e5ddc511a720257ba16d2fdb2871b4496833ee))
* **auth-server:** abortar el arranque si la master key cargada no coincide con el KCV registrado ([51f335c](https://github.com/josepanz/guardian/commit/51f335c418e8dc5b296f4be1063fd5ab5a19e8c3))
* **auth-server:** aprobar un pedido de doble control exige MFA reciente en toda accion ([5d2fe3a](https://github.com/josepanz/guardian/commit/5d2fe3ac8b0965fafe1a84503e6237542d72d2e2))
* **auth-server:** el callback de federacion sin binding no consume la transaccion ([c044289](https://github.com/josepanz/guardian/commit/c04428942ca85fc404c9f68e8e41aa94943fd707))
* **auth-server:** el cliente m2m del seed lleva scopes utiles para client_credentials ([a7c5f24](https://github.com/josepanz/guardian/commit/a7c5f248f5238121faeac8647fbdc1ac085c600d))
* **auth-server:** el doble control vuelve a pendiente si el ejecutor falla al aprobar ([2804836](https://github.com/josepanz/guardian/commit/280483616f80a6db5a6cbaab1e15128b3b290147))
* **auth-server:** el proveedor console escribe el contenido del mensaje fuera de produccion ([9f83bf2](https://github.com/josepanz/guardian/commit/9f83bf23f6266394139362b7546b2d7feaecd7b7))
* **auth-server:** la allowlist de salida respeta el puerto y el breaker se aisla por tenant ([3b1443b](https://github.com/josepanz/guardian/commit/3b1443b2e6a15f3aef61d7e648bd0106d4c6741e))
* **auth-server:** la recuperacion y el registro no revelan por tiempo si la cuenta existe ([1ccf488](https://github.com/josepanz/guardian/commit/1ccf488fb72e3be5f1db60d6cf6b84a3431b3c15))
* **auth-server:** la redaccion de la auditoria de datos conserva las columnas wrapped ([52be4ef](https://github.com/josepanz/guardian/commit/52be4efc82270e5334949761186cac873e398985))
* **auth-server:** la saturacion transitoria de la base responde 503 reintentable ([4d13dfd](https://github.com/josepanz/guardian/commit/4d13dfd208099900f63bd47f077e5c87db3c9d77))
* **auth-server:** permite reactivar o eliminar un tenant suspendido ([fe6121f](https://github.com/josepanz/guardian/commit/fe6121f3cee37d0642e7fcadce789380343e468d))
* **auth-server:** responder 400 a los JSON muy anidados y a los NUL en cuerpo o URL ([99fc84a](https://github.com/josepanz/guardian/commit/99fc84aa8f37721f5031807cbbecff944d626708))
* **ci:** gitleaks admite las credenciales de demo del recorrido y CodeQL limpio ([d1e4e1e](https://github.com/josepanz/guardian/commit/d1e4e1e3b715f1ed2d6c1afa6506618f27619321))
* **core:** la firma GRS-1 conserva el orden de los valores repetidos de la query ([de46c01](https://github.com/josepanz/guardian/commit/de46c011a24b50b926b3f90df1b0e53dbe716dfd))
* **core:** tope de 256 MiB y limitador global para verificar hashes heredados ([078697c](https://github.com/josepanz/guardian/commit/078697c3e4a391ddf1f3de7da8c6030fc5947c2f))
* **login-ui:** cerrar sesion separado del cambio de contrasena y lista de sesiones al instante ([08d49e2](https://github.com/josepanz/guardian/commit/08d49e22e6b3dd510f80b5cbdf0e648425649b3f))
* **login-ui:** el perfil de Mi cuenta parte los textos largos y evita el scroll horizontal en móvil ([25a20f2](https://github.com/josepanz/guardian/commit/25a20f28988d18a1defe8107c1636d137381bb75))
* **login-ui:** los enlaces de aviso en Mi cuenta tienen estilo de boton sin subrayado ([ffaff55](https://github.com/josepanz/guardian/commit/ffaff55fae8226640b723ae09350dd786a29cc34))
* **login-ui:** no ofrece crear cuenta si el tenant no tiene autoregistro ([fa447f8](https://github.com/josepanz/guardian/commit/fa447f835ecb943402b0f82590bdf3df16241513))
* **login-ui:** selector de idioma y enlaces que conservan la interaccion ([6642b0d](https://github.com/josepanz/guardian/commit/6642b0d660a524140cd9891534e895db2cf208bc))

## [1.11.0](https://github.com/josepanz/guardian/compare/v1.10.0...v1.11.0) (2026-12-22)

### Features

* **auth-server:** eventos de webhook user.disabled, user.enabled y role.changed ([cd4860f](https://github.com/josepanz/guardian/commit/cd4860f928ebc23fc870324393c3693981e16695))
* **deploy:** chart de Helm con topologias split y standalone ([4d7edc8](https://github.com/josepanz/guardian/commit/4d7edc880e6fad7dcf3901bc0e1c448ce3a450d9))
* **deploy:** compose standalone con Postgres y secretos por archivo ([7ac6b7d](https://github.com/josepanz/guardian/commit/7ac6b7d3f6bef7318b8eb92306591c94377f6b96))
* **deploy:** tag de imagen automatico y TRUSTED_PROXIES en render y fly ([70ebeb8](https://github.com/josepanz/guardian/commit/70ebeb858e2d68b358c8cc7e56da1f4ce6578df8))
* **java:** firma GPG opcional y bundle para Maven Central ([29a31f3](https://github.com/josepanz/guardian/commit/29a31f3051cc7660a16fac77b7b959eb06a6423b))

### Bug Fixes

* **auth-server:** bloquear SSRF por resolucion DNS en la salida HTTP ([6d80b19](https://github.com/josepanz/guardian/commit/6d80b191830cf5cb3869cd156555ca5c422aad22))

## [1.10.0](https://github.com/josepanz/guardian/compare/v1.9.0...v1.10.0) (2026-12-21)

### Features

* **admin-console:** edición genérica de fuentes sin plantilla y permisos del cliente (20f) ([ebf2a27](https://github.com/josepanz/guardian/commit/ebf2a2774bec009419cbcc36f56bacbf2fb15eb7))
* **admin-console:** formulario de atestación de app del cliente nativo (20c) ([9f9afd3](https://github.com/josepanz/guardian/commit/9f9afd381ea20070e70f671ed7dc0f8d9665553b))
* **admin-console:** importar usuarios desde JSON con simulación (es/en/pt) ([9ed16fb](https://github.com/josepanz/guardian/commit/9ed16fbf4cdafba99e390a25024ab7e4bf0cfc57))
* **admin-console:** MFA por rol, acceso de clientes, permisos M2M y edición de fuentes (20e) ([409487c](https://github.com/josepanz/guardian/commit/409487c27918e6640608765736045d780686b57d))
* **admin-console:** session.revoked en el selector de eventos de webhook ([12a9f54](https://github.com/josepanz/guardian/commit/12a9f54240dde075e0f3a07e20a7d211ff5397a1))
* **auth-server:** atestación de app con Play Integrity y App Attest en el login nativo (20c) ([212dfb3](https://github.com/josepanz/guardian/commit/212dfb3b84257a930a2d2bc06c5848c8a8da15ca))
* **auth-server:** evento de webhook session.revoked en todos los caminos de revocación ([74a82f5](https://github.com/josepanz/guardian/commit/74a82f567e9e175d4f4d31d0a5c14e9ff7ce74af))
* **auth-server:** FEDERATION_BINDING_MISMATCH como evento de auditoría (es/en/pt) ([c5a845c](https://github.com/josepanz/guardian/commit/c5a845c22c5b2af2b905e7802a5d55fa64e46a37))
* **auth-server:** importación masiva de usuarios con hashes heredados (POST users/import) ([f10dce8](https://github.com/josepanz/guardian/commit/f10dce8bc25aac249d0016f563e2974a44080e03))
* **auth-server:** interacción OAuth ligada al navegador y avisos tras los términos (20d) ([f24a179](https://github.com/josepanz/guardian/commit/f24a179b7aa612d258de653e9c65509eb7449306))
* **auth-server:** login nativo sin navegador con PKCE y id_token de Google y Apple (20b) ([94cddc1](https://github.com/josepanz/guardian/commit/94cddc13e1d79ce54366bbfc64da2898811c4cf4))
* **auth-server:** métricas OpenTelemetry del despachador de webhooks (20f) ([f8d03de](https://github.com/josepanz/guardian/commit/f8d03de5752cb13f00813673dc7369ee2cc4df1c))
* **auth-server:** notificaciones server-to-server de Apple (20d) ([f4d0d8f](https://github.com/josepanz/guardian/commit/f4d0d8fdb4f50ce354b32e18f33926808c1a448b))
* **auth-server:** permisos de recursos asignados a un cliente en solo lectura (20f) ([39019ab](https://github.com/josepanz/guardian/commit/39019ab07c2464e6f2aeb14c17f746a531619ac6))
* **auth-server:** permisos de recursos para clientes M2M y cabos de clientes (20e) ([dd86250](https://github.com/josepanz/guardian/commit/dd862503a3e63295f12df1d227b4b68216e9bd58))
* **auth-server:** seed de clientes OAuth de ejemplo web, spa, native y m2m (20f) ([55f4241](https://github.com/josepanz/guardian/commit/55f4241c3974d33f01f9a6d5646203fe655c4323))
* **core-java:** verificador de webhooks con firma GRS-1 y deduplicación por evento ([364409a](https://github.com/josepanz/guardian/commit/364409a829eceaafcd9768000515dc1e86e96591))
* **core:** verificar hashes heredados (bcrypt, PBKDF2, scrypt) con rehash a Argon2id ([54f6971](https://github.com/josepanz/guardian/commit/54f6971fa2d99310892b9954c01082fa2d13f0c8))
* **login-ui:** botón de federación con nombre si hay varias fuentes del mismo proveedor (20e) ([7ff4093](https://github.com/josepanz/guardian/commit/7ff409358a27172bc5b63152d30f361ba53518d9))
* **login-ui:** consentimiento a mano navega a términos y avisos tras aceptarlos (20d) ([9cd7cb3](https://github.com/josepanz/guardian/commit/9cd7cb3f915319d0d20355070192482748fb7205))

### Bug Fixes

* **auth-server:** contador de App Attest como BIGINT (uint32) (20d) ([321d56b](https://github.com/josepanz/guardian/commit/321d56bfc8f69fefaf19f4031314f2bef66736c5))
* **auth-server:** reglas nuevas de typescript-eslint 8.76 (optional chain y aserciones) ([d74a851](https://github.com/josepanz/guardian/commit/d74a851ffcd1f64c96a098ff12fabb99a2f474bd))
* **auth-server:** sin fuente del emisor nunca se sincroniza el usuario (jwt-bearer y token-exchange) ([9097fcc](https://github.com/josepanz/guardian/commit/9097fcca7dbdc1a3f3db0cc898366525d5868734))

## [1.9.0](https://github.com/josepanz/guardian/compare/v1.8.0...v1.9.0) (2026-12-21)

### Features

* **admin-console:** pantalla de documentos legales con versiones, personas y CSV (19d) ([0bb57b0](https://github.com/josepanz/guardian/commit/0bb57b001aacb2cffd3979adb423c66194730e63))
* **admin-console:** plantillas de Google y Apple en fuentes de identidad (19c) ([ac0708b](https://github.com/josepanz/guardian/commit/ac0708b759e2366d35eb93b109f66c40bfa4b815))
* **admin-console:** tipo de aplicación nativa y validación en vivo de redirects (19b) ([174b5d5](https://github.com/josepanz/guardian/commit/174b5d5a616c29376735a24ace96d65a98bf58c7))
* **auth-server:** aceptación de términos en el login y evento consent.accepted (19d) ([2f14f7d](https://github.com/josepanz/guardian/commit/2f14f7d8f85bf11fbf2b0d86c255ebf236f309aa))
* **auth-server:** clientes nativos con redirect de esquema propio y loopback (RFC 8252, 19b) ([8a34b7d](https://github.com/josepanz/guardian/commit/8a34b7dab52fc935f499ec312093f0b3cd34dc33))
* **auth-server:** login con Google y Apple sobre la federación OIDC (19c) ([62e7015](https://github.com/josepanz/guardian/commit/62e70155026951b9300e8d181ccbd175692f7672))
* **login-ui:** botones Continuar con Google y con Apple (19c) ([f2086cc](https://github.com/josepanz/guardian/commit/f2086ccad4120d620a4e0eefe40b49f988f52249))
* **login-ui:** la denegación del consentimiento vuelve al esquema propio de una app nativa (19b) ([655651c](https://github.com/josepanz/guardian/commit/655651cc51945c11e921040dbf668f9f45d630ab))
* **login-ui:** pantalla de aceptación de términos, casillas en el alta y Mi cuenta (19d) ([8bf87bc](https://github.com/josepanz/guardian/commit/8bf87bc0304fee8614f06e8da8f0f5ab8e3ee288))

### Bug Fixes

* **auth-server:** ligar el state de federación al navegador contra login CSRF ([0b6d420](https://github.com/josepanz/guardian/commit/0b6d4202ab695bccd0080627658d1cd7de101476))

## [1.8.0](https://github.com/josepanz/guardian/compare/v1.7.0...v1.8.0) (2026-12-21)

### Features

* **admin-console:** eventos de webhook por catálogo, entregas, reentrega y prueba ([7cb3a45](https://github.com/josepanz/guardian/commit/7cb3a450f2d1e19027f1c57ffb745208270fc401))
* **admin-console:** pantalla Recursos (APIs) con catálogo y asignación a roles ([8dd29e9](https://github.com/josepanz/guardian/commit/8dd29e92c1af5e098e01d9d4fd5feabce6595d94))
* **admin-console:** sección MFA en clientes OAuth y factores/rol en tenants ([3d670e8](https://github.com/josepanz/guardian/commit/3d670e8fbe58dfbe73437ba80b0c0a69df245f3f))
* **auth-server:** eventos de negocio por webhook con outbox, despachador y reentrega ([3e49d73](https://github.com/josepanz/guardian/commit/3e49d737db9f9e272355ed3f2817356ec2fc57a6))
* **auth-server:** modo un solo servicio con UIs estáticas y migración/seed al arrancar (oleada 18d) ([7654e9f](https://github.com/josepanz/guardian/commit/7654e9f18973f4ad62254094f0228fd5e2b46255))
* **auth-server:** política MFA por cliente OAuth además de tenant y rol ([97d7d76](https://github.com/josepanz/guardian/commit/97d7d76a3ed0250d19fe03cd6ba5d4c97e100d87))
* **auth-server:** recursos (APIs) con catálogo de permisos y claim permissions por recurso ([9672060](https://github.com/josepanz/guardian/commit/9672060aefaa437e2ae996aff0713a87182abb1c))
* **auth-server:** recursos y permisos de aplicación declarativos en guardian-seed ([2b5e7b1](https://github.com/josepanz/guardian/commit/2b5e7b11d99751b9f41c1b2eb0de3cd700251fae))
* **core-node:** verifyWebhook para recibir eventos con firma GRS-1 y deduplicación por id ([c00d322](https://github.com/josepanz/guardian/commit/c00d322c9029a91213d5adbd03f46c8c28c2d013))
* **core:** permisos de recurso y audiencia en la política de acceso ([bc9b49f](https://github.com/josepanz/guardian/commit/bc9b49fc6f8767287c02d94486ea44b6e80a8c53))
* **deploy:** imagen guardian-standalone en un solo servicio y manifiestos para PaaS (oleada 18d) ([c32816c](https://github.com/josepanz/guardian/commit/c32816cfd81f0705257ab2b50f0302f31651dccb))
* **express:** requireResourcePermissions valida aud y permisos del recurso ([b3a7a78](https://github.com/josepanz/guardian/commit/b3a7a7834f91eecad9c067c8329c3c16259c5ee8))
* **java:** permisos de recurso en core y en [@guardian](https://github.com/guardian)Authz.hasResourcePermission ([ac4a0b4](https://github.com/josepanz/guardian/commit/ac4a0b4db5140090fc5855b7936b0cf388e2cceb))
* **nestjs:** @RequireResourcePermissions valida aud y permisos del recurso ([5fc6155](https://github.com/josepanz/guardian/commit/5fc6155f374f8499e8332a7f044944206133dcad))
* **node:** NOTIFY_SMS_PROVIDERS=none apaga el canal SMS y quita el factor sms (oleada 18f) ([6176555](https://github.com/josepanz/guardian/commit/6176555426408691a2e82852bb583860c553c7f3))

### Bug Fixes

* **auth-server:** admin-resources en el catálogo de pantallas (versión 5) ([2d90121](https://github.com/josepanz/guardian/commit/2d90121523b54f6931aaa787cca40d0afd706d8d))
* **auth-server:** el claim permissions prioriza al usuario sobre la rama M2M ([c97e39d](https://github.com/josepanz/guardian/commit/c97e39d13f36e6dcbb3657582fa4916c8d3c3cb5))
* **deploy:** imagen de migración sobre distroless y Job con el usuario nonroot ([6f92049](https://github.com/josepanz/guardian/commit/6f920498873d68d0ba3346cac6de53875736169a))
* **deploy:** imagen standalone sobre distroless como el auth-server ([513149c](https://github.com/josepanz/guardian/commit/513149c18baa7b19b7aed3e308cc1b373d9c0c51))

## [1.7.0](https://github.com/josepanz/guardian/compare/v1.6.0...v1.7.0) (2026-12-18)

### Features

* **admin-console:** editor de escalada por volumen del captcha con i18n es/en/pt ([ff0ea33](https://github.com/josepanz/guardian/commit/ff0ea330c2f16831b490d0c89220b93738f8e76e))
* **auth-server:** escalada por volumen del captcha, endurecer sin bajar y cupo de failover ([e969206](https://github.com/josepanz/guardian/commit/e969206c2bad63483c4aff56ab3a8d2a41da1068))
* **captcha-widget:** manejar 429 con Retry-After y reintentar al vencer la espera ([b729a4b](https://github.com/josepanz/guardian/commit/b729a4bdc8e81e5ecf69613927ede23e076e4d50))

### Bug Fixes

* **admin-console:** aviso de escalada sin gateway como ayuda y no como alerta ([c48e93c](https://github.com/josepanz/guardian/commit/c48e93c9fe32ecb62371d1750bd1e75b93d2b332))
* **auth-server:** contar un intento por emisión y registrar el bloqueo por volumen una sola vez ([870d58e](https://github.com/josepanz/guardian/commit/870d58ed8bda13a0ea5f195ec7654d2006702327))

## [1.6.0](https://github.com/josepanz/guardian/compare/v1.5.0...v1.6.0) (2026-12-17)

### Features

* **admin-console:** alias, dueños, motivo y flujos propios de reglas de email ([1d52415](https://github.com/josepanz/guardian/commit/1d524150e7d42cc5d4be0670994850ac3e586d61))
* **admin-console:** captcha con verificados, gracia al rotar, límite por sitio y datos del cliente ([2889979](https://github.com/josepanz/guardian/commit/288997910d21a12113d5f4c480fbd7f3cf9b2261))
* **auth-server:** alias, motivo, dueños y flujos propios en las reglas de email ([9db22a4](https://github.com/josepanz/guardian/commit/9db22a4f458dd0ae1b65709be74a1cd07b015af5))
* **auth-server:** validación del proveedor, failover, métricas y datos opcionales del captcha ([d27739a](https://github.com/josepanz/guardian/commit/d27739a23198663fe891cb5c650f8515ed6f6bfe))
* **captcha-widget:** informa el fallo del proveedor externo y renderiza con acción y cdata ([0f6f385](https://github.com/josepanz/guardian/commit/0f6f385e31070f21149f69fe55cb8446e32dfc13))
* **core-java:** matchedBy y canonicalEmail en EmailRulesDecision ([3dd0e49](https://github.com/josepanz/guardian/commit/3dd0e498c600c8c29ce79a9f75cb6a78c81fa791))
* **core-node:** matchedBy y canonicalEmail en la decisión de reglas de email ([f835713](https://github.com/josepanz/guardian/commit/f835713279ad11a310cf9c5e8227f32c364e5a1f))

## [1.5.0](https://github.com/josepanz/guardian/compare/v1.4.0...v1.5.0) (2026-12-15)

### Features

* **admin-console:** pantalla de reglas de email (rulesets, reglas, probar, importar y exportar) ([e2b1192](https://github.com/josepanz/guardian/commit/e2b1192574c8ab67769e77b5ebe2631042b647a6))
* **admin-console:** pestañas de eventos, analytics e integración en el sitio de captcha ([b371aee](https://github.com/josepanz/guardian/commit/b371aee5c21136e009f6d2d2fe5288aee9b5bc77))
* **admin-console:** tutoriales guiados, ayudas contextuales, exportar CSV y duplicar rol ([d4b442e](https://github.com/josepanz/guardian/commit/d4b442e560e59f7c801718cefe7c9ba54dc794e7))
* **auth-server:** avisos de cuenta no bloqueantes y edición del nombre en PATCH /v1/me ([d260a5f](https://github.com/josepanz/guardian/commit/d260a5f24c5be50b6c5a69a60f9965a6d0f4db24))
* **auth-server:** casilla, señales de interacción, eventos y kill switch en el captcha ([b9ce085](https://github.com/josepanz/guardian/commit/b9ce0859a1f8562b0051fc43868bc1d5b34eb70d))
* **auth-server:** reglas de email como servicio (rulesets, API admin y evaluación M2M) ([04eb733](https://github.com/josepanz/guardian/commit/04eb733daa1c29a5b9220265767114487b909734))
* **captcha-widget:** casilla accesible, modos y opciones del widget ([6381879](https://github.com/josepanz/guardian/commit/6381879d133056d79f3e36b456f88d8f17bb9136))
* **core:** cliente de reglas de email con modos, cache, stale-if-error y fail mode ([4417fc1](https://github.com/josepanz/guardian/commit/4417fc1f8a10ee8b40ffa39829258aa0690e954c))
* **core:** modo off|shadow|enforce y clientes permitidos en el pipeline de acceso ([b6334a9](https://github.com/josepanz/guardian/commit/b6334a9a32f2f1b2b8932014b429295cbac50364))
* **express:** modo off|shadow|enforce, with({ allowedClients }) y captcha con modo ([467576f](https://github.com/josepanz/guardian/commit/467576f2c5150d5025140e22468030c490c98c54))
* **java:** cliente de reglas de email y bean opcional en los starters de Spring Boot 2 y 3 ([ac780d6](https://github.com/josepanz/guardian/commit/ac780d62553f2e66a2d7ddd146ffa99c110eb30f))
* **java:** modo off|shadow|enforce y clientes permitidos en servlet y starters Spring ([f2b4f50](https://github.com/josepanz/guardian/commit/f2b4f50e3cba58707812faf58cc52135455ca77d))
* **login-ui:** aviso posterior al login y nombre editable en Mi cuenta ([24aa034](https://github.com/josepanz/guardian/commit/24aa0340969d44f8bcbc4b11b8418a5321ff1ac7))
* **nestjs:** modo por módulo y ruta, @AllowedClients, @OptionalPrincipal y captcha con modo ([dc5a14e](https://github.com/josepanz/guardian/commit/dc5a14ef0b14d45309a6f07731478048e30ac64f))

## [1.4.0](https://github.com/josepanz/guardian/compare/v1.3.0...v1.4.0) (2026-12-13)

### Features

* **auth-server:** sitios de captcha declarativos en guardian-seed (captchaSites) ([bd5213c](https://github.com/josepanz/guardian/commit/bd5213c0522338bb8a27d863d5800aa6223227f4))
* **deploy:** seed.json y destino de secretas en el Job de seed y en compose; hook de Argo CD ([8ec4a72](https://github.com/josepanz/guardian/commit/8ec4a728128363502e195c754d9219a4e6752cba))

### Bug Fixes

* **auth-server:** seed.json opcional en el Job de seed y lint de captchaSites ([e9c3c4d](https://github.com/josepanz/guardian/commit/e9c3c4d2c48a1a053fa69e21a335e08512d59d0e))

## [1.3.0](https://github.com/josepanz/guardian/compare/v1.2.0...v1.3.0) (2026-12-13)

### Features

* **admin-console:** pantalla de configuración por sitio de captcha ([01261d1](https://github.com/josepanz/guardian/commit/01261d1d6019a6f9547ee2ce39fbb5de53fdb1b7))
* **auth-server:** edición segura de la config del captcha (If-Match, reason, keepAnswers, dryRun) ([f9ad1fb](https://github.com/josepanz/guardian/commit/f9ad1fb8b1ffa5fc92d100ab6d51a91499ba44dc))

## [1.2.0](https://github.com/josepanz/guardian/compare/v1.1.0...v1.2.0) (2026-12-13)

### Features

* i18n del admin-console y portugués en todo el toolkit ([#44](https://github.com/josepanz/guardian/issues/44)) ([b75c6ab](https://github.com/josepanz/guardian/commit/b75c6abe4f7990afdcba618a644eb217a2e1d4a6))

## [1.1.0](https://github.com/josepanz/guardian/compare/v1.0.2...v1.1.0) (2026-12-13)

### Features

* **admin-console:** configuración operativa, auditoría de datos y branding ([4cb476d](https://github.com/josepanz/guardian/commit/4cb476dac1931a15895149a7b42aa76b4abe8611))
* **admin-console:** pantallas de administración restantes ([d616ec0](https://github.com/josepanz/guardian/commit/d616ec0fabfc245abe27ca279a3cbc5026cdb8af))
* **auth-server:** administración de clientes oauth, issuers, webhooks, claves y purga ([f1f7b1c](https://github.com/josepanz/guardian/commit/f1f7b1cc18f3a31d8ada40505fce751d2a94eb2b))
* **auth-server:** auditoría de datos por trigger ([90db4a3](https://github.com/josepanz/guardian/commit/90db4a3c8f57bc39875bb066e476613955dda930))
* **auth-server:** borrado lógico uniforme ([4bb3f89](https://github.com/josepanz/guardian/commit/4bb3f895b5cc3b726a19a9d677b731dea350bfb3))
* **auth-server:** branding por api ([7ab5b9f](https://github.com/josepanz/guardian/commit/7ab5b9f86b8b268dafd86bce2aa20abc3329dd58))
* **auth-server:** device authorization grant ([c99d851](https://github.com/josepanz/guardian/commit/c99d8517c7487306c9e5b1088a7ffb838af0a3e6))
* **auth-server:** escrow de verificacion de auditoria al retirar una master key ([7da8698](https://github.com/josepanz/guardian/commit/7da86985d0f3f9769b5b85d86bbdde569ffc03e4))
* **auth-server:** eventos de seguridad con catálogo ([b27233b](https://github.com/josepanz/guardian/commit/b27233ba804d0fac36d5de64180eee7bdfac143e))
* **auth-server:** includeDeleted y restore pendientes de la 14a ([f1e632b](https://github.com/josepanz/guardian/commit/f1e632b4b05664d9d665f9a1886467b9193fdbbf))
* **auth-server:** master key versionada en base con kek externa ([da68771](https://github.com/josepanz/guardian/commit/da68771c8e6a1fb589ae5e91226b8d2c0c06eac0))
* **auth-server:** oleada 14a ([#32](https://github.com/josepanz/guardian/issues/32)) ([f61417c](https://github.com/josepanz/guardian/commit/f61417c060fac93f24f8d112d35e5a6adf6a3154))
* **auth-server:** oleada 14b ([#33](https://github.com/josepanz/guardian/issues/33)) ([ebb8656](https://github.com/josepanz/guardian/commit/ebb8656c75422a879110cc84a22f0f855c43fb1c))
* **auth-server:** oleada 14c ([#34](https://github.com/josepanz/guardian/issues/34)) ([ae69c0d](https://github.com/josepanz/guardian/commit/ae69c0d83b0b5de48ceed0cd3745572508902782))
* **auth-server:** perfiles de firma clásico, híbrido y pq ([8e32cd8](https://github.com/josepanz/guardian/commit/8e32cd862f3ec6ed86e4375609c31208f2aa143b))
* **auth-server:** plantilla de email con screens.email y textos escapados ([b409878](https://github.com/josepanz/guardian/commit/b409878e29d299afd16fcbd52d05afa81d3ded1a))
* **auth-server:** política de login configurable ([c7e62e1](https://github.com/josepanz/guardian/commit/c7e62e19e450a9f8ad02603f9d38d7b3516efd3e))
* **auth-server:** proveedores de notificación configurables ([55346fb](https://github.com/josepanz/guardian/commit/55346fb878a63e8fd50a0d0b7a3d77d6b3b95998))
* **auth-server:** variables GUARDIAN_DATABASE_URL y GUARDIAN_REDIS_URL ([006ecff](https://github.com/josepanz/guardian/commit/006ecff58f0d40acf573948e4355ce7e73c19d06))
* **captcha-widget:** tokens de tema por atributo y entrada headless ([0c4a6f5](https://github.com/josepanz/guardian/commit/0c4a6f546bf7d2fbe8641a4378fc65be46d0c54c))
* **deploy:** seed ejecutable ([6641cba](https://github.com/josepanz/guardian/commit/6641cbaa6106f37978f331315da5ab6f85732dc5))
* **deploy:** seed ejecutado dentro de la imagen en el humo de compose ([7f132d0](https://github.com/josepanz/guardian/commit/7f132d090c722fef52b5fe19e0134b13549732f8))
* **deploy:** tema montable y csp por entorno ([097e82f](https://github.com/josepanz/guardian/commit/097e82fbeb7190b5b1aae6759cc9e9f4e879b4c2))
* **login-ui:** tokens de branding, modo oscuro y personalización por pantalla ([bd4b22a](https://github.com/josepanz/guardian/commit/bd4b22a18c3efb93d499ce0784503d1469e6b9c3))
* oleada 14d ([#35](https://github.com/josepanz/guardian/issues/35)) ([97576e9](https://github.com/josepanz/guardian/commit/97576e938f9b626fce497fd168573f7d1b80be11))
* oleadas 14e y 14f ([#36](https://github.com/josepanz/guardian/issues/36)) ([8b345bd](https://github.com/josepanz/guardian/commit/8b345bd4486bf274ae73cc0bc52090d8e22e6a95))
* **react:** color de texto legible y modo solo variables en applyBranding ([072fe34](https://github.com/josepanz/guardian/commit/072fe34e434feb04b5a89752926d2be3d8848b7f))
* **react:** hooks headless de las pantallas y applyBranding ([be519ca](https://github.com/josepanz/guardian/commit/be519cabb2b48a184e8f775c187a5fd31b635afc))

### Bug Fixes

* **admin-console:** e2e de auditoría exacto, url segura del logo y recorte lineal en el widget ([ff4e1b9](https://github.com/josepanz/guardian/commit/ff4e1b928a2e7921ff582a94e2c13835e7e85e58))
* **auth-server:** radio acotado en la plantilla de email ([2b0da1e](https://github.com/josepanz/guardian/commit/2b0da1e687f4addb9c487fe06368c7194b88f594))
* **core:** tipos del verificador de perfiles y del test cruzado ([9e0a8cf](https://github.com/josepanz/guardian/commit/9e0a8cf3811837c63d2b54d8ecaa4779c3f7458b))
* **java:** captcha falla cerrado y warning de DPoP sin store de jti ([874c337](https://github.com/josepanz/guardian/commit/874c33705e6459a90de9ceecb3bf4408d8c63a20))

## [1.0.2](https://github.com/josepanz/guardian/compare/v1.0.1...v1.0.2) (2026-12-12)

### Bug Fixes

* **deploy:** imagenes base en debian 13 y sin excepciones de trivy ([ff9fc9f](https://github.com/josepanz/guardian/commit/ff9fc9f065ef953e6750ed1f786d74984da98b46))
* **pq:** migra a bouncy castle 1.87 ([f198c54](https://github.com/josepanz/guardian/commit/f198c54cf1bfb25356470b204974fff36325cc0e)), closes [#17](https://github.com/josepanz/guardian/issues/17)

## [1.0.1](https://github.com/josepanz/guardian/compare/v1.0.0...v1.0.1) (2026-12-12)

### Bug Fixes

* **ci:** publica 0.0.0-SNAPSHOT en mavenLocal para los ejemplos tras el release 1.0.0 ([62fb1ef](https://github.com/josepanz/guardian/commit/62fb1ef608f8d327b90d9df46ab44c04dfe966fb))
* **core:** recorte lineal de OWS en GRS-1 y de la barra final en BFF sin regex con retroceso ([0511521](https://github.com/josepanz/guardian/commit/0511521f379d09dbb3852afde6bc270c8f9f6f06))
* **spec:** fija cryptography 51.0.1 en el generador de vectores ([ea74c5b](https://github.com/josepanz/guardian/commit/ea74c5b3d8b982152946d93a7e3e5a554bddcb94))

## 1.0.0 (2026-12-12)

### Features

* **adapters:** filtros servlet con modo remoto, feed y verificacion de cnf ([0d769a4](https://github.com/josepanz/guardian/commit/0d769a45aacc67f77e6cb863d72d40fa6941f864))
* **adapters:** guardian-client con estrategias, token manager single-flight e interceptor OkHttp ([b874fb4](https://github.com/josepanz/guardian/commit/b874fb4611f0139ea766744457b194cb7b77ed1e))
* **adapters:** GuardianFilter para jakarta.servlet ([73a86f2](https://github.com/josepanz/guardian/commit/73a86f2fdc4601cd6341a4194db251f932045879))
* **adapters:** GuardianFilter para javax.servlet con pipeline, scopes y step-up ([b1675d7](https://github.com/josepanz/guardian/commit/b1675d7eb67b3e42227a790f35b45667ca0e660b))
* **adapters:** helper bff para nestjs y express con sesion, csrf y refresh ([f966eea](https://github.com/josepanz/guardian/commit/f966eeaca8361d0369e11dd1e66621633f850410))
* **adapters:** starter de Spring Boot 2.7 con autoconfig, Spring Security, step-up y captcha ([4f47fcc](https://github.com/josepanz/guardian/commit/4f47fccdf08316c3d7fc598eb7dd20b4ea5a4ef9))
* **adapters:** starter de Spring Boot 3.x con autoconfig, Spring Security, step-up y captcha ([8293c44](https://github.com/josepanz/guardian/commit/8293c444d6b546955ad544dcfe008aef6e519c95))
* **adapters:** starters spring con modo remoto por defecto, feed sse y cnf ([8875508](https://github.com/josepanz/guardian/commit/8875508f930cce467bc18d70212975318126dc67))
* **admin-console:** consola de administración con sesión BFF y secretos de una sola vez ([e5cdd52](https://github.com/josepanz/guardian/commit/e5cdd522d4588afca071a287c88bdf467c817a42))
* **auth-server:** api client unificado, credenciales m2m rotables y feed de revocaciones ([0eb3cfa](https://github.com/josepanz/guardian/commit/0eb3cfa5d627562b1fcdbe65619a2e001674592a))
* **auth-server:** authorize con pkce, interacciones, grants, introspección, par, userinfo y logout ([a027d1c](https://github.com/josepanz/guardian/commit/a027d1cf0c4647a0fc33f76debb03014524d4e68))
* **auth-server:** autoservicio de cuenta, passkey como primer factor, MFA federado y API de consola ([d46e4c7](https://github.com/josepanz/guardian/commit/d46e4c732f01310f71fa5d96e1fc09ca1fa30ad4))
* **auth-server:** csrf y origin antes del captcha y contador de fallos en redis con fallback a db ([1c5fbd8](https://github.com/josepanz/guardian/commit/1c5fbd88d231250d2dfa089237bb941929c9ccad))
* **auth-server:** endpoint credentials/verify con la cadena de autenticacion de clientes ([c545bea](https://github.com/josepanz/guardian/commit/c545beae975c40dfb97797dedb6eb625ab36d251))
* **auth-server:** fuente internal completa, sso de navegador, política nist y bloqueo por ip ([cd21cdc](https://github.com/josepanz/guardian/commit/cd21cdc1f61001c8a863b0e701b5c30dfdd26cf3))
* **auth-server:** fuentes ldap, oidc, remote-verifier y trusted-issuer con jit re2 ([26de2ef](https://github.com/josepanz/guardian/commit/26de2ef7f080f3104a01d04097569c5f5cc9383e))
* **auth-server:** fundaciones, modelo de datos y claves de firma ([8369e28](https://github.com/josepanz/guardian/commit/8369e28002a29b2d5068e602649bf4d7b78fa389))
* **auth-server:** grs-1 con cuerpo crudo y webhook endpoint con reintentos ([0af5585](https://github.com/josepanz/guardian/commit/0af5585a28004d809b2ec73a41760fbc9da216dd))
* **auth-server:** mfa con totp, otp, webauthn, recuperacion y step-up ([7d734c6](https://github.com/josepanz/guardian/commit/7d734c63c28e185da24eb7915d18d2e155cdc0ad))
* **auth-server:** modelo de datos, migración y configuración para grants oauth ([f6cd4bc](https://github.com/josepanz/guardian/commit/f6cd4bc63a38c88158515107f880f43f517a9774))
* **auth-server:** modulo de captcha con guard, api publica, administracion y tests ([ff0e429](https://github.com/josepanz/guardian/commit/ff0e429fdebcf21fdf8df41fe69afd54ee5ab840))
* **auth-server:** notificaciones con failover, circuit breaker y plantillas i18n ([ea92216](https://github.com/josepanz/guardian/commit/ea922165ee582e8aa83da4413a2cd532ae9ab139))
* **auth-server:** politica MFA editable por la API de tenants con step-up ([d9982a0](https://github.com/josepanz/guardian/commit/d9982a0e0e3250ff53f26692900ec1ff77457f73))
* **auth-server:** rbac/abac, api de administración, maker-checker y purga programada ([223d49a](https://github.com/josepanz/guardian/commit/223d49a744014486657bb4e2823bd9e9bb60ea92))
* **captcha-widget:** web component, adapter React, pow en workers e iframe aislado ([db98ce8](https://github.com/josepanz/guardian/commit/db98ce8abcfa5bf67011b6a95770d1cedbdcdce8))
* **captcha:** ayuda de prueba de trabajo y entero aleatorio en el core ([1f54e30](https://github.com/josepanz/guardian/commit/1f54e30e3812a255aa1b60b5b58dfb345272f12f))
* **client:** estrategias de auth saliente, grs1 con cuerpo crudo y reintentos idempotentes ([4fd3598](https://github.com/josepanz/guardian/commit/4fd3598aea27a2c5d9e3b2335fcbcbdf9643765d))
* **core-java:** primitivas guardian conformes a spec (java 8+) ([66d023d](https://github.com/josepanz/guardian/commit/66d023d34d00a2f98224c355c6a09389a5a4ad5d))
* **core-node:** primitivas guardian conformes a spec ([5794701](https://github.com/josepanz/guardian/commit/57947010d086e52afd680496f5f673f474d9cee8))
* **core:** captura de cuerpo crudo para grs-1 con cualquier content-type ([16d7817](https://github.com/josepanz/guardian/commit/16d78171eb6da04da8a17b0cfbc5e5ab54451e29))
* **core:** clave k-anonymity para chequeo de contraseñas filtradas ([bfd6138](https://github.com/josepanz/guardian/commit/bfd6138f8669b3cd3907072f42b0983a30a988df))
* **core:** deriveApiKeySecret para derivar la clave GRS-1 de una credencial GAK-1 ([c4e92a3](https://github.com/josepanz/guardian/commit/c4e92a3c6898c112f498763ad9ead9fc142d3f01))
* **core:** estrategia passport generica sobre el pipeline ([76f3a3c](https://github.com/josepanz/guardian/commit/76f3a3ca6eb6519de09182af6f0f9c44c3c78b26))
* **core:** pipeline de acceso con verificadores, politicas anyOf/allOf y feed de revocaciones ([47fc7cd](https://github.com/josepanz/guardian/commit/47fc7cd3b323e0290acdeea2d5ad3a45a45f700a))
* **core:** pkce, secreto gcs1_, jwt genérico y verificación dpop ([5a9c2c5](https://github.com/josepanz/guardian/commit/5a9c2c5e81ddcdf0b7da058375f6237447b5f11b))
* **core:** verificacion remota de credenciales, feed sse, cnf y subpath access ([ef40335](https://github.com/josepanz/guardian/commit/ef40335741f0f93e02f89c1ae512b1142cf66730))
* **examples:** api key gak-1 verificada en el auth-server en node-nestjs ([e30be94](https://github.com/josepanz/guardian/commit/e30be940d7a71920ac479d05465a48230a9b60a3))
* **express:** middlewares del pipeline y subpaths captcha, mfa y passport ([795c0a8](https://github.com/josepanz/guardian/commit/795c0a816e80e8d25aff9ca2eddf072370a965f7))
* **java:** jdk 18 en la matriz, ejemplos con api key remota y docs ([e762319](https://github.com/josepanz/guardian/commit/e7623197f73f1061e9572a527f855ee886c6f908))
* **java:** pipeline de credenciales, JWKS remota, introspeccion y estado de credenciales en el core ([88250e2](https://github.com/josepanz/guardian/commit/88250e205d98d3fd8a749d605118034174fc6c49))
* **java:** step-up RFC 9470 en el core ([a94f692](https://github.com/josepanz/guardian/commit/a94f692bf56abe3f84536e20613bbdd101562443))
* **java:** verificacion remota de credenciales, feed sse y cnf en el core ([3eca2af](https://github.com/josepanz/guardian/commit/3eca2afdff84e3fa2ebe6eaea89dc4aedc66c2b9))
* **login-ui:** Mi cuenta (factores, recuperación, sesiones, contraseña) y login con passkey ([cfcbf93](https://github.com/josepanz/guardian/commit/cfcbf9382f020d43b585eb0481443340f798ff68))
* **login-ui:** pantallas de login, consentimiento, error y logout con branding e i18n ([5dcbec9](https://github.com/josepanz/guardian/commit/5dcbec997a4c7df28584b263dfe6de6dced8b199))
* **login-ui:** pantallas de segundo factor, enrolamiento, recuperacion y step-up ([40a9115](https://github.com/josepanz/guardian/commit/40a91153365104bc28061744f79fa2ea2482460a))
* **login-ui:** registro, reset, verificación de email y federación con i18n y a11y ([eaa44e5](https://github.com/josepanz/guardian/commit/eaa44e56c994f21cc9da55074df0ae18b71a59b7))
* **login-ui:** widget de captcha en login, registro y reset con token de un solo uso ([13ae28f](https://github.com/josepanz/guardian/commit/13ae28f0dfa83a1dfda6a06546903288b82dc164))
* **nestjs:** modulo, guard unico, decorators y subpaths captcha, mfa y passport ([6d0c7aa](https://github.com/josepanz/guardian/commit/6d0c7aae9d8287838ce0dc6d33434b2fc3674511))
* **pq:** perfiles híbrido y post-cuántico en core java ([e30fc26](https://github.com/josepanz/guardian/commit/e30fc2683820ea3c0003be380dc8c7be8d7439fe))
* **pq:** perfiles híbrido y post-cuántico en core node ([95b29ec](https://github.com/josepanz/guardian/commit/95b29ecd138a36f8d758816f9eaaf649c3c2e710))
* **pq:** spec, referencia y vectores de los perfiles híbrido y post-cuántico ([84b1a79](https://github.com/josepanz/guardian/commit/84b1a79222cd81a857f5ec2f0b09cdb9f2e0ad5f))
* **react:** ejemplos nestjs, express y spa con sesion userinfo ([3988908](https://github.com/josepanz/guardian/commit/398890894a217df5eecc19c97e0eade3112065da))
* **react:** provider bff sin tokens, refresh single-flight con locks, csrf automatico y permisos ([5c02ed8](https://github.com/josepanz/guardian/commit/5c02ed87342456c2cd214859c8d2709724b637cf))
* **spec:** cadena de auditoría AUDIT-CHAIN con vectores y función en core node ([97aa29d](https://github.com/josepanz/guardian/commit/97aa29d709f29bb20e1fa5138179575f4edfc57e))
* **spec:** contrato REMOTE-VERIFIER con vectores y paridad Node/Java ([42b5e74](https://github.com/josepanz/guardian/commit/42b5e749a0f3cc38c8bfd21f44894e1168f680c0))
* **spec:** credential-verify con contrato de verificacion remota y vectores ([0fa42c7](https://github.com/josepanz/guardian/commit/0fa42c7a49fd64de44d889c8d813999f97f906ef))

### Bug Fixes

* **auth-server:** pre-publicación de claves en jwks y prisma sin .env commiteado ([4e981cc](https://github.com/josepanz/guardian/commit/4e981cccba0420090edf0b472dfdd3b05f447b48))

# Changelog

Este archivo lo genera semantic-release a partir de conventional commits. No se edita a mano.
