<?php
// Pruebas sin framework: `php tests/run.php` (sale con código 1 si algo falla). Las claves se generan acá
// con openssl; el vector del webhook lo produjo el código Node de guardian (signRequest).
declare(strict_types=1);

require __DIR__ . '/../src/Jwks.php';
require __DIR__ . '/../src/Webhook.php';

use Guardian\Example\AccessTokenVerifier;
use Guardian\Example\AuthException;
use Guardian\Example\JwksCache;
use Guardian\Example\WebhookException;
use Guardian\Example\WebhookVerifier;

use function Guardian\Example\ecdsaRawToDer;

const NOW = 1_800_000_000;
$failures = 0;

function check(string $name, callable $test): void
{
    global $failures;
    try {
        $test();
        echo "ok   $name\n";
    } catch (\Throwable $e) {
        $failures++;
        echo "FAIL $name: " . $e->getMessage() . "\n";
    }
}

function assertSame(mixed $expected, mixed $actual, string $what = ''): void
{
    if ($expected !== $actual) {
        throw new \RuntimeException(sprintf('%s esperado %s, recibido %s', $what, var_export($expected, true), var_export($actual, true)));
    }
}

function expectAuth(int $status, callable $call): void
{
    try {
        $call();
    } catch (AuthException $e) {
        assertSame($status, $e->status, 'status');
        return;
    }
    throw new \RuntimeException('no lanzó AuthException');
}

function expectWebhook(string $reason, int $status, callable $call): void
{
    try {
        $call();
    } catch (WebhookException $e) {
        assertSame($reason, $e->reason, 'motivo');
        assertSame($status, $e->status, 'status');
        return;
    }
    throw new \RuntimeException('no lanzó WebhookException');
}

function b64u(string $bytes): string
{
    return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
}

/** Firma ES256 de openssl (DER) a R || S de 64 bytes, como la entrega un JWS. */
function derToRaw(string $der): string
{
    $offset = (ord($der[1]) & 0x80) !== 0 ? 2 + (ord($der[1]) & 0x7F) : 2;
    $parts = [];
    for ($i = 0; $i < 2; $i++) {
        $length = ord($der[$offset + 1]);
        $parts[] = str_pad(ltrim(substr($der, $offset + 2, $length), "\0"), 32, "\0", STR_PAD_LEFT);
        $offset += 2 + $length;
    }
    return $parts[0] . $parts[1];
}

/** @return array{0: \OpenSSLAsymmetricKey, 1: array<string, string>} clave privada y su JWK público */
function ecKey(string $kid): array
{
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    $ec = openssl_pkey_get_details($key)['ec'];
    return [$key, [
        'kty' => 'EC', 'crv' => 'P-256', 'kid' => $kid,
        'x' => b64u(str_pad($ec['x'], 32, "\0", STR_PAD_LEFT)),
        'y' => b64u(str_pad($ec['y'], 32, "\0", STR_PAD_LEFT)),
    ]];
}

function rsaKey(string $kid): array
{
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
    $rsa = openssl_pkey_get_details($key)['rsa'];
    return [$key, ['kty' => 'RSA', 'kid' => $kid, 'n' => b64u($rsa['n']), 'e' => b64u($rsa['e'])]];
}

/** @param array<string, mixed> $claims */
function sign(\OpenSSLAsymmetricKey $key, string $alg, string $kid, array $claims, string $typ = 'at+jwt'): string
{
    $input = b64u(json_encode(['alg' => $alg, 'typ' => $typ, 'kid' => $kid], JSON_THROW_ON_ERROR))
        . '.' . b64u(json_encode($claims, JSON_THROW_ON_ERROR));
    openssl_sign($input, $signature, $key, OPENSSL_ALGO_SHA256);
    return $input . '.' . b64u($alg === 'ES256' ? derToRaw($signature) : $signature);
}

/** @return array<string, mixed> */
function claims(array $over = []): array
{
    return array_merge([
        'iss' => AccessTokenVerifier::ISSUER, 'aud' => AccessTokenVerifier::AUDIENCE, 'sub' => 'user-1',
        'iat' => NOW, 'exp' => NOW + 300,
    ], $over);
}

[$ecPrivate, $ecJwk] = ecKey('ec1');
[$rsaPrivate, $rsaJwk] = rsaKey('rsa1');
$loads = 0;
$cache = new JwksCache(function () use (&$loads, $ecJwk, $rsaJwk): array {
    $loads++;
    return ['keys' => [$ecJwk, $rsaJwk, ['kty' => 'AKP', 'kid' => 'pq', 'alg' => 'ML-DSA-65', 'pub' => 'AAAA']]];
}, fn (): int => NOW);
$verifier = new AccessTokenVerifier($cache, now: fn (): int => NOW);

check('ES256 válido', fn () => assertSame('user-1', $verifier->verify(sign($ecPrivate, 'ES256', 'ec1', claims()))['sub']));
check('RS256 válido', fn () => assertSame('user-1', $verifier->verify(sign($rsaPrivate, 'RS256', 'rsa1', claims()))['sub']));
check('typ distinto de at+jwt', fn () => expectAuth(401, fn () => $verifier->verify(sign($ecPrivate, 'ES256', 'ec1', claims(), 'JWT'))));
check('alg none y HS256', function () use ($verifier): void {
    foreach (['none', 'HS256'] as $alg) {
        $token = b64u(json_encode(['alg' => $alg, 'typ' => 'at+jwt', 'kid' => 'ec1'])) . '.' . b64u(json_encode(claims())) . '.AAAA';
        expectAuth(401, fn () => $verifier->verify($token));
    }
});
check('alg que no coincide con el tipo de clave', fn () => expectAuth(401, fn () => $verifier->verify(sign($ecPrivate, 'RS256', 'ec1', claims()))));
check('firma de otra clave', function () use ($verifier): void {
    [$other] = ecKey('ec1');
    expectAuth(401, fn () => $verifier->verify(sign($other, 'ES256', 'ec1', claims())));
});
check('iss, aud y sub incorrectos', function () use ($verifier, $ecPrivate): void {
    expectAuth(401, fn () => $verifier->verify(sign($ecPrivate, 'ES256', 'ec1', claims(['iss' => 'https://evil.example.com']))));
    expectAuth(401, fn () => $verifier->verify(sign($ecPrivate, 'ES256', 'ec1', claims(['aud' => 'https://otra.example.com']))));
    expectAuth(401, fn () => $verifier->verify(sign($ecPrivate, 'ES256', 'ec1', claims(['sub' => 5]))));
});
check('aud como lista', fn () => assertSame('user-1', $verifier->verify(sign($ecPrivate, 'ES256', 'ec1', claims(['aud' => ['x', AccessTokenVerifier::AUDIENCE]])))['sub']));
check('exp: tolera 30 s y rechaza más', function () use ($verifier, $ecPrivate): void {
    assertSame('user-1', $verifier->verify(sign($ecPrivate, 'ES256', 'ec1', claims(['exp' => NOW - 10])))['sub']);
    expectAuth(401, fn () => $verifier->verify(sign($ecPrivate, 'ES256', 'ec1', claims(['exp' => NOW - 120]))));
});
check('nbf en el futuro y cnf', function () use ($verifier, $ecPrivate): void {
    expectAuth(401, fn () => $verifier->verify(sign($ecPrivate, 'ES256', 'ec1', claims(['nbf' => NOW + 600]))));
    expectAuth(401, fn () => $verifier->verify(sign($ecPrivate, 'ES256', 'ec1', claims(['cnf' => ['jkt' => 'abc']]))));
});
check('tokens mal formados', function () use ($verifier): void {
    foreach (['abc', 'a.b.c', '..', 'a.b.c.d'] as $token) {
        expectAuth(401, fn () => $verifier->verify($token));
    }
});
check('la clave AKP se ignora (kid desconocido)', function () use ($verifier, $ecPrivate): void {
    expectAuth(401, fn () => $verifier->verify(sign($ecPrivate, 'ES256', 'pq', claims())));
});
check('JWKS: sin descargas de más ante un kid desconocido', function (): void {
    $now = NOW;
    $n = 0;
    $cache = new JwksCache(function () use (&$n): array {
        $n++;
        return ['keys' => []];
    }, function () use (&$now): int {
        return $now;
    });
    foreach ([0, 5] as $delta) {
        $now = NOW + $delta;
        try {
            $cache->get('x');
        } catch (AuthException) {
        }
    }
    assertSame(1, $n, 'descargas dentro de 30 s');
    $now = NOW + 31;
    try {
        $cache->get('x');
    } catch (AuthException) {
    }
    assertSame(2, $n, 'descargas pasados 30 s');
});
check('JWKS inaccesible falla cerrado (503)', function (): void {
    $cache = new JwksCache(function (): array {
        throw new \RuntimeException('red');
    }, fn (): int => NOW);
    expectAuth(503, fn () => $cache->get('x'));
});
check('permisos: exacto, comodín de recurso y 403', function (): void {
    AccessTokenVerifier::requirePermission(['permissions' => ['orders:*']], 'orders:read');
    AccessTokenVerifier::requirePermission(['permissions' => ['orders:read']], 'orders:read');
    expectAuth(403, fn () => AccessTokenVerifier::requirePermission(['permissions' => ['orders:*']], 'ordersx:read'));
    expectAuth(403, fn () => AccessTokenVerifier::requirePermission(['permissions' => ['orders:read']], 'orders:refund'));
    expectAuth(403, fn () => AccessTokenVerifier::requirePermission([], 'orders:read'));
});
check('step-up: desafío RFC 9470', function () use ($verifier): void {
    $verifier->requireAcr(['acr' => 'urn:guardian:acr:2', 'auth_time' => NOW - 10], 'urn:guardian:acr:2', 300);
    try {
        $verifier->requireAcr(['acr' => 'urn:guardian:acr:1'], 'urn:guardian:acr:2', 300);
        throw new \RuntimeException('no lanzó');
    } catch (AuthException $e) {
        assertSame(401, $e->status);
        assertSame('Bearer error="insufficient_user_authentication", acr_values="urn:guardian:acr:2", max_age="300"', $e->wwwAuthenticate);
    }
    expectAuth(401, fn () => $verifier->requireAcr(['acr' => 'urn:guardian:acr:3', 'auth_time' => NOW - 900], 'urn:guardian:acr:2', 300));
});
check('DER: una firma con r y s de 33 bytes se arma bien', function (): void {
    $raw = str_repeat("\xFF", 64);
    $der = ecdsaRawToDer($raw);
    assertSame("\x30\x46\x02\x21\x00", substr($der, 0, 5), 'cabecera');
    assertSame(72, strlen($der), 'largo');
});

// ---------------------------------------------------------------- webhooks (vector producido por Node)
const HOOK_KEY_HEX = '0707070707070707070707070707070707070707070707070707070707070707';
const HOOK_ID = '0190a8f0-1c2d-7e3f-8a4b-5c6d7e8f9a0b';
const HOOK_BODY = '{"id":"0190a8f0-1c2d-7e3f-8a4b-5c6d7e8f9a0b","type":"user.created","version":1,'
    . '"occurredAt":"2026-12-20T10:00:00.000Z","sequence":7,"tenant":"t123","data":{"id":"u1","email":"ana@example.com"}}';
const HOOK_AUTH = 'GRS1-HMAC-SHA256 kid=v1.wh_demo,ts=1800000000,nonce=OUJHgylAdFByQrBUL3W06A,'
    . 'headers=host;content-type;guardian-event-id;guardian-event-type;guardian-delivery-attempt,'
    . 'sig=2bCja3hx8nONSkl-ZrE0hFnSXcfN8Wn-uwalcIw6D0A';
const HOOK_AUTH_UNSIGNED = 'GRS1-HMAC-SHA256 kid=v1.wh_demo,ts=1800000000,nonce=oOQxEoUqzk7Gzaa0_mzGTQ,'
    . 'headers=host;content-type,sig=pxovgMqkztPNyIzwneiRH7F09ePize8cFIDsXiGMYro';

/** @return array<string, string> */
function hookHeaders(string $authorization = HOOK_AUTH, string $attempt = '3'): array
{
    return [
        'host' => 'app.example.com', 'content-type' => 'application/json', 'authorization' => $authorization,
        'guardian-event-id' => HOOK_ID, 'guardian-event-type' => 'user.created', 'guardian-delivery-attempt' => $attempt,
    ];
}

function hooks(): WebhookVerifier
{
    return new WebhookVerifier(['v1.wh_demo' => hex2bin(HOOK_KEY_HEX)], fn (): int => NOW);
}

check('webhook firmado por Node', function (): void {
    $out = hooks()->verify('POST', '/hooks/guardian', hookHeaders(), HOOK_BODY);
    assertSame(HOOK_ID, $out['event']['id']);
    assertSame(3, $out['attempt']);
    assertSame(false, $out['duplicate']);
});
check('webhook: cuerpo, ruta y método alterados', function (): void {
    expectWebhook('SIGNATURE', 401, fn () => hooks()->verify('POST', '/hooks/guardian', hookHeaders(), str_replace('user.created', 'user.deleted', HOOK_BODY)));
    expectWebhook('SIGNATURE', 401, fn () => hooks()->verify('POST', '/otra', hookHeaders(), HOOK_BODY));
    expectWebhook('SIGNATURE', 401, fn () => hooks()->verify('PUT', '/hooks/guardian', hookHeaders(), HOOK_BODY));
});
check('webhook: cabecera de evento reetiquetada', fn () => expectWebhook('SIGNATURE', 401, fn () => hooks()->verify('POST', '/hooks/guardian', hookHeaders(HOOK_AUTH, '9'), HOOK_BODY)));
check('webhook: reloj fuera de tolerancia', function (): void {
    $late = new WebhookVerifier(['v1.wh_demo' => hex2bin(HOOK_KEY_HEX)], fn (): int => NOW + 301);
    expectWebhook('CLOCK', 401, fn () => $late->verify('POST', '/hooks/guardian', hookHeaders(), HOOK_BODY));
    $edge = new WebhookVerifier(['v1.wh_demo' => hex2bin(HOOK_KEY_HEX)], fn (): int => NOW + 300);
    assertSame(false, $edge->verify('POST', '/hooks/guardian', hookHeaders(), HOOK_BODY)['duplicate']);
});
check('webhook: kid desconocido, sin Authorization y cabeceras sin firmar', function (): void {
    $other = new WebhookVerifier(['otro' => 'x'], fn (): int => NOW);
    expectWebhook('UNKNOWN_KID', 401, fn () => $other->verify('POST', '/hooks/guardian', hookHeaders(), HOOK_BODY));
    expectWebhook('AUTHORIZATION', 401, fn () => hooks()->verify('POST', '/hooks/guardian', array_diff_key(hookHeaders(), ['authorization' => 1]), HOOK_BODY));
    expectWebhook('HEADERS_NOT_SIGNED', 401, fn () => hooks()->verify('POST', '/hooks/guardian', hookHeaders(HOOK_AUTH_UNSIGNED), HOOK_BODY));
});
check('webhook: replay del mismo nonce', function (): void {
    $verifier = hooks();
    $verifier->verify('POST', '/hooks/guardian', hookHeaders(), HOOK_BODY);
    expectWebhook('REPLAY', 401, fn () => $verifier->verify('POST', '/hooks/guardian', hookHeaders(), HOOK_BODY));
});
check('webhook: una firma inválida no consume el nonce', function (): void {
    $verifier = hooks();
    expectWebhook('SIGNATURE', 401, fn () => $verifier->verify('POST', '/hooks/guardian', hookHeaders(), str_replace('t123', 't999', HOOK_BODY)));
    assertSame(HOOK_ID, $verifier->verify('POST', '/hooks/guardian', hookHeaders(), HOOK_BODY)['event']['id']);
});

echo $failures === 0 ? "\nTodo en verde\n" : "\n$failures prueba(s) fallaron\n";
exit($failures === 0 ? 0 : 1);
