<?php
// Validación de access tokens de guardian SOLO con la extensión openssl de PHP >= 8.2 (sin librerías).
// alg en lista cerrada (ES256/RS256, atado al tipo de clave), typ at+jwt, iss exacto, aud = recurso,
// exp/nbf con tolerancia de 30 s, JWKS en caché con refresco limitado ante un kid desconocido y
// rechazo de `cnf` (token atado a una clave: este ejemplo no valida la prueba de posesión).
declare(strict_types=1);

namespace Guardian\Example;

/** 401 (con desafío opcional), 403 o 503. */
final class AuthException extends \RuntimeException
{
    public function __construct(public readonly int $status, public readonly ?string $wwwAuthenticate = null)
    {
        parent::__construct($status === 401 ? 'unauthorized' : ($status === 403 ? 'forbidden' : 'unavailable'));
    }
}

function b64urlDecode(string $value): string
{
    if ($value === '' || preg_match('/^[A-Za-z0-9_-]+$/', $value) !== 1) {
        throw new AuthException(401);
    }
    $decoded = base64_decode(strtr($value, '-_', '+/') . str_repeat('=', (4 - strlen($value) % 4) % 4), true);
    if ($decoded === false) {
        throw new AuthException(401);
    }
    return $decoded;
}

/** Longitud DER (forma corta o larga). */
function derLength(int $length): string
{
    if ($length < 128) {
        return chr($length);
    }
    $bytes = ltrim(pack('N', $length), "\0");
    return chr(0x80 | strlen($bytes)) . $bytes;
}

function der(int $tag, string $content): string
{
    return chr($tag) . derLength(strlen($content)) . $content;
}

/** INTEGER sin signo (big-endian): sin ceros de más y con un 0 delante si el bit alto está en 1. */
function derUnsigned(string $raw): string
{
    $raw = ltrim($raw, "\0");
    if ($raw === '') {
        $raw = "\0";
    }
    if ((ord($raw[0]) & 0x80) !== 0) {
        $raw = "\0" . $raw;
    }
    return der(0x02, $raw);
}

function pem(string $spki): string
{
    return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
}

/**
 * JWK público (RSA o EC P-256) a PEM, armando la SubjectPublicKeyInfo a mano.
 * Devuelve [alg esperado, PEM] o null si la clave no sirve (otro tipo, curva o tamaño).
 *
 * @param array<string, mixed> $jwk
 * @return array{0: string, 1: string}|null
 */
function jwkToPem(array $jwk): ?array
{
    $kty = $jwk['kty'] ?? null;
    if ($kty === 'RSA' && is_string($jwk['n'] ?? null) && is_string($jwk['e'] ?? null)) {
        $n = b64urlDecode($jwk['n']);
        if (strlen(ltrim($n, "\0")) < 256) {
            return null; // RSA de menos de 2048 bits: no se acepta
        }
        $rsaPublicKey = der(0x30, derUnsigned($n) . derUnsigned(b64urlDecode($jwk['e'])));
        $algorithm = der(0x30, "\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x01\x01" . "\x05\x00"); // rsaEncryption, NULL
        return ['RS256', pem(der(0x30, $algorithm . der(0x03, "\0" . $rsaPublicKey)))];
    }
    if ($kty === 'EC' && ($jwk['crv'] ?? null) === 'P-256' && is_string($jwk['x'] ?? null) && is_string($jwk['y'] ?? null)) {
        $x = b64urlDecode($jwk['x']);
        $y = b64urlDecode($jwk['y']);
        if (strlen($x) !== 32 || strlen($y) !== 32) {
            return null;
        }
        // ecPublicKey + prime256v1; punto sin comprimir 0x04 || X || Y
        $algorithm = der(0x30, "\x06\x07\x2A\x86\x48\xCE\x3D\x02\x01" . "\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x07");
        return ['ES256', pem(der(0x30, $algorithm . der(0x03, "\0\x04" . $x . $y)))];
    }
    return null; // p. ej. una clave AKP (ML-DSA) de un perfil pq/hybrid: openssl no la soporta
}

/** Firma ES256 de un JWS (R || S, 64 bytes) a DER (SEQUENCE de dos INTEGER) para openssl_verify. */
function ecdsaRawToDer(string $raw): string
{
    return der(0x30, derUnsigned(substr($raw, 0, 32)) . derUnsigned(substr($raw, 32, 32)));
}

/** Caché de claves: TTL de 10 min y, ante un kid desconocido, una descarga cada 30 s como máximo. */
final class JwksCache
{
    /** @var array<string, array{0: string, 1: string}> kid => [alg, PEM] */
    private array $keys = [];
    private ?int $loadedAt = null;

    /**
     * @param callable(): array<string, mixed> $fetch devuelve la JWKS decodificada
     * @param callable(): int $now segundos Unix
     */
    public function __construct(private $fetch, private $now = 'time')
    {
    }

    /** @return array{0: string, 1: string} */
    public function get(string $kid): array
    {
        $now = ($this->now)();
        if ($this->loadedAt === null || $now - $this->loadedAt > 600) {
            $this->refresh($now);
        } elseif (!isset($this->keys[$kid]) && $now - $this->loadedAt >= 30) {
            $this->refresh($now);
        }
        return $this->keys[$kid] ?? throw new AuthException(401);
    }

    private function refresh(int $now): void
    {
        try {
            $jwks = ($this->fetch)();
        } catch (\Throwable) {
            throw new AuthException(503); // JWKS inaccesible: falla cerrado
        }
        $keys = [];
        $list = is_array($jwks['keys'] ?? null) ? $jwks['keys'] : [];
        foreach ($list as $jwk) {
            if (is_array($jwk) && is_string($jwk['kid'] ?? null)) {
                try {
                    $converted = jwkToPem($jwk);
                } catch (AuthException) {
                    $converted = null;
                }
                if ($converted !== null) {
                    $keys[$jwk['kid']] = $converted;
                }
            }
        }
        $this->keys = $keys;
        $this->loadedAt = $now;
    }
}

/** Descarga la JWKS del issuer (con timeout corto). */
function fetchJwks(string $issuer): array
{
    $context = stream_context_create(['http' => ['timeout' => 5, 'ignore_errors' => false]]);
    $body = file_get_contents($issuer . '/.well-known/jwks.json', false, $context);
    if ($body === false) {
        throw new \RuntimeException('jwks');
    }
    $decoded = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
    return is_array($decoded) ? $decoded : [];
}

final class AccessTokenVerifier
{
    public const ISSUER = 'https://auth.example.com';
    public const AUDIENCE = 'https://api.example.com';
    private const LEEWAY = 30;
    private const ACR_LEVELS = ['urn:guardian:acr:1', 'urn:guardian:acr:2', 'urn:guardian:acr:3'];

    private JwksCache $cache;

    public function __construct(
        ?JwksCache $cache = null,
        private readonly string $issuer = self::ISSUER,
        private readonly string $audience = self::AUDIENCE,
        private $now = 'time',
    ) {
        $this->cache = $cache ?? new JwksCache(fn (): array => fetchJwks($this->issuer));
    }

    /**
     * Devuelve los claims o lanza AuthException (401; 503 si no se pudo bajar la JWKS).
     *
     * @return array<string, mixed>
     */
    public function verify(string $token): array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            throw new AuthException(401);
        }
        $header = self::json(b64urlDecode($parts[0]));
        $kid = $header['kid'] ?? null;
        $alg = $header['alg'] ?? null;
        if (!in_array($alg, ['ES256', 'RS256'], true) || ($header['typ'] ?? null) !== 'at+jwt' || !is_string($kid)) {
            throw new AuthException(401); // lista cerrada: nunca "none" ni HS*
        }
        [$keyAlg, $pem] = $this->cache->get($kid);
        if ($keyAlg !== $alg) {
            throw new AuthException(401); // el alg del token debe coincidir con el tipo de la clave
        }
        $signature = b64urlDecode($parts[2]);
        if ($alg === 'ES256') {
            if (strlen($signature) !== 64) {
                throw new AuthException(401);
            }
            $signature = ecdsaRawToDer($signature);
        }
        $ok = openssl_verify($parts[0] . '.' . $parts[1], $signature, $pem, OPENSSL_ALGO_SHA256);
        if ($ok !== 1) {
            throw new AuthException(401);
        }
        $claims = self::json(b64urlDecode($parts[1]));
        $now = ($this->now)();
        $aud = $claims['aud'] ?? null;
        $audiences = is_array($aud) ? $aud : [$aud];
        $exp = $claims['exp'] ?? null;
        $nbf = $claims['nbf'] ?? null;
        if (($claims['iss'] ?? null) !== $this->issuer
            || !in_array($this->audience, $audiences, true)
            || !is_int($exp) && !is_float($exp)
            || $exp + self::LEEWAY < $now
            || ((is_int($nbf) || is_float($nbf)) && $nbf - self::LEEWAY > $now)
            || !is_string($claims['sub'] ?? null)
            || array_key_exists('cnf', $claims)
        ) {
            throw new AuthException(401);
        }
        return $claims;
    }

    /** 403 si el token no trae el permiso (orders:* cubre orders:read, nunca ordersx:read). */
    public static function requirePermission(array $claims, string $required): void
    {
        $granted = $claims['permissions'] ?? null;
        if (is_array($granted)) {
            foreach ($granted as $g) {
                if (is_string($g) && self::covers($g, $required)) {
                    return;
                }
            }
        }
        throw new AuthException(403);
    }

    public static function covers(string $granted, string $required): bool
    {
        return $granted === $required
            || (str_ends_with($granted, ':*') && str_starts_with($required, substr($granted, 0, -1)));
    }

    /** 401 con insufficient_user_authentication (RFC 9470) si el acr no alcanza o la autenticación es vieja. */
    public function requireAcr(array $claims, string $acr, ?int $maxAgeSeconds = null): void
    {
        $need = array_search($acr, self::ACR_LEVELS, true);
        $have = array_search($claims['acr'] ?? null, self::ACR_LEVELS, true);
        $authTime = $claims['auth_time'] ?? null;
        $stale = $maxAgeSeconds !== null
            && (!is_int($authTime) || ($this->now)() - $authTime > $maxAgeSeconds);
        if ($need === false || $have === false || $have < $need || $stale) {
            $challenge = 'Bearer error="insufficient_user_authentication", acr_values="' . $acr . '"'
                . ($maxAgeSeconds === null ? '' : ', max_age="' . $maxAgeSeconds . '"');
            throw new AuthException(401, $challenge);
        }
    }

    /** @return array<string, mixed> */
    private static function json(string $text): array
    {
        try {
            $value = json_decode($text, true, 16, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new AuthException(401);
        }
        if (!is_array($value)) {
            throw new AuthException(401);
        }
        return $value;
    }
}
