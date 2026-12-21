<?php
// Receptor de webhooks de guardian SIN librerías (PHP >= 8.2, solo hash_hmac/hash_equals).
// GRS-1 con HMAC es un HMAC-SHA256 sobre un texto canónico (spec/GRS-1.md §2). Orden: (1) firma y reloj,
// (2) las cabeceras Guardian-Event-* están FIRMADAS, (3) anti-replay del nonce (solo DESPUÉS de verificar
// la firma), (4) el cuerpo coincide con las cabeceras y (5) deduplicación por id de evento.
// Este receptor asume lo que garantiza el alta del webhook: la URL NO lleva query y la ruta no tiene
// caracteres escapados; si tu ruta tiene `%`, normalizá según spec/GRS-1.md §2.
declare(strict_types=1);

namespace Guardian\Example;

final class WebhookException extends \RuntimeException
{
    /** @param string $reason código estable: 401 para los de firma, 400 para el cuerpo, 503 si falla el store */
    public function __construct(public readonly string $reason, public readonly int $status)
    {
        parent::__construct($reason);
    }
}

final class WebhookVerifier
{
    private const REQUIRED = ['host', 'content-type', 'guardian-event-id', 'guardian-event-type', 'guardian-delivery-attempt'];
    private const UUID = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/';
    private const AUTHORIZATION = '/^GRS1-HMAC-SHA256 kid=([A-Za-z0-9._~-]{1,64}),ts=(0|[1-9][0-9]{0,11}),'
        . 'nonce=([A-Za-z0-9_-]{22}),headers=([a-z0-9-]+(?:;[a-z0-9-]+)*),sig=([A-Za-z0-9_-]{43})$/';

    /** @var array<string, int> nonce => vencimiento (producción: Redis SET NX con TTL de 600 s) */
    private array $nonces = [];
    /** @var array<string, int> id de evento => vencimiento (producción: tabla con UNIQUE(event_id)) */
    private array $events = [];

    /**
     * @param array<string, string> $keys clave HMAC (bytes) por kid (`v<n>.<endpointId>`); registrá las dos al rotar
     * @param callable(): int $now segundos Unix
     */
    public function __construct(private readonly array $keys, private $now = 'time', private readonly int $skew = 300)
    {
    }

    /**
     * @param array<string, string> $headers cabeceras recibidas con el nombre en minúscula
     * @return array{event: array<string, mixed>, attempt: int, duplicate: bool}
     * @throws WebhookException
     */
    public function verify(string $method, string $target, array $headers, string $body): array
    {
        if (preg_match(self::AUTHORIZATION, $headers['authorization'] ?? '', $m) !== 1) {
            throw new WebhookException('AUTHORIZATION', 401);
        }
        [, $kid, $ts, $nonce, $list, $sig] = $m;
        $names = explode(';', $list);
        $key = $this->keys[$kid] ?? null;
        if ($key === null) {
            throw new WebhookException('UNKNOWN_KID', 401);
        }
        // Un evento cuyas cabeceras propias no entran en la firma podría reetiquetarse en tránsito.
        foreach (self::REQUIRED as $required) {
            if (!in_array($required, $names, true)) {
                throw new WebhookException('HEADERS_NOT_SIGNED', 401);
            }
        }
        $now = ($this->now)();
        if (abs($now - (int) $ts) > $this->skew) {
            throw new WebhookException('CLOCK', 401);
        }
        $lines = array_map(static fn (string $n): string => $n . ':' . trim($headers[$n] ?? ''), $names);
        $canonical = implode("\n", [
            'GRS1',
            $method,
            explode('?', $target, 2)[0],
            '',
            implode("\n", $lines),
            $ts,
            $nonce,
            hash('sha256', $body),
        ]);
        $expected = hash_hmac('sha256', $canonical, $key, true);
        $given = base64_decode(strtr($sig, '-_', '+/') . '=', true);
        if ($given === false || !hash_equals($expected, $given)) { // tiempo constante
            throw new WebhookException('SIGNATURE', 401);
        }
        // anti-replay: el nonce solo se consume DESPUÉS de verificar la firma
        $this->nonces = array_filter($this->nonces, static fn (int $exp): bool => $exp >= $now);
        if (isset($this->nonces["$kid:$nonce"])) {
            throw new WebhookException('REPLAY', 401);
        }
        $this->nonces["$kid:$nonce"] = $now + 600;

        try {
            $event = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new WebhookException('BAD_BODY', 400);
        }
        $attempt = $headers['guardian-delivery-attempt'] ?? '';
        if (!is_array($event)
            || !is_string($event['id'] ?? null) || preg_match(self::UUID, $event['id']) !== 1
            || !is_string($event['type'] ?? null) || $event['type'] === ''
            || !is_array($event['data'] ?? null)
        ) {
            throw new WebhookException('BAD_BODY', 400);
        }
        if ($event['id'] !== ($headers['guardian-event-id'] ?? null)
            || $event['type'] !== ($headers['guardian-event-type'] ?? null)
            || preg_match('/^[1-9][0-9]{0,8}$/', $attempt) !== 1
        ) {
            throw new WebhookException('EVENT_MISMATCH', 400);
        }
        $this->events = array_filter($this->events, static fn (int $exp): bool => $exp >= $now);
        $duplicate = isset($this->events[$event['id']]);
        $this->events[$event['id']] = $now + 7 * 86400;
        return ['event' => $event, 'attempt' => (int) $attempt, 'duplicate' => $duplicate];
    }
}
