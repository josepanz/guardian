<?php
// Servidor de ejemplo: `php -S 127.0.0.1:4200 -t public`. GET /orders y POST /orders/refund protegidos con
// el verificador, y POST /hooks/guardian como receptor de webhooks. En producción detrás de TLS y de un
// store compartido para nonces y eventos (el de memoria vive lo que dura cada petición con php -S).
declare(strict_types=1);

require __DIR__ . '/../src/Jwks.php';
require __DIR__ . '/../src/Webhook.php';

use Guardian\Example\AccessTokenVerifier;
use Guardian\Example\AuthException;
use Guardian\Example\WebhookException;
use Guardian\Example\WebhookVerifier;

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';

if ($method === 'POST' && $path === '/hooks/guardian') {
    $kid = getenv('GUARDIAN_WEBHOOK_KID') ?: 'v1.wh_demo';
    $key = base64_decode(strtr(getenv('GUARDIAN_WEBHOOK_KEY') ?: '', '-_', '+/'), true) ?: '';
    $headers = [];
    foreach (getallheaders() as $name => $value) {
        $headers[strtolower($name)] = $value;
    }
    try {
        $out = (new WebhookVerifier([$kid => $key]))->verify($method, $path, $headers, file_get_contents('php://input') ?: '');
        // si $out['duplicate'] es true, respondé 2xx y NO lo proceses otra vez
        http_response_code(204);
    } catch (WebhookException $e) {
        http_response_code($e->status);
    }
    exit;
}

try {
    $header = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
    if (!str_starts_with($header, 'Bearer ')) {
        throw new AuthException(401, 'Bearer realm="api"');
    }
    $verifier = new AccessTokenVerifier();
    $claims = $verifier->verify(substr($header, 7));
    if ($method === 'GET' && $path === '/orders') {
        AccessTokenVerifier::requirePermission($claims, 'orders:read');
        header('Content-Type: application/json');
        echo json_encode(['subject' => $claims['sub']], JSON_THROW_ON_ERROR);
    } elseif ($method === 'POST' && $path === '/orders/refund') {
        AccessTokenVerifier::requirePermission($claims, 'orders:refund');
        $verifier->requireAcr($claims, 'urn:guardian:acr:2', 300); // acción crítica: MFA y autenticación reciente
        http_response_code(204);
    } else {
        http_response_code(404);
    }
} catch (AuthException $e) {
    http_response_code($e->status);
    if ($e->wwwAuthenticate !== null) {
        header('WWW-Authenticate: ' . $e->wwwAuthenticate);
    }
}
