// Verificación de access tokens de guardian con el paquete `jose` (sin librerías de guardian).
// alg en lista cerrada, typ at+jwt, iss exacto, aud = recurso, exp/nbf con tolerancia de 30 s,
// JWKS en caché con refresco limitado ante un kid desconocido, y se rechaza `cnf` (token atado).
import 'dart:convert';
import 'dart:io';

import 'package:jose/jose.dart';

const issuer = 'https://auth.example.com';
const audience = 'https://api.example.com';
const _acrLevels = [
  'urn:guardian:acr:1',
  'urn:guardian:acr:2',
  'urn:guardian:acr:3',
];

/// 401 (con desafío opcional) o 403.
class AuthException implements Exception {
  AuthException(this.status, [this.wwwAuthenticate]);
  final int status;
  final String? wwwAuthenticate;
}

typedef JwksFetcher = Future<Map<String, Object?>> Function();

Future<Map<String, Object?>> fetchJwks() async {
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 5);
  try {
    final request = await client.getUrl(Uri.parse('$issuer/.well-known/jwks.json'));
    final response = await request.close().timeout(const Duration(seconds: 5));
    final body = await utf8.decodeStream(response);
    return jsonDecode(body) as Map<String, Object?>;
  } finally {
    client.close();
  }
}

/// Caché de claves: TTL de 10 min y, ante un kid desconocido, una descarga cada 30 s como máximo.
class JwksCache {
  JwksCache(this._fetch, {DateTime Function()? now}) : _now = now ?? DateTime.now;

  final JwksFetcher _fetch;
  final DateTime Function() _now;
  final Map<String, JsonWebKey> _keys = {};
  DateTime? _loadedAt;

  Future<void> _refresh() async {
    final jwks = await _fetch();
    _keys.clear();
    for (final raw in (jwks['keys'] as List<Object?>? ?? const [])) {
      final jwk = raw as Map<String, Object?>;
      // Solo EC y RSA: una clave AKP (ML-DSA, perfil pq/hybrid) no la soportan las librerías estándar.
      if ((jwk['kty'] == 'EC' || jwk['kty'] == 'RSA') && jwk['kid'] is String) {
        _keys[jwk['kid']! as String] = JsonWebKey.fromJson(jwk);
      }
    }
    _loadedAt = _now();
  }

  Future<JsonWebKey> get(String kid) async {
    final now = _now();
    final loaded = _loadedAt;
    if (loaded == null || now.difference(loaded) > const Duration(minutes: 10)) {
      await _refresh();
    } else if (!_keys.containsKey(kid) && now.difference(loaded) >= const Duration(seconds: 30)) {
      await _refresh();
    }
    return _keys[kid] ?? (throw AuthException(401));
  }
}

class AccessTokenVerifier {
  AccessTokenVerifier({JwksCache? cache}) : _cache = cache ?? JwksCache(fetchJwks);

  final JwksCache _cache;

  /// Devuelve los claims o lanza [AuthException] 401.
  Future<Map<String, Object?>> verify(String token) async {
    final parts = token.split('.');
    if (parts.length != 3) throw AuthException(401);
    final Map<String, Object?> header;
    try {
      header = jsonDecode(utf8.decode(base64Url.decode(base64Url.normalize(parts[0])))) as Map<String, Object?>;
    } on Object {
      throw AuthException(401);
    }
    final kid = header['kid'];
    if (!const ['ES256', 'RS256'].contains(header['alg']) || header['typ'] != 'at+jwt' || kid is! String) {
      throw AuthException(401); // lista cerrada: nunca "none" ni HS*
    }
    final store = JsonWebKeyStore()..addKey(await _cache.get(kid));
    final Map<String, Object?> claims;
    try {
      final jwt = await JsonWebToken.decodeAndVerify(token, store);
      claims = jwt.claims.toJson();
    } on JoseException {
      throw AuthException(401);
    }
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    const leeway = 30; // segundos, <= 60
    final aud = claims['aud'];
    final audiences = aud is List<Object?> ? aud : [aud];
    final exp = claims['exp'];
    final nbf = claims['nbf'];
    if (claims['iss'] != issuer ||
        !audiences.contains(audience) ||
        exp is! num ||
        exp + leeway < now ||
        (nbf is num && nbf - leeway > now) ||
        claims['sub'] is! String ||
        claims.containsKey('cnf')) {
      throw AuthException(401);
    }
    return claims;
  }
}

bool covers(String granted, String required) =>
    granted == required ||
    (granted.endsWith(':*') && required.startsWith(granted.substring(0, granted.length - 1)));

/// 403 si el token no trae el permiso (orders:* cubre orders:read).
void requirePermission(Map<String, Object?> claims, String required) {
  final granted = claims['permissions'];
  if (granted is! List<Object?> || !granted.any((g) => g is String && covers(g, required))) {
    throw AuthException(403);
  }
}

/// 401 con insufficient_user_authentication (RFC 9470) si el acr no alcanza o la autenticación es vieja.
void requireAcr(Map<String, Object?> claims, String acr, {int? maxAgeSeconds}) {
  final need = _acrLevels.indexOf(acr);
  final have = _acrLevels.indexOf('${claims['acr']}');
  final authTime = claims['auth_time'];
  final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
  final stale = maxAgeSeconds != null && (authTime is! num || now - authTime > maxAgeSeconds);
  if (need < 0 || have < need || stale) {
    final max = maxAgeSeconds == null ? '' : ', max_age="$maxAgeSeconds"';
    throw AuthException(401, 'Bearer error="insufficient_user_authentication", acr_values="$acr"$max');
  }
}
