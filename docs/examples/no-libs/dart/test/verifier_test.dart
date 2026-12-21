import 'dart:convert';

import 'package:guardian_no_libs_example/verifier.dart';
import 'package:jose/jose.dart';
import 'package:test/test.dart';

/// Par de claves ES256 de prueba y JWKS pública con su kid.
JsonWebKey _newKey(String kid) => JsonWebKey.generate('ES256');

int _now() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

Map<String, Object?> _claims([Map<String, Object?> over = const {}]) => {
  'iss': issuer,
  'aud': audience,
  'sub': 'user-1',
  'iat': _now(),
  'exp': _now() + 300,
  ...over,
};

String _sign(
  JsonWebKey key,
  String kid,
  Map<String, Object?> claims, {
  String typ = 'at+jwt',
  String alg = 'ES256',
}) {
  final builder = JsonWebSignatureBuilder()
    ..jsonContent = claims
    ..setProtectedHeader('typ', typ)
    ..setProtectedHeader('kid', kid)
    ..addRecipient(key, algorithm: alg);
  return builder.build().toCompactSerialization();
}

Map<String, Object?> _publicJwks(String kid, JsonWebKey key) {
  final jwk = Map<String, Object?>.of(key.toJson())
    ..remove('d')
    ..['kid'] = kid
    ..['alg'] = 'ES256';
  return {
    'keys': [jwk],
  };
}

void main() {
  late JsonWebKey key;
  late AccessTokenVerifier verifier;

  setUp(() {
    key = _newKey('k1');
    verifier = AccessTokenVerifier(
      cache: JwksCache(() async => _publicJwks('k1', key)),
    );
  });

  Future<void> expect401(String token) async {
    await expectLater(
      verifier.verify(token),
      throwsA(isA<AuthException>().having((e) => e.status, 'status', 401)),
    );
  }

  group('AccessTokenVerifier.verify', () {
    test('acepta un token válido y devuelve los claims', () async {
      final claims = await verifier.verify(_sign(key, 'k1', _claims()));
      expect(claims['sub'], 'user-1');
    });

    test('rechaza un typ distinto de at+jwt', () async {
      await expect401(_sign(key, 'k1', _claims(), typ: 'JWT'));
    });

    test('rechaza alg none y HS256 (lista cerrada)', () async {
      String forged(String alg) {
        String enc(Map<String, Object?> m) =>
            base64Url.encode(utf8.encode(jsonEncode(m))).replaceAll('=', '');
        return '${enc({'alg': alg, 'typ': 'at+jwt', 'kid': 'k1'})}.${enc(_claims())}.';
      }

      await expect401(forged('none'));
      await expect401('${forged('HS256')}AAAA');
    });

    test('rechaza iss, aud y sub incorrectos o ausentes', () async {
      await expect401(
        _sign(key, 'k1', _claims({'iss': 'https://evil.example.com'})),
      );
      await expect401(
        _sign(key, 'k1', _claims({'aud': 'https://otra-api.example.com'})),
      );
      await expect401(_sign(key, 'k1', _claims()..remove('sub')));
    });

    test(
      'rechaza exp vencido más allá de 30 s y acepta dentro de la tolerancia',
      () async {
        await expect401(_sign(key, 'k1', _claims({'exp': _now() - 120})));
        final ok = await verifier.verify(
          _sign(key, 'k1', _claims({'exp': _now() - 10})),
        );
        expect(ok['sub'], 'user-1');
      },
    );

    test('rechaza nbf en el futuro lejano y un token atado (cnf)', () async {
      await expect401(_sign(key, 'k1', _claims({'nbf': _now() + 600})));
      await expect401(
        _sign(
          key,
          'k1',
          _claims({
            'cnf': {'jkt': 'abc'},
          }),
        ),
      );
    });

    test('rechaza una firma de otra clave y un token mal formado', () async {
      await expect401(_sign(_newKey('k1'), 'k1', _claims()));
      await expect401('no.es.un.jwt');
      await expect401('abc');
    });
  });

  group('JwksCache', () {
    test('un kid desconocido no descarga más de una vez cada 30 s', () async {
      var now = DateTime.utc(2027, 1, 1, 12);
      var loads = 0;
      final cache = JwksCache(() async {
        loads++;
        return _publicJwks('k1', key);
      }, now: () => now);
      await cache.get('k1'); // primera carga
      expect(loads, 1);
      await expectLater(cache.get('otro'), throwsA(isA<AuthException>()));
      expect(loads, 1); // dentro de los 30 s: sin descarga
      now = now.add(const Duration(seconds: 31));
      await expectLater(cache.get('otro'), throwsA(isA<AuthException>()));
      expect(loads, 2);
    });

    test('vence a los 10 min', () async {
      var now = DateTime.utc(2027, 1, 1, 12);
      var loads = 0;
      final cache = JwksCache(() async {
        loads++;
        return _publicJwks('k1', key);
      }, now: () => now);
      await cache.get('k1');
      await cache.get('k1');
      expect(loads, 1);
      now = now.add(const Duration(minutes: 11));
      await cache.get('k1');
      expect(loads, 2);
    });

    test('ignora claves que no son EC ni RSA (AKP/ML-DSA)', () async {
      final cache = JwksCache(
        () async => {
          'keys': [
            {'kty': 'AKP', 'kid': 'pq', 'alg': 'ML-DSA-65', 'pub': 'AAAA'},
          ],
        },
      );
      await expectLater(cache.get('pq'), throwsA(isA<AuthException>()));
    });
  });

  group('permisos y acr', () {
    test('covers: exacto y comodín de recurso', () {
      expect(covers('orders:read', 'orders:read'), isTrue);
      expect(covers('orders:*', 'orders:read'), isTrue);
      expect(covers('orders:*', 'ordersx:read'), isFalse);
      expect(covers('orders:read', 'orders:refund'), isFalse);
    });

    test('requirePermission: 403 si falta', () {
      requirePermission({
        'permissions': ['orders:*'],
      }, 'orders:read');
      expect(
        () => requirePermission({
          'permissions': ['billing:read'],
        }, 'orders:read'),
        throwsA(isA<AuthException>().having((e) => e.status, 'status', 403)),
      );
      expect(
        () => requirePermission({}, 'orders:read'),
        throwsA(isA<AuthException>()),
      );
    });

    test('requireAcr: step-up con desafío RFC 9470', () {
      requireAcr(
        {'acr': 'urn:guardian:acr:2', 'auth_time': _now()},
        'urn:guardian:acr:2',
        maxAgeSeconds: 300,
      );
      expect(
        () => requireAcr(
          {'acr': 'urn:guardian:acr:1'},
          'urn:guardian:acr:2',
          maxAgeSeconds: 300,
        ),
        throwsA(
          isA<AuthException>()
              .having((e) => e.status, 'status', 401)
              .having(
                (e) => e.wwwAuthenticate,
                'www-authenticate',
                'Bearer error="insufficient_user_authentication", acr_values="urn:guardian:acr:2", max_age="300"',
              ),
        ),
      );
      // autenticación vieja aunque el acr alcance
      expect(
        () => requireAcr(
          {'acr': 'urn:guardian:acr:3', 'auth_time': _now() - 900},
          'urn:guardian:acr:2',
          maxAgeSeconds: 300,
        ),
        throwsA(isA<AuthException>()),
      );
    });
  });
}
