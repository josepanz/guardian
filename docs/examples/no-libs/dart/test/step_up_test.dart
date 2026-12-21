import 'package:guardian_no_libs_example/step_up.dart';
import 'package:test/test.dart';

void main() {
  group('parseStepUp', () {
    test('lee acr_values y max_age', () {
      final c = parseStepUp(
        'Bearer error="insufficient_user_authentication", acr_values="urn:guardian:acr:2", max_age="300"',
      );
      expect(c, isNotNull);
      expect(c!.acrValues, 'urn:guardian:acr:2');
      expect(c.maxAge, 300);
    });

    test('sin max_age', () {
      final c = parseStepUp('Bearer error="insufficient_user_authentication", acr_values="urn:guardian:acr:3"');
      expect(c!.maxAge, isNull);
    });

    test('otro error o ausencia de header no es step-up', () {
      expect(parseStepUp('Bearer error="invalid_token"'), isNull);
      expect(parseStepUp(null), isNull);
      expect(parseStepUp('Basic realm="x"'), isNull);
    });

    test('max_age inválido se ignora', () {
      final c = parseStepUp('Bearer error="insufficient_user_authentication", max_age="-5"');
      expect(c!.maxAge, isNull);
    });
  });

  group('needsRefresh', () {
    final now = DateTime.utc(2027, 1, 1, 12);
    test('vigente', () => expect(needsRefresh(now.add(const Duration(minutes: 5)), now), isFalse));
    test('vence dentro del margen', () => expect(needsRefresh(now.add(const Duration(seconds: 30)), now), isTrue));
    test('vencido', () => expect(needsRefresh(now.subtract(const Duration(seconds: 1)), now), isTrue));
    test('sin fecha', () => expect(needsRefresh(null, now), isTrue));
  });

  test('mustLogOut solo con invalid_grant', () {
    expect(mustLogOut('invalid_grant'), isTrue);
    expect(mustLogOut('server_error'), isFalse);
    expect(mustLogOut(null), isFalse);
  });
}
