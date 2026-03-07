// test/unit/rate_bucket_test.dart
//
// Tests for RateBucket — the token-window rate limiter that enforces
// 120 messages/min per remote peer.
//
// Since the 60-second window is wall-clock based we use the lower-limit
// parameter (limit: N) to avoid sleeping in tests.
//
// Run: flutter test test/unit/rate_bucket_test.dart

import 'package:flutter_test/flutter_test.dart';
import 'package:p2p_node/p2p/real_p2p_service.dart';

void main() {
  group('RateBucket — sliding-window enforcement', () {
    test('accepts messages up to the limit', () {
      final bucket = RateBucket();
      for (var i = 0; i < 5; i++) {
        expect(bucket.check(limit: 5), isTrue,
            reason: 'Message $i should be allowed (limit=5)');
      }
    });

    test('rejects the message that exceeds the limit', () {
      final bucket = RateBucket();
      for (var i = 0; i < 5; i++) {
        bucket.check(limit: 5);
      }
      expect(bucket.check(limit: 5), isFalse,
          reason: 'Message 6 should be rejected when limit=5');
    });

    test('rejects multiple subsequent messages once limit reached', () {
      final bucket = RateBucket();
      for (var i = 0; i < 3; i++) bucket.check(limit: 3);

      expect(bucket.check(limit: 3), isFalse);
      expect(bucket.check(limit: 3), isFalse);
      expect(bucket.check(limit: 3), isFalse);
    });

    test('two independent buckets do not share state', () {
      final b1 = RateBucket();
      final b2 = RateBucket();

      for (var i = 0; i < 3; i++) b1.check(limit: 3);

      // b1 should be full, b2 still empty
      expect(b1.check(limit: 3), isFalse);
      expect(b2.check(limit: 3), isTrue);
    });

    test('fresh bucket always starts at zero count', () {
      final bucket = RateBucket();
      expect(bucket.check(limit: 1), isTrue,
          reason: 'First call on a fresh bucket must succeed');
    });

    test('limit=0 denies immediately', () {
      final bucket = RateBucket();
      expect(bucket.check(limit: 0), isFalse);
    });

    test('limit=1 allows exactly one message then denies', () {
      final bucket = RateBucket();
      expect(bucket.check(limit: 1), isTrue);
      expect(bucket.check(limit: 1), isFalse);
    });

    test('default limit of 120 is honoured without custom param', () {
      final bucket = RateBucket();
      // Exhaust the default window
      for (var i = 0; i < 120; i++) {
        expect(bucket.check(), isTrue, reason: 'Message $i should pass');
      }
      expect(bucket.check(), isFalse,
          reason: 'Message 121 must be rejected under default limit');
    });
  });
}
