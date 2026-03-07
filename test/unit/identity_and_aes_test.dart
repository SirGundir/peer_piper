// test/unit/identity_and_aes_test.dart
//
// Tests for IdentityService key generation properties and AES-256-GCM
// encrypt/decrypt round-trip.  Uses only in-memory keys — no disk I/O,
// no SharedPreferences.
//
// Run: flutter test test/unit/identity_and_aes_test.dart

import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:p2p_node/p2p/crypto_utils.dart';

void main() {
  // ── Ed25519 key generation ────────────────────────────────────────────────
  group('Key generation — Ed25519', () {
    test('newly generated key pair has correct type', () async {
      final kp = await CryptoUtils.generateEdKeyPair();
      expect(kp, isNotNull);
      expect(kp.type.name, 'ed25519');
    });

    test('each generated key produces a unique pubHex', () async {
      final ids = <String>{};
      for (var i = 0; i < 10; i++) {
        final kp = await CryptoUtils.generateEdKeyPair();
        final hex = await CryptoUtils.edPubHex(kp);
        ids.add(hex);
      }
      expect(ids.length, 10, reason: 'All generated Ed25519 keys must be unique');
    });
  });

  // ── X25519 key generation ─────────────────────────────────────────────────
  group('Key generation — X25519', () {
    test('newly generated X key pair has correct type', () async {
      final kp = await CryptoUtils.generateXKeyPair();
      expect(kp.type.name, 'x25519');
    });

    test('each generated X key produces a unique pubHex', () async {
      final pubs = <String>{};
      for (var i = 0; i < 10; i++) {
        final kp = await CryptoUtils.generateXKeyPair();
        pubs.add(await CryptoUtils.xPubHex(kp));
      }
      expect(pubs.length, 10);
    });

    test('X and Ed key types are distinct', () async {
      final edKp = await CryptoUtils.generateEdKeyPair();
      final xKp  = await CryptoUtils.generateXKeyPair();
      expect(edKp.type, isNot(equals(xKp.type)));
    });
  });

  // ── AES-256-GCM round-trip ────────────────────────────────────────────────
  group('CryptoUtils — aesEncrypt / aesDecrypt round-trip', () {
    late SecretKey key;

    setUpAll(() async {
      // Derive a real key from an ephemeral ECDH exchange
      final aliceKp = await CryptoUtils.generateXKeyPair();
      final bobKp   = await CryptoUtils.generateXKeyPair();
      final bobPub  = await CryptoUtils.xPubHex(bobKp);
      key = await CryptoUtils.derivePairwiseKey(
          aliceKp, bobPub, utf8.encode('test-v1'));
    });

    test('encrypt then decrypt restores plaintext', () async {
      const aad  = [0x61, 0x61, 0x64]; // b'aad'
      final plain = utf8.encode('Hello, HEX.TEAM!');

      final (nonce, ct) = await CryptoUtils.aesEncrypt(key, plain, aad);
      final recovered   = await CryptoUtils.aesDecrypt(key, nonce, ct, aad);

      expect(utf8.decode(recovered), 'Hello, HEX.TEAM!');
    });

    test('empty plaintext round-trips correctly', () async {
      final (nonce, ct) = await CryptoUtils.aesEncrypt(key, [], []);
      final recovered   = await CryptoUtils.aesDecrypt(key, nonce, ct, []);
      expect(recovered, isEmpty);
    });

    test('wrong AAD causes decryption to throw', () async {
      final (nonce, ct) =
          await CryptoUtils.aesEncrypt(key, utf8.encode('secret'), [1]);
      expect(
        () async => CryptoUtils.aesDecrypt(key, nonce, ct, [2]),
        throwsA(anything),
      );
    });

    test('tampered ciphertext causes decryption to throw', () async {
      final plain = utf8.encode('tamper me');
      final aad   = utf8.encode('context');
      final (nonce, ct) = await CryptoUtils.aesEncrypt(key, plain, aad);

      // Flip one byte in the ciphertext
      final bad = List<int>.from(ct);
      bad[0] ^= 0xFF;

      expect(
        () async => CryptoUtils.aesDecrypt(key, nonce, Uint8List.fromList(bad), aad),
        throwsA(anything),
      );
    });

    test('two encryptions of same plaintext produce different nonces', () async {
      final plain = utf8.encode('same');
      final aad   = [0];
      final (nonce1, _) = await CryptoUtils.aesEncrypt(key, plain, aad);
      final (nonce2, _) = await CryptoUtils.aesEncrypt(key, plain, aad);

      expect(nonce1, isNot(orderedEquals(nonce2)),
          reason: 'Each encryption must use a fresh random nonce');
    });

    test('nonce is always 12 bytes (GCM standard)', () async {
      final (nonce, _) =
          await CryptoUtils.aesEncrypt(key, utf8.encode('x'), []);
      expect(nonce.length, 12);
    });

    test('large payload round-trips correctly', () async {
      final big = List.generate(65536, (i) => i & 0xFF); // 64 KB
      final (nonce, ct) = await CryptoUtils.aesEncrypt(key, big, []);
      final out = await CryptoUtils.aesDecrypt(key, nonce, ct, []);
      expect(out, orderedEquals(big));
    });
  });
}
