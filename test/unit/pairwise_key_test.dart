// test/unit/pairwise_key_test.dart
//
// Tests for CryptoUtils.derivePairwiseKey — the X25519 ECDH + HKDF layer
// that produces per-channel AES-256-GCM keys.
//
// Key property under test: Diffie-Hellman symmetry —
//   derivePairwiseKey(aliceX, bobXPub, info)
//     == derivePairwiseKey(bobX, aliceXPub, info)
//
// Run: flutter test test/unit/pairwise_key_test.dart

import 'package:flutter_test/flutter_test.dart';
import 'package:p2p_node/p2p/crypto_utils.dart';

void main() {
  group('CryptoUtils — derivePairwiseKey (X25519 + HKDF)', () {
    late SimpleKeyPair aliceKp;
    late SimpleKeyPair bobKp;
    late String aliceXPub;
    late String bobXPub;

    setUpAll(() async {
      aliceKp = await CryptoUtils.generateXKeyPair();
      bobKp   = await CryptoUtils.generateXKeyPair();
      aliceXPub = await CryptoUtils.xPubHex(aliceKp);
      bobXPub   = await CryptoUtils.xPubHex(bobKp);
    });

    test('xPubHex is always 64 lowercase hex chars', () {
      expect(aliceXPub, hasLength(64));
      expect(RegExp(r'^[0-9a-f]{64}$').hasMatch(aliceXPub), isTrue);
    });

    test('Alice and Bob derive identical shared keys (DH symmetry)', () async {
      const info = [0x68, 0x65, 0x78]; // b'hex'

      final aliceKey = await CryptoUtils.derivePairwiseKey(aliceKp, bobXPub, info);
      final bobKey   = await CryptoUtils.derivePairwiseKey(bobKp, aliceXPub, info);

      final aliceBytes = await aliceKey.extractBytes();
      final bobBytes   = await bobKey.extractBytes();

      expect(aliceBytes, orderedEquals(bobBytes),
          reason: 'ECDH must yield the same shared secret from both sides');
    });

    test('derived key is 32 bytes (AES-256)', () async {
      const info = [1, 2, 3];
      final key = await CryptoUtils.derivePairwiseKey(aliceKp, bobXPub, info);
      expect((await key.extractBytes()).length, 32);
    });

    test('different info domains produce different keys', () async {
      const infoChat  = [0x63, 0x68, 0x61, 0x74]; // b'chat'
      const infoFile  = [0x66, 0x69, 0x6c, 0x65]; // b'file'

      final keyChat = await CryptoUtils.derivePairwiseKey(aliceKp, bobXPub, infoChat);
      final keyFile = await CryptoUtils.derivePairwiseKey(aliceKp, bobXPub, infoFile);

      final chatBytes = await keyChat.extractBytes();
      final fileBytes = await keyFile.extractBytes();

      expect(chatBytes, isNot(orderedEquals(fileBytes)),
          reason: 'Domain separation via info must yield distinct keys');
    });

    test('different peer pairs produce different shared keys', () async {
      final carolKp  = await CryptoUtils.generateXKeyPair();
      final carolPub = await CryptoUtils.xPubHex(carolKp);
      const info = [0];

      final aliceBob   = await CryptoUtils.derivePairwiseKey(aliceKp, bobXPub, info);
      final aliceCarol = await CryptoUtils.derivePairwiseKey(aliceKp, carolPub, info);

      final ab = await aliceBob.extractBytes();
      final ac = await aliceCarol.extractBytes();

      expect(ab, isNot(orderedEquals(ac)));
    });

    test('derivation is deterministic (same inputs → same key)', () async {
      const info = [42];
      final key1 = await CryptoUtils.derivePairwiseKey(aliceKp, bobXPub, info);
      final key2 = await CryptoUtils.derivePairwiseKey(aliceKp, bobXPub, info);

      final b1 = await key1.extractBytes();
      final b2 = await key2.extractBytes();
      expect(b1, orderedEquals(b2));
    });
  });
}
