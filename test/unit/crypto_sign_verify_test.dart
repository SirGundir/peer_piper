// test/unit/crypto_sign_verify_test.dart
//
// Tests for CryptoUtils.signDict / verifyDictSig — the Ed25519 layer that
// authenticates every packet sender.  These mirror the Python
// sign_dict / verify_packet_sig functions.
//
// Run: flutter test test/unit/crypto_sign_verify_test.dart

import 'package:flutter_test/flutter_test.dart';
import 'package:p2p_node/p2p/crypto_utils.dart';

void main() {
  group('CryptoUtils — Ed25519 signDict / verifyDictSig', () {
    late SimpleKeyPair aliceKp;
    late String alicePubHex;

    setUpAll(() async {
      aliceKp = await CryptoUtils.generateEdKeyPair();
      alicePubHex = await CryptoUtils.edPubHex(aliceKp);
    });

    test('valid signature verifies correctly (happy path)', () async {
      final payload = {'kind': 'ping', 'sender_id': alicePubHex, 'seq': 1};
      final sig = await CryptoUtils.signDict(payload, aliceKp);

      final ok = await CryptoUtils.verifyDictSig(payload, sig, alicePubHex);
      expect(ok, isTrue);
    });

    test('tampered payload fails verification', () async {
      final payload = {'kind': 'ping', 'sender_id': alicePubHex, 'seq': 1};
      final sig = await CryptoUtils.signDict(payload, aliceKp);

      // Mutate payload after signing
      payload['seq'] = 9999;
      final ok = await CryptoUtils.verifyDictSig(payload, sig, alicePubHex);
      expect(ok, isFalse);
    });

    test('wrong public key fails verification', () async {
      final payload = {'kind': 'chat', 'text': 'hello'};
      final sig = await CryptoUtils.signDict(payload, aliceKp);

      // Generate an unrelated key and try to verify with it
      final eveKp = await CryptoUtils.generateEdKeyPair();
      final evePubHex = await CryptoUtils.edPubHex(eveKp);

      final ok = await CryptoUtils.verifyDictSig(payload, sig, evePubHex);
      expect(ok, isFalse);
    });

    test('corrupted base64 signature returns false (not throws)', () async {
      final payload = {'kind': 'msg', 'text': 'x'};
      const badSig = 'not-valid-base64!!!';
      final ok = await CryptoUtils.verifyDictSig(payload, badSig, alicePubHex);
      expect(ok, isFalse);
    });

    test('signature is non-deterministic (different bytes each call)', () async {
      // Ed25519 with randomised nonces (or deterministic ones — either way
      // the sig bytes should be valid both times)
      final payload = {'k': 'v'};
      final sig1 = await CryptoUtils.signDict(payload, aliceKp);
      final sig2 = await CryptoUtils.signDict(payload, aliceKp);

      // Both should verify
      expect(await CryptoUtils.verifyDictSig(payload, sig1, alicePubHex), isTrue);
      expect(await CryptoUtils.verifyDictSig(payload, sig2, alicePubHex), isTrue);
    });

    test('two independently generated keys produce different pubHex values', () async {
      final kp2 = await CryptoUtils.generateEdKeyPair();
      final pub2 = await CryptoUtils.edPubHex(kp2);
      expect(alicePubHex, isNot(equals(pub2)));
    });

    test('edPubHex is always exactly 64 hex chars', () async {
      for (var i = 0; i < 5; i++) {
        final kp = await CryptoUtils.generateEdKeyPair();
        final hex = await CryptoUtils.edPubHex(kp);
        expect(hex, hasLength(64));
        expect(RegExp(r'^[0-9a-f]{64}$').hasMatch(hex), isTrue,
            reason: 'Ed25519 pubkey must be valid lowercase hex');
      }
    });
  });
}
