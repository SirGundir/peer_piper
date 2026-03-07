// test/unit/packet_builder_signed_test.dart
//
// Tests for PacketBuilder (instance methods) — verifies that signed headers
// contain mandatory fields, correct kinds, and pass PacketVerifier.
//
// Run: flutter test test/unit/packet_builder_signed_test.dart

import 'package:flutter_test/flutter_test.dart';
import 'package:p2p_node/p2p/crypto_utils.dart';
import 'package:p2p_node/p2p/packet.dart';

// Helper that sets up a real PacketBuilder backed by freshly generated keys.
Future<PacketBuilder> _makeBuilder({String name = 'TEST_NODE'}) async {
  final edKp = await CryptoUtils.generateEdKeyPair();
  final xKp  = await CryptoUtils.generateXKeyPair();
  final myId    = await CryptoUtils.edPubHex(edKp);
  final myXPub  = await CryptoUtils.xPubHex(xKp);
  return PacketBuilder(
    signKeyPair: edKp,
    myId: myId,
    myName: name,
    myXPubHex: myXPub,
    myXKeyPair: xKp,
  );
}

void main() {
  group('PacketBuilder — signed header structure', () {
    late PacketBuilder pkt;
    late String myId;

    setUpAll(() async {
      pkt = await _makeBuilder(name: 'ALPHA');
      myId = (await pkt.ping('_')).cast<String, dynamic>()['sender_id'] as String;
    });

    test('ping header has required fields', () async {
      final h = await pkt.ping('ping-abc');
      expect(h['kind'], kPing);
      expect(h['sender_id'], myId);
      expect(h['sender_name'], 'ALPHA');
      expect(h['ping_id'], 'ping-abc');
      expect(h['sig'], isA<String>());
    });

    test('pong echoes the ping_id correctly', () async {
      final h = await pkt.pong('reply-xyz');
      expect(h['kind'], kPong);
      expect(h['ping_id'], 'reply-xyz');
      expect(h['sender_id'], myId);
    });

    test('ack carries msg_id', () async {
      final h = await pkt.ack('msg-001');
      expect(h['kind'], kAck);
      expect(h['msg_id'], 'msg-001');
    });

    test('peerChallenge carries challenge_id', () async {
      final h = await pkt.peerChallenge('chal-42');
      expect(h['kind'], kPeerChallenge);
      expect(h['challenge_id'], 'chal-42');
    });

    test('peerChallengeResponse carries the same challenge_id', () async {
      final h = await pkt.peerChallengeResponse('chal-42');
      expect(h['kind'], kPeerChallengeResp);
      expect(h['challenge_id'], 'chal-42');
    });

    test('sig verifies against the sender_id public key', () async {
      final h = await pkt.ping('vfy');
      final sig       = h['sig'] as String;
      final senderId  = h['sender_id'] as String;
      final payload   = Map<String, dynamic>.from(h)..remove('sig');

      final ok = await CryptoUtils.verifyDictSig(payload, sig, senderId);
      expect(ok, isTrue, reason: 'Built header must have a valid signature');
    });

    test('different builders produce different sender_ids', () async {
      final pkt2 = await _makeBuilder(name: 'BETA');
      final h1 = await pkt.ping('x');
      final h2 = await pkt2.ping('x');
      expect(h1['sender_id'], isNot(equals(h2['sender_id'])));
    });

    test('packet kind constants have expected string values', () {
      expect(kPing,              'ping');
      expect(kPong,              'pong');
      expect(kAck,               'ack');
      expect(kE2eeText,          'e2ee_text');
      expect(kE2eeLlm,           'e2ee_llm');
      expect(kFileStart,         'file_start');
      expect(kFileChunk,         'file_chunk');
      expect(kFileComplete,      'file_complete');
      expect(kCallSignal,        'e2ee_call_signal');
      expect(kGossipSenderKey,   'gossip_sender_key');
      expect(kGossipGroupText,   'gossip_group_text');
      expect(kStoreForward,      'store_forward');
      expect(kPeerChallenge,     'peer_challenge');
      expect(kPeerChallengeResp, 'peer_challenge_response');
    });
  });

  group('PacketBuilder — e2eeText encryption / structure', () {
    late PacketBuilder alice;
    late PacketBuilder bob;
    late String bobXPub;

    setUpAll(() async {
      alice = await _makeBuilder(name: 'ALICE');
      bob   = await _makeBuilder(name: 'BOB');

      // Extract bob's xpub from a pong (sender_xpub is embedded in e2ee builds)
      final bobEdKp = await CryptoUtils.generateXKeyPair();
      bobXPub = await CryptoUtils.xPubHex(bobEdKp);
    });

    test('e2eeText header has ciphertext, nonce, sender_xpub, msg_id', () async {
      final h = await alice.e2eeText(bobXPub, 'secret message', 'msg-001');
      expect(h['kind'], kE2eeText);
      expect(h['ciphertext'], isA<String>());
      expect(h['nonce'], isA<String>());
      expect(h['sender_xpub'], isA<String>());
      expect(h['msg_id'], 'msg-001');
    });

    test('ciphertext is base64-encoded and non-empty', () async {
      final h = await alice.e2eeText(bobXPub, 'hello', 'msg-002');
      final ct = h['ciphertext'] as String;
      expect(ct, isNotEmpty);
      // Must decode without throwing
      expect(() => CryptoUtils.b64d(ct), returnsNormally);
    });

    test('two encryptions of same plaintext produce different ciphertexts', () async {
      final h1 = await alice.e2eeText(bobXPub, 'same', 'msg-003');
      final h2 = await alice.e2eeText(bobXPub, 'same', 'msg-004');
      // Random nonces ensure IND-CPA
      expect(h1['ciphertext'], isNot(equals(h2['ciphertext'])));
    });
  });
}
