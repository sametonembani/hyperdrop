import 'dart:async';
import 'dart:convert' show utf8;
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:hyperdrop/core/crypto/noise_hkdf.dart';
import 'package:hyperdrop/core/crypto/noise_session.dart';

/// Canal en boucle locale pour tester le protocole sans socket.
///
/// L'ecriture est bufferisee : [flush] pousse les octets vers le pair.
/// Ceci permet de tester le protocole pas a pas, comme sur un reseau lent.
class TestChannel implements NoiseTransport {
  TestChannel._(this._outgoing, this._incoming);

  final StreamController<List<int>> _outgoing;
  final Stream<List<int>> _incoming;
  final List<int> _pendingOut = [];

  static (TestChannel, TestChannel) pair() {
    final aOut = StreamController<List<int>>();
    final bOut = StreamController<List<int>>();
    final a = TestChannel._(aOut, bOut.stream);
    final b = TestChannel._(bOut, aOut.stream);
    return (a, b);
  }

  /// Adaptateur consomme par NoiseSession (abonnement unique au flux entrant).
  NoiseTransport transport() => _ChannelTransport(this);

  /// Pousse les octets bufferises vers le pair.
  void flush() {
    if (_pendingOut.isEmpty) return;
    final data = Uint8List.fromList(_pendingOut);
    _pendingOut.clear();
    _outgoing.add(data);
  }

  @override
  void add(List<int> bytes) => _pendingOut.addAll(bytes);

  @override
  Stream<List<int>> get input => _incoming;

  @override
  void close() => _outgoing.close();
}

class _ChannelTransport implements NoiseTransport {
  _ChannelTransport(this._channel);
  final TestChannel _channel;

  @override
  void add(List<int> bytes) => _channel.add(bytes);

  @override
  Stream<List<int>> get input => _channel.input;

  @override
  void close() => _channel.close();
}

void main() {
  test('HKDF : vecteur RFC 5869 cas 1', () {
    final ikm = Uint8List.fromList(List.filled(22, 0x0b));
    final salt = Uint8List.fromList(
        [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c]);
    final info =
        Uint8List.fromList([0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9]);
    final okm = hkdf(ikm, salt, info, 42);
    const expected =
        '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865';
    expect(bytesToHex(okm), expected);
  });

  test('hkdfExpand deterministe et longueur respectee', () {
    final prk = hkdfExtract(Uint8List(32), Uint8List.fromList(List.filled(32, 1)));
    final a = hkdfExpand(prk, utf8.encode('i2r'), 32);
    final b = hkdfExpand(prk, utf8.encode('i2r'), 32);
    final c = hkdfExpand(prk, utf8.encode('r2i'), 32);
    expect(a, b);
    expect(a, isNot(c));
    expect(a.length, 32);
  });

  test('poignee de main complete : cles croisees et donnees chiffrees',
      () async {
    final (chanI, chanR) = TestChannel.pair();
    final psk = NoiseSession.derivePsk('1234');
    final seedI = Uint8List.fromList(List.filled(32, 0x11));
    final seedR = Uint8List.fromList(List.filled(32, 0x22));
    final idI = Uint8List.fromList(List.filled(16, 0xAA));
    final idR = Uint8List.fromList(List.filled(16, 0xBB));

    // Les canaux bufferisent : un timer pousse les octets regulierement.
    final timer = Timer.periodic(const Duration(milliseconds: 2), (_) {
      chanI.flush();
      chanR.flush();
    });
    addTearDown(timer.cancel);

    // Les deux futurs sont crees AVANT tout await : initiate doit pouvoir
    // envoyer msg1 pendant que respond attend, sinon deadlock de test.
    final tI = chanI.transport();
    final tR = chanR.transport();
    final iFuture = NoiseSession.initiate(
        transport: tI, psk: psk, selfId: idI, selfSeed: seedI);
    final rFuture = NoiseSession.respond(
        transport: tR,
        selfId: idR,
        selfSeed: seedR,
        pskResolver: (_) async => psk);

    final i = await iFuture;
    final r = await rFuture;

    expect(i.peerId, idR);
    expect(r.peerId, idI);

    // Chiffrement croise : i chiffre -> r dechiffre. Le payload transite
    // tel quel (le prefixe 'kind' est une convention de la couche transfert).
    await i.sendFrame(utf8.encode('bonjour depuis I'));
    chanI.flush();
    final received = await r.readFrame().timeout(const Duration(seconds: 5));
    expect(utf8.decode(received), 'bonjour depuis I');

    // Sens inverse.
    await r.sendFrame(utf8.encode('salut depuis R'));
    chanR.flush();
    final back = await i.readFrame().timeout(const Duration(seconds: 5));
    expect(utf8.decode(back), 'salut depuis R');

    // ---- Un mauvais PIN est rejete a la poignee de main ----
    final (badI, badR) = TestChannel.pair();
    final badTimer = Timer.periodic(const Duration(milliseconds: 2), (_) {
      badI.flush();
      badR.flush();
    });
    addTearDown(badTimer.cancel);

    final wrongPsk = NoiseSession.derivePsk('9999');
    // Les deux futurs sont crees avant tout await (meme regle que plus haut).
    final badFuture = NoiseSession.initiate(
        transport: badI.transport(), psk: psk, selfId: idI, selfSeed: seedI);
    final badResponder = NoiseSession.respond(
        transport: badR.transport(),
        selfId: idR,
        selfSeed: seedR,
        pskResolver: (_) async => wrongPsk);

    // Le repondeur rejette le mauvais PIN (MAC1 invalide).
    await expectLater(badResponder, throwsA(isA<NoiseException>()));

    // L'initiateur du mauvais PIN reste en attente de msg2 (le repondeur a
    // echoue avant de repondre). On ferme le canal : son attente est rejetee
    // avec NoiseException, qu'on intercepte explicitement.
    badI.close();
    badR.close();
    await expectLater(badFuture, throwsA(isA<NoiseException>()));
  });
}

String bytesToHex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();
