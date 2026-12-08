import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:hyperdrop/core/crypto/key_store.dart';
import 'package:hyperdrop/core/crypto/noise_session.dart';
import 'package:hyperdrop/core/transfer/receiver.dart';
import 'package:hyperdrop/core/transfer/sender.dart';

/// Test de bout en bout sur socket reelle en boucle locale :
/// emetteur + recepteur + streaming chiffre + verification d'integrite.
void main() {
  test('transfert complet d\'un fichier multi-bandes', () async {
    final tmp = await Directory.systemTemp.createTemp('hyperdrop_test');
    addTearDown(() => tmp.deleteSync(recursive: true));

    // ---- Fichier source pseudo-aleatoire de 5 Mo (multi-bandes : >= 4 Mo) ----
    const size = 5 * 1024 * 1024;
    final srcPath = '${tmp.path}/source.bin';
    final rnd = _pseudoRandom(size);
    File(srcPath).writeAsBytesSync(rnd, flush: true);

    // ---- Identites distinctes ----
    final idA = DeviceIdentity(
        seed: Uint8List.fromList(List.filled(32, 1)),
        id: Uint8List.fromList(List.filled(16, 1)),
        name: 'Emetteur');
    final idB = DeviceIdentity(
        seed: Uint8List.fromList(List.filled(32, 2)),
        id: Uint8List.fromList(List.filled(16, 2)),
        name: 'Recepteur');

    // ---- Recepteur ----
    final recvDir = '${tmp.path}/received';
    final receiver = ReceiverSession(
      identity: idB,
      storeRoot: recvDir,
      pskResolver: (_, __) async => NoiseSession.derivePsk('7777'),
    );
    final recvPort = await receiver.start();
    addTearDown(receiver.close);

    var offerResolved = false;
    receiver.onEvent = (ReceiverEvent e) {
      if (e.kind == ReceiverEventKind.offerReceived && !offerResolved) {
        offerResolved = true;
        receiver.resolveOffer(e.batchId!, true);
      }
    };

    // ---- Emetteur ----
    final sender = SenderSession(
      host: '127.0.0.1',
      port: recvPort,
      psk: NoiseSession.derivePsk('7777'),
      identity: idA,
      onProgress: (_) {},
    );

    await sender.sendBatch([srcPath]);

    // ---- Verification ----
    final received = File('$recvDir/source.bin');
    expect(received.existsSync(), isTrue, reason: 'fichier recu');
    final got = received.readAsBytesSync();
    expect(got.length, size);
    // Comparaison d'integrite octet par octet (5 Mo : raisonnable en test).
    expect(got, rnd);
  });

  test('transfert de plusieurs fichiers, dont un dossier aplati', () async {
    final tmp = await Directory.systemTemp.createTemp('hyperdrop_test');
    addTearDown(() => tmp.deleteSync(recursive: true));

    Directory('${tmp.path}/docs').createSync();
    File('${tmp.path}/a.txt').writeAsStringSync('A' * 1000);
    File('${tmp.path}/docs/b.txt').writeAsStringSync('B' * 2000);

    final idA = DeviceIdentity(
        seed: Uint8List.fromList(List.filled(32, 3)),
        id: Uint8List.fromList(List.filled(16, 3)),
        name: 'A');
    final idB = DeviceIdentity(
        seed: Uint8List.fromList(List.filled(32, 4)),
        id: Uint8List.fromList(List.filled(16, 4)),
        name: 'B');

    final receiver = ReceiverSession(
      identity: idB,
      storeRoot: '${tmp.path}/recv',
      pskResolver: (_, __) async => NoiseSession.derivePsk('0000'),
    );
    final recvPort = await receiver.start();
    addTearDown(receiver.close);
    receiver.onEvent = (ReceiverEvent e) {
      if (e.kind == ReceiverEventKind.offerReceived) {
        receiver.resolveOffer(e.batchId!, true);
      }
    };

    final sender = SenderSession(
      host: '127.0.0.1',
      port: recvPort,
      psk: NoiseSession.derivePsk('0000'),
      identity: idA,
      onProgress: (_) {},
    );

    await sender.sendBatch([
      '${tmp.path}/a.txt',
      '${tmp.path}/docs',
    ]);

    expect(File('${tmp.path}/recv/a.txt').existsSync(), isTrue);
    expect(File('${tmp.path}/recv/docs/b.txt').existsSync(), isTrue);
    expect(File('${tmp.path}/recv/docs/b.txt').readAsStringSync(), 'B' * 2000);
  });
}

/// Pseudo-aleatoire deterministe (xorshift) : reproductible, pas d'entropie
/// systeme necessaire ; taille quelconque.
Uint8List _pseudoRandom(int n) {
  final out = Uint8List(n);
  var state = 0x9E3779B97F4A7C15;
  for (var i = 0; i < n; i++) {
    state ^= state << 13;
    state &= 0xFFFFFFFFFFFFFFFF;
    state ^= state >> 7;
    state ^= state << 17;
    state &= 0xFFFFFFFFFFFFFFFF;
    out[i] = state & 0xFF;
  }
  return out;
}
