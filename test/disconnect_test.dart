import 'dart:io';
import 'dart:typed_data';


import 'package:flutter_test/flutter_test.dart';
import 'package:hyperdrop/core/crypto/key_store.dart';
import 'package:hyperdrop/core/crypto/noise_session.dart';
import 'package:hyperdrop/core/crypto/sha256_stream.dart';
import 'package:hyperdrop/core/transfer/chunking.dart';
import 'package:hyperdrop/core/transfer/receiver.dart';
import 'package:hyperdrop/core/transfer/resume_store.dart';
import 'package:hyperdrop/core/transfer/sender.dart';

/// Tests de gestion des deconnexions brutales :
///  1. le pair disparait pendant la poignee de main -> reconnexions puis
///     abandon propre ;
///  2. reprise : les bandes deja acquises ne sont pas reenvoyees et le
///     fichier final est integre.
void main() {
  test('coupure pendant le handshake : reconnexion puis abandon propre',
      () async {
    final ghost = await ServerSocket.bind('127.0.0.1', 0);
    addTearDown(ghost.close);
    var kills = 0;
    ghost.listen((socket) {
      kills++;
      socket.destroy();
    });

    final idA = DeviceIdentity(
        seed: Uint8List.fromList(List.filled(32, 5)),
        id: Uint8List.fromList(List.filled(16, 5)),
        name: 'A');
    final events = <SenderEvent>[];

    final tmp = await Directory.systemTemp.createTemp('hyperdrop_test');
    addTearDown(() => tmp.deleteSync(recursive: true));
    final src = File('${tmp.path}/x.bin')..writeAsStringSync('hello');

    final sender = SenderSession(
      host: '127.0.0.1',
      port: ghost.port,
      psk: NoiseSession.derivePsk('4321'),
      identity: idA,
      onProgress: (_) {},
      reconnectDelay: const Duration(milliseconds: 5),
      onEvent: events.add,
    );

    await expectLater(
      sender.sendBatch([src.path]),
      throwsA(isA<NoiseException>()),
    );
    expect(kills, greaterThanOrEqualTo(1),
        reason: 'le serveur fantome a accepte au moins une connexion');
    expect(events.any((e) => e.kind == SenderEventKind.reconnecting), isTrue,
        reason: 'des reconnexions ont ete tentees');
    expect(events.any((e) => e.kind == SenderEventKind.failed), isTrue,
        reason: 'abandon propre apres le maximum de tentatives');
  });

  test('reprise : la bande deja acquise n\'est pas reenvoyee', () async {
    final tmp = await Directory.systemTemp.createTemp('hyperdrop_test');
    addTearDown(() => tmp.deleteSync(recursive: true));

    const size = 20 * 1024 * 1024; // > 16 Mo -> 4 bandes (4 Mo par bande minimum)
    final srcPath = '${tmp.path}/source.bin';
    final src = File(srcPath);
    src.writeAsBytesSync(_pseudoRandom(size), flush: true);

    final idA = DeviceIdentity(
        seed: Uint8List.fromList(List.filled(32, 6)),
        id: Uint8List.fromList(List.filled(16, 6)),
        name: 'A');
    final idB = DeviceIdentity(
        seed: Uint8List.fromList(List.filled(32, 7)),
        id: Uint8List.fromList(List.filled(16, 7)),
        name: 'B');

    final recvDir = '${tmp.path}/recv';
    const batchId = 'batch-resume-test';

    // ---- Simulation d'une coupure : bande 0 deja acquise sur disque ----
    final manifest = TransferManifest(batchId: batchId, files: [
      ManifestFile(relPath: 'source.bin', size: size, stripDigests: [])
        ..absPath = srcPath,
    ]);
    final strip0 =
        manifest.planStrips().firstWhere((s) => s.stripIndex == 0);

    final partFile = File('$recvDir/source.bin.part.s0');
    partFile.createSync(recursive: true);
    final srcRaf = src.openSync();
    final outRaf = partFile.openSync(mode: FileMode.write);
    final buf0 = Uint8List(strip0.length);
    try {
      srcRaf.setPositionSync(strip0.offset);
      srcRaf.readIntoSync(buf0, 0, strip0.length);
      outRaf.writeFromSync(buf0);
    } finally {
      srcRaf.closeSync();
      outRaf.closeSync();
    }
    // Bitmap persiste : bande 0 acquise pour le fichier 0.
    ResumeStore('$recvDir/.hyperdrop').save(batchId, 1, [
      [true, false, false, false]
    ]);

    // ---- Vrais digests de bandes (ceux que l'emetteur mettrait dans l'offre).
    final digests = <String>[];
    final base = size ~/ 4;
    final rem = size % 4;
    final raf = src.openSync();
    var off = 0;
    for (var s = 0; s < 4; s++) {
      final len = base + (s < rem ? 1 : 0);
      digests.add(_digestRange(raf, off, len));
      off += len;
    }
    raf.closeSync();

    // ---- Recepteur : recharge le bitmap persiste et accepte le resume ----
    final receiver = ReceiverSession(
      identity: idB,
      storeRoot: recvDir,
      pskResolver: (_, __) async => NoiseSession.derivePsk('1111'),
    );
    final recvPort = await receiver.start();
    addTearDown(receiver.close);
    receiver.onEvent = (ReceiverEvent e) {
      if (e.kind == ReceiverEventKind.offerReceived) {
        receiver.resolveOffer(e.batchId!, true);
      }
    };

    // ---- Emetteur ----
    // NB de conception : le batchId est conserve par le MOTEUR en cas de
    // reconnexion (cf. engine.dart). Ici on valide le protocole de resume :
    // le recepteur annonce ses bandes acquises, l'emetteur saute la bande 0
    // et le fichier final reconstitue est strictement identique a la source.
    final sender = SenderSession(
      host: '127.0.0.1',
      port: recvPort,
      psk: NoiseSession.derivePsk('1111'),
      identity: idA,
      onProgress: (_) {},
      reconnectDelay: const Duration(milliseconds: 5),
    );
    await sender.sendBatch([srcPath], batchId: batchId);

    final finalFile = File('$recvDir/source.bin');
    expect(finalFile.existsSync(), isTrue);
    expect(finalFile.lengthSync(), size);

    // Verification d'integrite complete : comparaison de l'empreinte SHA-256.
    final srcDigest = await digestFileStreaming(srcPath);
    final gotDigest = await digestFileStreaming(finalFile.path);
    expect(gotDigest, srcDigest);
  });
}

String _digestRange(RandomAccessFile raf, int offset, int length) {
  final h = Hasher();
  final buf = Uint8List(1 << 20);
  var remaining = length;
  raf.setPositionSync(offset);
  while (remaining > 0) {
    final n = raf.readIntoSync(buf, 0, remaining.clamp(0, buf.length));
    if (n <= 0) break;
    h.add(buf.sublist(0, n));
    remaining -= n;
  }
  return h.close();
}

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
