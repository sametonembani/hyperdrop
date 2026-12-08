// Test E2E du câblage complet des modes (à la SHAREit) :
//   recepteur : engine.startReceiveMode() -> PIN affiche, acceptation auto
//   emetteur  : engine.sendWithSecret(pair, PIN, fichiers)
// Valide toute la chaine production : handshake PSK, offre, auto-accept,
// transfert multi-sockets, assemblage final dans Telechargements.
//
// Les services de path_provider sont mockés vers un dossier temporaire.
//
// NB : ce test utilise des ports de test dedies (53011/53012) pour ne pas
// entrer en conflit avec des instances GUI eventuellement actives.
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hyperdrop/core/discovery/discovery_service.dart';
import 'package:hyperdrop/state/engine.dart';
import 'package:hyperdrop/state/providers.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const ppChannel = MethodChannel('plugins.flutter.io/path_provider');
  late Directory tmp;

  setUpAll(() async {
    tmp = await Directory.systemTemp.createTemp('hyperdrop_modes_test');
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(ppChannel, (call) async {
      switch (call.method) {
        case 'getApplicationSupportPath':
        case 'getApplicationSupportDirectory':
          return '${tmp.path}/support';
        case 'getDownloadsPath':
        case 'getDownloadsDirectory':
          return '${tmp.path}/downloads';
        case 'getApplicationDocumentsPath':
        case 'getApplicationDocumentsDirectory':
          return '${tmp.path}/documents';
        case 'getTemporaryPath':
          return '${tmp.path}/tmp';
        default:
          return '${tmp.path}/misc';
      }
    });
  });

  tearDownAll(() async {
    try {
      tmp.deleteSync(recursive: true);
    } catch (_) {}
  });

  test('notifier riverpod : notification meme quand l etat est le meme objet',
      () {
    // Regression : le moteur mute le meme TransferManagerState. Sans
    // l'override d'updateShouldNotify, Riverpod sautait la notification
    // (identical(previous, next)) -> la barre ne bougeait jamais.
    final container = ProviderContainer();
    addTearDown(container.dispose);
    final notifier = container.read(transferManagerProvider.notifier);
    final state = container.read(transferManagerProvider);
    expect(notifier.updateShouldNotify(state, state), isTrue);
  });

  test('mode RECEVOIR + ENVOYER : transfert complet via le PIN du recepteur',
      () async {
    // --- Cote recepteur : moteur complet, mode Recevoir, acceptation auto ---
    final receiver = TransferEngine();
    await receiver.start(basePortOverride: 53011);
    await receiver.startReceiveMode(autoAccept: true);
    final pin = receiver.state.receivePin!;
    expect(pin.length, 4, reason: 'le PIN affiche doit faire 4 chiffres');

    // --- Cote emetteur : moteur complet, fichier source --------------------
    final sender = TransferEngine();
    await sender.start(basePortOverride: 53012);

    final src = File('${tmp.path}/photo_test.bin');
    src.writeAsBytesSync(_pseudoRandom(3 * 1024 * 1024), flush: true);

    // Pair tel qu'il serait decouvert par les beacons (mode Recevoir).
    final peer = Peer(
      id: 'test-peer',
      name: 'Recepteur-Test',
      address: '127.0.0.1',
      dataPort: 53011,
      lastSeen: DateTime.now(),
      receiving: true,
    );

    // L'utilisateur saisit le PIN affiche sur l'ecran du recepteur.
    // Regression UI : le notifier doit emettre des notifications
    // INTERMEDIAIRES pendant le transfert (tick 100 ms), sinon la barre
    // saute de vide a Termine.
    var notifications = 0;
    var maxSeenBytes = -1;
    void onEngineChange() {
      notifications++;
      final j = sender.state.jobs.single;
      if (j.doneBytes > maxSeenBytes) maxSeenBytes = j.doneBytes;
    }

    sender.addListener(onEngineChange);
    await sender.sendWithSecret(peer, pin, [src.path]);
    sender.removeListener(onEngineChange);

    // --- Verifications ----------------------------------------------------
    final job = sender.state.jobs.single;
    expect(job.status, JobStatus.completed,
        reason: 'job emetteur : ${job.status} ${job.error ?? ''}');
    expect(notifications, greaterThanOrEqualTo(2),
        reason: 'l\'UI doit recevoir des notifications de progression '
            '(recues : $notifications)');
    expect(maxSeenBytes, inInclusiveRange(1, job.totalBytes),
        reason: 'une progression partielle doit etre visible '
            '(max vu : $maxSeenBytes / ${job.totalBytes})');

    final receivedJobs = receiver.state.jobs;
    expect(receivedJobs, isNotEmpty, reason: 'un job de reception doit exister');
    expect(receivedJobs.single.status, JobStatus.completed,
        reason: 'job recepteur : ${receivedJobs.single.status} '
            '${receivedJobs.single.error ?? ''}');

    final storeRoot = receiver.state.storePath!;
    final finalFile = File('$storeRoot/photo_test.bin');
    expect(finalFile.existsSync(), isTrue,
        reason: 'le fichier livre doit exister dans Telechargements');
    expect(finalFile.lengthSync(), src.lengthSync());

    receiver.stopReceiveMode();
    receiver.stop();
    sender.stop();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('mauvais code : echec immediat (pas de boucle de reconnexion)',
      () async {
    final receiver = TransferEngine();
    await receiver.start(basePortOverride: 53021);
    await receiver.startReceiveMode(autoAccept: true);

    final sender = TransferEngine();
    await sender.start(basePortOverride: 53022);

    final src = File('${tmp.path}/photo2.bin');
    src.writeAsBytesSync(Uint8List(64 * 1024), flush: true);

    final peer = Peer(
      id: 'test-peer-2',
      name: 'Recepteur-Test',
      address: '127.0.0.1',
      dataPort: 53021,
      lastSeen: DateTime.now(),
      receiving: true,
    );

    final sw = Stopwatch()..start();
    // Code volontairement errone.
    await sender.sendWithSecret(peer, '9999', [src.path]);
    final elapsed = sw.elapsed;

    final job = sender.state.jobs.single;
    expect(
        job.status,
        anyOf(JobStatus.rejected, JobStatus.failed),
        reason: 'le job doit echouer, pas tourner indefiniment '
            '(statut : ${job.status})');
    expect(job.error, isNotNull);
    expect(elapsed.inSeconds, lessThan(20),
        reason: 'l\'echec doit etre immediat (ecoule : ${elapsed.inSeconds}s)');

    receiver.stopReceiveMode();
    receiver.stop();
    sender.stop();
  }, timeout: const Timeout(Duration(minutes: 2)));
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
