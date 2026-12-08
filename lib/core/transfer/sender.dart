import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import '../crypto/key_store.dart' show DeviceIdentity;
import '../crypto/noise_session.dart';
import '../crypto/sha256_stream.dart';
import '../protocol/messages.dart';
import 'chunking.dart';
import '../constants.dart';

/// Session d'EMISSION.
///
///  1. Connexion TCP + poignee de main Noise (psk = PIN / QR).
///  2. hello + offer (manifeste complet avec digests de bandes).
///  3. Acceptation / reprise signalee par le recepteur.
///  4. N sockets paralleles (par defaut [K.parallelStreams]) : chaque socket
///     prend des bandes dans la file partagee, les stream depuis le disque
///     (lecture sequentielle, RAM constante), chiffre et envoie.
///  5. 'done' final + acquittement du recepteur.
///
/// Reprise : en cas de coupure, la session se reconnecte, renvoie l'offre
/// avec le meme batchId ; le recepteur repond 'resume' avec le bitmap des
/// bandes deja acquises -> seules les bandes manquantes sont reenvoyees.
class SenderSession {
  SenderSession({
    required this.host,
    required this.port,
    required this.psk,
    required this.identity,
    this.localName = 'Hyperdrop',
    required this.onProgress,
    this.maxStreams = K.parallelStreams,
    this.reconnectDelay = K.reconnectBaseDelay,
    this.onEvent,
  });

  final String host;
  final int port;
  final Uint8List psk;
  final DeviceIdentity identity;
  final String localName;

  /// Callback de progression (delta d'octets envoyes).
  final void Function(int bytesDelta) onProgress;
  final void Function(SenderEvent event)? onEvent;

  final int maxStreams;

  /// Delai de base de reconnexion (injectable : raccourci dans les tests).
  final Duration reconnectDelay;

  String? _currentBatchId;

  bool _cancelled = false;

  void cancel() => _cancelled = true;

  /// Transfere le lot [paths] (fichiers ou dossiers) vers le pair.
  ///
  /// [batchId] : identifiant de lot optionnel — DOIT etre fourni par le
  /// moteur pour que la reprise sur coupure reutilise le meme identifiant
  /// (le recepteur reconnait alors ses bandes deja acquises).
  Future<void> sendBatch(List<String> paths, {String? batchId}) async {
    final id = batchId ??
        'b${DateTime.now().millisecondsSinceEpoch}-${paths.length}';
    final manifest = await _buildManifest(paths, id);
    if (manifest.files.isEmpty) {
      onEvent?.call(const SenderEvent(
          kind: SenderEventKind.failed, message: 'aucun fichier a envoyer'));
      return;
    }
    onEvent?.call(SenderEvent(kind: SenderEventKind.started,
        message: '${manifest.files.length} fichier(s), '
            '${manifest.totalBytes} octets'));

    var attempt = 0;
    while (!_cancelled) {
      try {
        await _attempt(id, manifest);
        return;
      } catch (e) {
        if (_cancelled) return;
        // Code d'appairage errone : inutile de reessayer avec le meme code,
        // on echoue immediatement avec un message clair.
        if (_isAuthError(e)) {
          onEvent?.call(const SenderEvent(
              kind: SenderEventKind.rejected,
              message: 'Code incorrect'));
          rethrow;
        }
        attempt++;
        if (attempt > K.maxReconnectAttempts) {
          onEvent?.call(SenderEvent(
              kind: SenderEventKind.failed,
              message: 'abandon apres $attempt tentatives : $e'));
          rethrow;
        }
        onEvent?.call(SenderEvent(
            kind: SenderEventKind.reconnecting,
            attempt: attempt,
            message: 'coupure reseau, reprise dans '
                '${reconnectDelay.inMilliseconds * attempt}ms'));
        await Future<void>.delayed(reconnectDelay * attempt);
      }
    }
  }

  // =========================================================================
  // Une tentative complete (peut echouer -> reprise par sendBatch).
  // =========================================================================
  Future<void> _attempt(String batchId, TransferManifest manifest) async {
    final main = await _connectAndPair();
    // Acquittement global (declare hors du try : le catch doit pouvoir y
    // acceder pour liberer les sockets annexes en cas d'echec).
    final batchAcked = Completer<void>();
    try {
      await main.sendFrame(_control(ProtoMessage.hello(name: localName)));
      await main.sendFrame(_control(ProtoMessage.offer(
          batchId: batchId,
          files: manifest.files.map((f) => f.toJson()).toList())));

      final reply = await _readControl(main);
      final resumeBitmap = <int, List<bool>>{};
      if (reply.type == 'resume') {
        final bits = reply.fieldIntListList('done');
        for (var fi = 0; fi < bits.length; fi++) {
          resumeBitmap[fi] = bits[fi].map((b) => b == 1).toList();
        }
        onEvent?.call(const SenderEvent(kind: SenderEventKind.resumed));
      } else if (reply.type == 'reject') {
        onEvent?.call(const SenderEvent(kind: SenderEventKind.rejected));
        return;
      } else if (reply.type != 'accept') {
        throw NoiseException('accept/resume attendu, recu ${reply.type}');
      }

      await main.sendFrame(_control(ProtoMessage.begin(batchId: batchId)));
      _currentBatchId = batchId;

      // File de bandes partagee entre les sockets paralleles.
      // (layout identique des deux cotes : toujours K.parallelStreams bandes max)
      final strips = manifest.planStrips();
      final queue = List<Strip>.of(strips.reversed);

      // Acquittement global : les sockets annexes ne doivent PAS se fermer
      // des que leur worker a emis leurs dernieres trames. Sur Windows, un
      // close() avec des donnees non lues cote recepteur (RST) JETTE les
      // octets encore bufferises -> pertes aleatoires. On attend donc que
      // le recepteur ait verifie et acquitte le lot avant de fermer.
      //
      // TOUTES les sockets sont connectees et rattachees AVANT le premier
      // octet de donnees : (1) le recepteur ecrit les chunks en synchrone et
      // bloque son isolate pendant le flux — un connect arrive trop tard
      // peut depasser son timeout ; (2) le worker principal s'emparait de
      // toutes les bandes avant que les annexes soient pretes -> transfert
      // mono-socket.
      final extraFutures = <Future<void>>[];
      final extras = <NoiseSession>[];
      for (var i = 1; i < maxStreams; i++) {
        // Les sockets supplementaires font leur propre poignee de main
        // (rapide : X25519 + HMAC) puis se rattachent au lot deja negocie.
        final extra = await _connectAndPair();
        extras.add(extra);
      }
      for (final extra in extras) {
        extraFutures.add(_attachAndStream(extra, queue, manifest, resumeBitmap)
            // Une annexe en echec ne fait PAS echouer la tentative : quand
            // le lot est minuscule, il peut etre livre (et retire du
            // recepteur) avant que la derniere annexe ait fini de
            // s'attacher -> 'lot inconnu ou deja termine'. L'integrite reste
            // garantie par la verification cote recepteur + acquittement.
            .catchError((Object _) {})
            .then((_) => batchAcked.future)
            .whenComplete(() => extra.close()));
      }

      final mainWorker = _worker(main, queue, manifest, resumeBitmap);

      await mainWorker;
      if (_cancelled) return;

      // 2) done : demande d'acquittement. Le recepteur verifie le digest
      // SHA-256 de CHAQUE fichier livre (vs manifeste) et ne repond 'done'
      // qu'apres cette verification reussie : jamais de "Termine" sans
      // confirmation reseau.
      await main.sendFrame(_control(ProtoMessage.done(
          batchId: batchId,
          digests:
              manifest.files.map((f) => f.fileDigest ?? '').toList())));
      final ack = await _readControl(main);
      if (ack.type != 'done') {
        throw NoiseException('done attendu, recu ${ack.type}');
      }

      // 3) Le recepteur a verifie et livre : les annexes peuvent se fermer
      // (leur donnees sont integralement lues cote recepteur).
      if (!batchAcked.isCompleted) batchAcked.complete();
      await Future.wait(extraFutures);

      onEvent?.call(const SenderEvent(kind: SenderEventKind.completed));
    } catch (e) {
      // En cas d'echec de la tentative, on libere les annexes immediatement
      // (elles seront reconstruites a la reconnexion).
      if (!batchAcked.isCompleted) batchAcked.complete();
      rethrow;
    } finally {
      main.close();
    }
  }

  /// Socket supplementaire : hello + attach puis streaming direct.
  Future<void> _attachAndStream(
    NoiseSession session,
    List<Strip> queue,
    TransferManifest manifest,
    Map<int, List<bool>> resumeBitmap,
  ) async {
    await session.sendFrame(_control(ProtoMessage.hello(name: localName)));
    await session.sendFrame(_control(ProtoMessage.attach(batchId: _currentBatchId!)));
    final ack = await _readControl(session);
    if (ack.type != 'accept') {
      throw NoiseException('accept attendu (attach), recu ' + ack.type);
    }
    await _worker(session, queue, manifest, resumeBitmap);
  }

  /// Worker : depile des bandes et les stream (disque -> reseau chiffre).
  ///
  /// Chaque bande est lue sequentiellement : RAM constante + digest SHA-256
  /// continu calcule pendant la lecture (aucune seconde passe disque).
  Future<void> _worker(
    NoiseSession session,
    List<Strip> queue,
    TransferManifest manifest,
    Map<int, List<bool>> resumeBitmap,
  ) async {
    final sizer = ChunkSizer();
    // Tampon de concat reutilise (header 17 o + payload) : evite une copie
    // complete du chunk a chaque trame ([...header, ...data] allouait et
    // copiait plusieurs Mo par chunk).
    final scratch = Uint8List(DataHeader.encodedLength + K.maxChunkBytes);
    while (!_cancelled && queue.isNotEmpty) {
      final strip = queue.removeLast();
      final fi = strip.fileIndex;

      final raf = File(manifest.files[fi].absPath!).openSync();
      try {
        final skip = resumeBitmap[fi]?[strip.stripIndex] ?? false;
        if (skip) {
          // Bande deja acquise par le recepteur : rien a envoyer.
          continue;
        }

        final digester = Hasher();
        var sent = 0;
        while (sent < strip.length && !_cancelled) {
          final readLen =
              sizer.chunkSize.clamp(0, strip.length - sent);
          if (readLen <= 0) break;
          final buf = Uint8List(readLen);
          raf.setPositionSync(strip.offset + sent);
          final n = raf.readIntoSync(buf, 0, readLen);
          if (n <= 0) throw NoiseException('fin de fichier inattendue');
          final data = Uint8List.sublistView(buf, 0, n);
          digester.add(data);

          final header =
              DataHeader(fi, strip.stripIndex, strip.offset + sent, n);
          // NB : header.encode() inclut deja l'octet kind (voir DataHeader).
          scratch.setRange(0, DataHeader.encodedLength, header.encode());
          scratch.setRange(DataHeader.encodedLength,
              DataHeader.encodedLength + n, data);
          final plain =
              Uint8List.sublistView(scratch, 0, DataHeader.encodedLength + n);
          final sw = Stopwatch()..start();
          await session.sendFrame(plain);
          sw.stop();
          // Chunking adaptatif : mesure du debit effectif.
          sizer.observe(n, sw.elapsed);
          onProgress(n);
          sent += n;
        }

        // Digest de bande calcule pendant l'envoi : compare par le recepteur
        // au manifeste ; un mismatch declenche une erreur visible des deux cotes.
        final digest = digester.close();
        if (digest != manifest.files[fi].stripDigests[strip.stripIndex]) {
          throw NoiseException(
              "digest local different de l'attendu (${manifest.files[fi].relPath} "
              'bande ${strip.stripIndex})');
        }
      } finally {
        raf.closeSync();
      }
    }
  }

  Future<NoiseSession> _connectAndPair() async {
    final socket =
        await Socket.connect(host, port, timeout: const Duration(seconds: 10));
    final session = await NoiseSession.initiate(
      transport: SocketNoiseTransport(socket),
      psk: psk,
      selfId: identity.id,
      selfSeed: identity.seed,
    );
    return session;
  }

  // =========================================================================
  // Manifeste.
  // =========================================================================

  /// Construit le manifeste : aplatissement des dossiers + digests de bandes
  /// en streaming disque.
  Future<TransferManifest> _buildManifest(
      List<String> paths, String batchId) async {
    final entries = <({String absPath, String relPath})>[];
    for (final path in paths) {
      final type = FileSystemEntity.typeSync(path);
      if (type == FileSystemEntityType.directory) {
        // Convention : les fichiers d'un dossier garde le nom du dossier
        // comme prefixe (envoyer 'docs' recree 'docs/b.txt' chez le pair).
        final base = _baseName(path);
        await for (final e
            in Directory(path).list(recursive: true, followLinks: false)) {
          if (e is File) {
            var rel = e.path.substring(path.length).replaceAll('\\', '/');
            while (rel.startsWith('/')) {
              rel = rel.substring(1);
            }
            entries.add((
              absPath: e.path,
              relPath: rel.isEmpty ? base : '$base/$rel',
            ));
          }
        }
      } else if (type == FileSystemEntityType.file) {
        entries.add((absPath: path, relPath: _baseName(path)));
      }
    }

    final manifestFiles = <ManifestFile>[];
    for (final e in entries) {
      final file = File(e.absPath);
      final size = file.lengthSync();
      final n = TransferManifest.stripCountFor(size, maxStreams);
      // Digest du fichier ENTIER (streaming disque, RAM constante) : envoye
      // dans le manifeste, le recepteur verifie le fichier livre avec avant
      // d'acquitter le lot (verification de bout en bout, pas seulement par
      // bande).
      final fileDigest = await digestFileStreaming(e.absPath);
      final digests = <String>[];
      if (n == 1) {
        digests.add(fileDigest);
      } else {
        // Digest par bande : streaming par plage.
        final base = size ~/ n;
        final rem = size % n;
        final raf = file.openSync();
        try {
          var off = 0;
          for (var s = 0; s < n; s++) {
            final len = base + (s < rem ? 1 : 0);
            digests.add(_digestRangeAt(raf, off, len));
            off += len;
          }
        } finally {
          raf.closeSync();
        }
      }
      manifestFiles.add(ManifestFile(
          relPath: e.relPath,
          size: size,
          stripDigests: digests,
          fileDigest: fileDigest)
        ..absPath = e.absPath);
    }
    return TransferManifest(batchId: batchId, files: manifestFiles);
  }

  String _digestRangeAt(RandomAccessFile raf, int offset, int length) {
    return hashRange(raf, offset, length);
  }

  String _baseName(String path) =>
      path.replaceAll('\\', '/').split('/').last;

  /// Erreur d'authentification (mauvais PIN/QR) : le handshake echoue avec
  /// une preuve HMAC invalide — reessayer ne changerait rien.
  bool _isAuthError(Object e) =>
      e is NoiseException &&
      (e.message.contains('Code incorrect') ||
          e.message.contains('preuve') ||
          e.message.contains('msg2') ||
          e.message.contains('msg4') ||
          e.message.contains('MAC2'));
}

/// Evenements de session d'emission : started, resumed, rejected,
/// reconnecting, completed, failed.
enum SenderEventKind { started, resumed, rejected, reconnecting, completed, failed }

class SenderEvent {
  const SenderEvent({required this.kind, this.attempt = 0, this.message});
  final SenderEventKind kind;
  final int attempt;
  final String? message;
}

/// Adaptateur Socket -> NoiseTransport (public : reutilise par le recepteur).
class SocketNoiseTransport implements NoiseTransport {
  SocketNoiseTransport(this.socket);
  final Socket socket;

  @override
  void add(List<int> bytes) => socket.add(bytes);

  @override
  Stream<List<int>> get input => socket;

  @override
  void close() => socket.destroy();
}

List<int> _control(ProtoMessage m) => [0, ...m.encode()];

Future<ProtoMessage> _readControl(NoiseSession session) async {
  final frame = await session.readFrame();
  if (frame.isEmpty || frame[0] != 0) {
    throw NoiseException('trame de controle attendue');
  }
  return ProtoMessage.decode(Uint8List.sublistView(frame, 1));
}
