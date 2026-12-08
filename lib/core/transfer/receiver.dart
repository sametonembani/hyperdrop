import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:path/path.dart' as p;

import '../crypto/key_store.dart' show DeviceIdentity;
import '../crypto/noise_session.dart';
import '../crypto/sha256_stream.dart' show Hasher, digestFileStreaming;
import '../protocol/messages.dart';
import 'chunking.dart';
import 'resume_store.dart';

/// Session de RECEPTION.
///
/// Un lot (batch) peut etre sert par PLUSIEURS sockets paralleles : la
/// premiere connexion fait l'offre (hello + offer), les suivantes se
/// rattachent au lot existant (hello + attach). Toutes partagent le meme
/// [_BatchState] (bitmap de reprise, digests en cours, descripteurs fichiers).
///
/// Gestion memoire : RAM constante. Chaque bande est ecrite sequentiellement
/// dans sa propre plage d'offsets (fichiers > 50 Go OK).
class ReceiverSession {
  ReceiverSession({
    required this.identity,
    required this.storeRoot,
    required this.pskResolver,
    this.onEvent,
    InternetAddress? host,
    this.port = 0,
  }) : host = host ?? InternetAddress.anyIPv4;

  final DeviceIdentity identity;
  final String storeRoot;

  /// Resout le psk pour un initiateur (UI : PIN / QR), null = refus.
  final Future<Uint8List?> Function(Uint8List initiatorId, String host)
      pskResolver;

  /// Non-final : assigne apres construction par les tests.
  void Function(ReceiverEvent event)? onEvent;
  final InternetAddress host;
  final int port;

  ServerSocket? _server;
  final List<StreamSubscription<dynamic>> _subs = [];
  bool _closed = false;
  final Map<String, Completer<bool>> _acceptByBatch = {};

  /// Registre des lots actifs, partage entre toutes les connexions.
  final Map<String, _BatchState> _batches = {};

  ResumeStore? _resume;

  Future<int> start() async {
    _resume = ResumeStore(p.join(storeRoot, '.hyperdrop'));
    _server = await ServerSocket.bind(host, port, shared: true);
    _subs.add(_server!.listen(_onConnection));
    return _server!.port;
  }

  void close() {
    if (_closed) return;
    _closed = true;
    for (final s in _subs) {
      s.cancel();
    }
    _server?.close();
    for (final c in _acceptByBatch.values) {
      if (!c.isCompleted) c.complete(false);
    }
    _acceptByBatch.clear();
    for (final b in _batches.values) {
      for (final r in b.stripFiles.values) {
        try {
          r.flushSync();
          r.closeSync();
        } catch (_) {}
      }
    }
    _batches.clear();
  }

  /// L'UI accepte ou refuse un lot entrant.
  ///
  /// NB : on complete sans retirer l'entree de la map — la session attend
  /// exactement ce completer ; l'entree est purgee a la fermeture.
  void resolveOffer(String batchId, bool accepted) {
    final c = _acceptByBatch[batchId];
    if (c != null && !c.isCompleted) c.complete(accepted);
  }

  // =========================================================================
  // Connexion entrante.
  // =========================================================================
  Future<void> _onConnection(Socket socket) async {
    if (_closed) {
      socket.destroy();
      return;
    }
    try {
      final session = await NoiseSession.respond(
        transport: _SocketTransport(socket),
        selfId: identity.id,
        selfSeed: identity.seed,
        pskResolver: (initiatorId) async =>
            await pskResolver(initiatorId, socket.remoteAddress.address),
      );
      await _serveSession(socket, session);
    } catch (e, st) {
      // Fermeture normale apres fin de travail (EOF) : pas une erreur.
      final benign =
          e is NoiseException && e.message.contains('connexion fermee');
      if (!benign) {
        final stack = st.toString().split('\n').take(40).join(' | ');
        _emit(ReceiverEvent(
            kind: ReceiverEventKind.peerError,
            message: '$e | $stack',
            host: socket.remoteAddress.address));
      }

      try {
        socket.destroy();
      } catch (_) {}
    }
  }

  Future<void> _serveSession(Socket socket, NoiseSession session) async {
    final hello = await _readControl(session, 'hello');
    final peerName = hello.fields['name'] as String? ?? 'Inconnu';

    final second = await _readControl(session, 'offer|attach');

    if (second.type == 'offer') {
      // ---- Connexion principale : nouvelle offre ----
      final batchId = second.fields['batch'] as String;
      final files = (second.fields['files'] as List)
          .cast<Map<String, dynamic>>()
          .map(OfferFile.fromJson)
          .toList();

      // Le completer est enregistre AVANT l'emission de l'evenement : si
      // l'UI repond de facon synchrone dans le handler, la reponse est
      // toujours capturee (sinon deadlock possible).
      // Cas d'une re-offre du meme lot (reconnexion de l'emetteur) : le
      // completer precedent est deja resolu, on l'accepte automatiquement
      // (le consentement utilisateur a deja ete donne).
      final previous = _acceptByBatch[batchId];
      final acceptCompleter = (previous != null && previous.isCompleted)
          ? (Completer<bool>()..complete(true))
          : _acceptByBatch.putIfAbsent(batchId, () => Completer<bool>());

      _emit(ReceiverEvent(
        kind: ReceiverEventKind.offerReceived,
        peerId: session.peerId,
        peerName: peerName,
        batchId: batchId,
        fileCount: files.length,
        totalBytes: files.fold<int>(0, (n, f) => n + f.size),
      ));

      final accepted = await acceptCompleter.future;
      if (!accepted) {
        await session.sendFrame(
            _control(ProtoMessage.reject(batchId: batchId)));
        socket.destroy();
        return;
      }

      // Etat du lot + reprise depuis le disque si une session precedente
      // a deja acquis des bandes.
      final prior = _resume!.load(batchId, files.length);
      final hasPrior = prior.any((l) => l.any((b) => b));
      final state = _BatchState(files: files, batchId: batchId, priorDone: prior);
      _batches[batchId] = state;

      // Purge les fichiers de bandes incomplets d'une session precedente :
      // une bande non marquee "done" repart de zero (son fichier peut
      // contenir des octets partiels d'un essai interrompu).
      for (final s in state.strips) {
        if (state.done[s.fileIndex][s.stripIndex]) continue;
        final basePath = state.basePaths.putIfAbsent(
            s.fileIndex, () => _targetPathFor(state.files[s.fileIndex].relPath));
        final partial = File(_stripPath(basePath, s.stripIndex));
        if (partial.existsSync()) {
          try {
            partial.deleteSync();
          } catch (_) {}
        }
      }

      if (hasPrior) {
        final bitmap = prior.map((l) => l.map((b) => b ? 1 : 0).toList()).toList();
        await session.sendFrame(
            _control(ProtoMessage.resume(batchId: batchId, stripsDone: bitmap)));
      } else {
        await session.sendFrame(
            _control(ProtoMessage.accept(batchId: batchId)));
      }

      await _readControl(session, 'begin');
      await _streamLoop(session, state, isMain: true);
      return;
    }

    // ---- Socket supplementaire : rattachement a un lot existant ----
    final batchId = second.fields['batch'] as String;
    final state = _batches[batchId];
    if (state == null) {
      await session.sendFrame(_control(ProtoMessage.error(
          'lot inconnu ou deja termine : $batchId')));
      socket.destroy();
      return;
    }
    await session.sendFrame(_control(ProtoMessage.accept(batchId: batchId)));
    await _streamLoop(session, state, isMain: false);
  }

  // =========================================================================
  // Boucle de streaming d'une socket (principale ou rattachee).
  // =========================================================================
  Future<void> _streamLoop(
    NoiseSession session,
    _BatchState state, {
    required bool isMain,
  }) async {
    try {
      while (true) {
        if (state.completed && !isMain) return; // les rattaches s'arretent
        final frame = await session.readFrame();
        if (frame.isEmpty) continue;
        final kind = frame[0];

        if (kind == 0) {
          final msg =
              ProtoMessage.decode(Uint8List.sublistView(frame, 1));
          if (msg.type == 'done') {
            if (!isMain) {
              throw NoiseException('done envoye par une socket rattachee');
            }
            _verifyAndComplete(state);
            // Verification de bout en bout : SHA-256 recalcule sur le
            // FICHIER LIVRE (disque) et compare au digest attendu envoye
            // par l'emetteur dans son 'done'. En cas d'ecart : aucune
            // reponse 'done' -> l'emetteur reste en echec, jamais "Termine".
            final expected =
                (msg.fields['digests'] as List? ?? const []).cast<String>();
            for (var fi = 0; fi < state.files.length; fi++) {
              final want = fi < expected.length ? expected[fi] : '';
              if (want.isEmpty) continue; // compat ancienne version
              var actual = state.fileDigests[fi];
              if (actual == null) {
                // Fichier livre hors assemblage (reprise complete d'une
                // session precedente) : relecture de verification.
                final delivered = state.deliveredPaths[fi];
                if (delivered == null) {
                  throw NoiseException(
                      'fichier non livre : ${state.files[fi].relPath}');
                }
                actual = digestFileStreaming(delivered);
              }
              if (actual != want) {
                throw NoiseException('digest du fichier livre invalide '
                    '(${state.files[fi].relPath})');
              }
            }
            _emit(ReceiverEvent(
                kind: ReceiverEventKind.batchComplete,
                batchId: state.batchId));
            await session
                .sendFrame(_control(ProtoMessage.done(batchId: state.batchId,
                    digests: [])));
            return;
          }
          if (msg.type == 'error') {
            throw NoiseException('emetteur : ${msg.fields['message']}');
          }
          throw NoiseException('message inattendu : ${msg.type}');
        } else if (kind == 1) {
          _handleDataChunk(state, frame);
        } else {
          throw NoiseException('type de trame inconnu : $kind');
        }
      }
    } catch (e) {
      // Fermeture propre : apres l'acquittement du lot, l'emetteur ferme les
      // sockets annexes ; leur lecture en attente leve NoiseException — ce
      // n'est pas une erreur, le lot est deja livre.
      if (!isMain && state.completed && e is NoiseException) {
        return;
      }
      rethrow;
    } finally {
      if (isMain) {
        // La fin de la socket principale clot le lot (meme en erreur).
        final b = _batches.remove(state.batchId);
        if (b != null && !state.completed) {
          _closeTargets(state);
        }
      }
    }
  }

  /// Traite une trame de donnees chiffree [kind=1][DataHeader][payload].
  ///
  /// Ecriture : un fichier par bande (`X.part.sN`), en mode append — le seul
  /// mode positionnel sans troncature fiable sur TOUS les OS (Windows tronque
  /// en writeOnly). Les chunks d'une bande arrivent sequentiellement depuis
  /// une seule socket, donc l'append est deterministe. Les bandes completes
  /// sont concatenees a la fin du fichier (`_assembleFile`).
  void _handleDataChunk(_BatchState state, Uint8List frame) {
    final header = DataHeader.decode(frame);
    final payload = Uint8List.sublistView(frame, DataHeader.encodedLength);

    final fi = header.fileId;
    final key = '$fi:${header.stripIdx}';
    final strip = state.stripByKey[key];
    if (strip == null) {
      throw NoiseException('bande inconnue : $key');
    }
    if (state.done[fi][header.stripIdx]) return; // deja acquis (reprise)

    final written = state.written[key] ?? 0;
    if (payload.length > strip.length - written) {
      throw NoiseException('payload depasse la bande $key');
    }

    final raf = state.stripFiles.putIfAbsent(key, () {
      final basePath = state.basePaths.putIfAbsent(
          fi, () => _targetPathFor(state.files[fi].relPath));
      return File(_stripPath(basePath, header.stripIdx))
          .openSync(mode: FileMode.append);
    });
    raf.writeFromSync(payload);

    state.digests.putIfAbsent(key, () => StripDigester()).add(payload);
    state.written[key] = written + payload.length;

    _emit(ReceiverEvent(
        kind: ReceiverEventKind.progress,
        batchId: state.batchId,
        fileIndex: fi,
        bytesDelta: payload.length));

    // Bande terminee : verification du digest + persistance de la reprise.
    if (state.written[key] == strip.length) {
      final actual = state.digests[key]!.close();
      if (actual != state.files[fi].stripDigests[header.stripIdx]) {
        throw NoiseException(
            'digest de bande invalide (${state.files[fi].relPath} '
            '#S${header.stripIdx})');
      }
      state.done[fi][header.stripIdx] = true;
      _resume!.save(state.batchId, state.files.length, state.done);
      _emit(ReceiverEvent(
          kind: ReceiverEventKind.stripComplete,
          batchId: state.batchId,
          fileIndex: fi,
          stripIndex: header.stripIdx));
      if (state.done[fi].every((b) => b)) {
        _assembleFile(state, fi);
      }
    }
  }

  /// Concatene les fichiers de bandes dans le fichier final, puis livre
  /// (renommage .part -> nom final).
  void _assembleFile(_BatchState state, int fi) {
    if (state.assembled.contains(fi)) return;
    state.assembled.add(fi);
    final basePath = state.basePaths.putIfAbsent(
        fi, () => _targetPathFor(state.files[fi].relPath));
    final stripsOfFile =
        state.strips.where((s) => s.fileIndex == fi).toList()
          ..sort((a, b) => a.stripIndex.compareTo(b.stripIndex));

    final out = File(basePath).openSync(mode: FileMode.write);
    // SHA-256 du fichier final calcule PENDANT la concatenation : evite une
    // relecture complete du fichier livre juste pour la verification.
    final hasher = Hasher();
    try {
      final buf = Uint8List(1 << 20);
      for (final s in stripsOfFile) {
        final stripFile = File(_stripPath(basePath, s.stripIndex));
        final r = stripFile.openSync(mode: FileMode.read);
        try {
          var remaining = s.length;
          while (remaining > 0) {
            final n = r.readIntoSync(buf, 0, remaining.clamp(0, buf.length));
            if (n <= 0) {
              throw NoiseException('fichier de bande incomplet : ${stripFile.path}');
            }
            out.writeFromSync(buf, 0, n);
            hasher.add(Uint8List.sublistView(buf, 0, n));
            remaining -= n;
          }
        } finally {
          r.closeSync();
        }
      }
    } finally {
      out.flushSync();
      out.closeSync();
    }
    state.fileDigests[fi] = hasher.close();

    // Supprime les fichiers de bandes (donnees integrees au fichier final).
    for (final s in stripsOfFile) {
      try {
        File(_stripPath(basePath, s.stripIndex)).deleteSync();
      } catch (_) {}
    }
    state.deliveredPaths[fi] = _finalizeFile(basePath, state.files[fi].size);
  }

  /// Chemin du fichier de bande : base.part.s<N>.
  String _stripPath(String basePath, int stripIdx) => '$basePath.s$stripIdx';

  /// Verifie que toutes les bandes sont acquises, puis clot le lot.
  ///
  /// Finalise aussi les fichiers complets restes en .part (cas d'une reprise
  /// ou TOUT etait deja acquis : aucune donnee n'a transite dans cette
  /// session, mais les fichiers doivent quand meme etre livres).
  void _verifyAndComplete(_BatchState state) {
    // Digests calcules pendant l'assemblage.
    final strips = state.strips;
    for (final s in strips) {
      if (!state.done[s.fileIndex][s.stripIndex]) {
        throw NoiseException('bande manquante a la fin : ${s.key}');
      }
    }
    state.completed = true;
    _resume!.clear(state.batchId);
    // Assemble chaque fichier complet non encore livre (cas d'une reprise
    // ou TOUT etait deja acquis : aucune donnee n'a transite dans cette
    // session, mais les fichiers doivent quand meme etre livres).
    final fileIndexes = state.strips.map((s) => s.fileIndex).toSet();
    for (final fi in fileIndexes) {
      if (!state.done[fi].every((b) => b)) continue;
      if (state.assembled.contains(fi)) continue;
      final basePath =
          state.basePaths[fi] ?? _targetPathFor(state.files[fi].relPath);
      // Deja livre lors d'une session precedente (final present) : rien a faire.
      final finalName = basePath.substring(0, basePath.length - '.part'.length);
      if (!File(finalName).existsSync()) {
        _assembleFile(state, fi);
      }
    }
    _closeTargets(state);
    _batches.remove(state.batchId);
  }

  void _closeTargets(_BatchState state) {
    for (final r in state.stripFiles.values) {
      try {
        r.flushSync();
        r.closeSync();
      } catch (_) {}
    }
    state.stripFiles.clear();
  }

  /// Tronque les octets residuels puis renomme .part -> nom final
  /// (anti-collision " (n)" si le nom final existe deja).
  String _finalizeFile(String path, int expectedSize) {
    final f = File(path);
    if (!f.existsSync()) return path;
    try {
      if (f.lengthSync() > expectedSize) {
        final raf = f.openSync(mode: FileMode.writeOnly);
        raf.truncateSync(expectedSize);
        raf.closeSync();
      }
      if (p.extension(path) == '.part') {
        var finalPath = p.withoutExtension(path);
        if (File(finalPath).existsSync()) {
          final stem = p.basenameWithoutExtension(finalPath);
          final dir = p.dirname(finalPath);
          final ext = p.extension(finalPath);
          var i = 1;
          while (File(p.join(dir, '$stem ($i)$ext')).existsSync()) {
            i++;
          }
          finalPath = p.join(dir, '$stem ($i)$ext');
        }
        f.renameSync(finalPath);
        path = finalPath;
      }
    } catch (_) {
      // Renommage impossible (fichier ouvert ailleurs) : on garde .part ;
      // la prochaine session de reprise finalisera.
    }
    return path;
  }

  /// Chemin de destination (anti-collision "(n)", sanite des composants).
  ///
  /// Un .part EXISTANT est REUTILISE (cas reprise : le contenu des bandes
  /// deja acquises est present et sera laisse intact). Un .part stale d'un
  /// autre transfert est impossible a distinguer : la verification du digest
  /// de bande echouera bruyamment le cas echeant (jamais de corruption
  /// silencieuse).
  String _targetPathFor(String relPath) {
    final safe = relPath
        .replaceAll('..', '')
        .replaceAll(RegExp(r'^[\\/]+'), '')
        .replaceAll(RegExp(r'[<>:"|?*]'), '_');
    final target = p.join(storeRoot, '$safe.part');
    Directory(p.dirname(target)).createSync(recursive: true);
    return target;
  }

  /// Lit une trame de controle (kind 0) dont le type doit etre dans [expected].
  Future<ProtoMessage> _readControl(
      NoiseSession session, String expected) async {
    final frame = await session.readFrame();
    if (frame.isEmpty || frame[0] != 0) {
      throw NoiseException('trame de controle attendue');
    }
    final msg = ProtoMessage.decode(Uint8List.sublistView(frame, 1));
    final allowed = expected.split('|');
    if (!allowed.contains(msg.type)) {
      throw NoiseException('$expected attendu, recu ${msg.type}');
    }
    return msg;
  }

  void _emit(ReceiverEvent e) => onEvent?.call(e);

  /// Encapsule un message de controle : kind 0 + JSON.
  static List<int> _control(ProtoMessage m) => [0, ...m.encode()];
}

// ---------------------------------------------------------------------------
// Etat partage d'un lot entre toutes les sockets rattachees.
// ---------------------------------------------------------------------------

class _BatchState {
  _BatchState({
    required this.files,
    required this.batchId,
    required List<List<bool>> priorDone,
  })  : manifest = TransferManifest(
            batchId: batchId,
            files: files
                .map((f) => ManifestFile(
                    relPath: f.relPath,
                    size: f.size,
                    stripDigests: f.stripDigests))
                .toList()) {
    strips = manifest.planStrips();
    stripByKey = {for (final s in strips) s.key: s};
    // Normalise le bitmap de reprise a la taille exacte du layout :
    // Liste<file> -> Liste<strip> complete (false par defaut).
    final perFile = <int, int>{};
    for (final s in strips) {
      perFile[s.fileIndex] = (perFile[s.fileIndex] ?? 0) + 1;
    }
    done = List.generate(files.length, (fi) {
      final prior = priorDone.length > fi ? priorDone[fi] : <bool>[];
      final n = perFile[fi] ?? 0;
      return List<bool>.generate(n, (si) => si < prior.length && prior[si]);
    });
  }

  final List<OfferFile> files;
  final String batchId;
  late final List<List<bool>> done;
  final TransferManifest manifest;
  late final List<Strip> strips;
  late final Map<String, Strip> stripByKey;
  final Map<String, StripDigester> digests = {};
  final Map<String, int> written = {};

  /// Descripteurs d'ecriture par bande (cle "fileIndex:stripIndex").
  final Map<String, RandomAccessFile> stripFiles = {};

  /// Chemin de base (.part) par fichier, resolu a la premiere ecriture.
  final Map<int, String> basePaths = {};

  /// Chemin FINAL de chaque fichier livre (apres renommage .part -> nom
  /// final, incluant un eventuel suffixe anti-collision " (1)"). Utilise
  /// pour la verification SHA-256 de bout en bout avant acquittement.
  final Map<int, String> deliveredPaths = {};

  /// SHA-256 du fichier final, calcule pendant l'assemblage (evite une
  /// relecture pour la verification de bout en bout).
  final Map<int, String> fileDigests = {};

  /// Fichiers deja concatene et livres (evite un double assemblage).
  final Set<int> assembled = {};
  bool completed = false;
}

// ---------------------------------------------------------------------------
// Evenements + transport.
// ---------------------------------------------------------------------------

enum ReceiverEventKind {
  offerReceived,
  progress,
  stripComplete,
  batchComplete,
  peerError,
}

class ReceiverEvent {
  ReceiverEvent({
    required this.kind,
    this.peerId,
    this.peerName,
    this.batchId,
    this.fileCount,
    this.totalBytes,
    this.fileIndex,
    this.stripIndex,
    this.bytesDelta,
    this.message,
    this.host,
  });

  final ReceiverEventKind kind;
  final Uint8List? peerId;
  final String? peerName;
  final String? batchId;
  final int? fileCount;
  final int? totalBytes;
  final int? fileIndex;
  final int? stripIndex;
  final int? bytesDelta;
  final String? message;
  final String? host;

  /// Vrai si l'erreur provient d'un echec d'authentification (MAC/preuve)
  /// : declenche le compteur anti brute-force du moteur.
  bool get isAuthFailure =>
      message != null &&
      (message!.contains('MAC') ||
          message!.contains('preuve') ||
          message!.contains('appairage'));
}

/// Adaptateur Socket -> NoiseTransport.
class _SocketTransport implements NoiseTransport {
  _SocketTransport(this.socket);
  final Socket socket;

  @override
  void add(List<int> bytes) => socket.add(bytes);

  @override
  Stream<List<int>> get input => socket;

  @override
  void close() => socket.destroy();
}
