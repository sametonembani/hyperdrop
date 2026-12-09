import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:collection/collection.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:uuid/uuid.dart';

import '../core/constants.dart';
import '../core/crypto/key_store.dart';
import '../core/crypto/noise_session.dart';
import '../core/discovery/discovery_service.dart';
import '../platform/wake_lock.dart';
import '../core/transfer/receiver.dart';
import '../core/transfer/sender.dart';

/// Etat d'un transfert.
enum JobStatus { queued, running, completed, failed, rejected, cancelled }

enum TransferDirection { send, receive }

/// Un transfert (lot de fichiers vers/depuis un pair).
class TransferJob {
  TransferJob({
    required this.id,
    required this.direction,
    required this.peerName,
    required this.label,
    required this.totalBytes,
    required this.batchId,
    this.status = JobStatus.queued,
    this.doneBytes = 0,
    this.speedBps = 0,
    this.error,
  });

  final String id;
  final TransferDirection direction;
  final String peerName;
  final String label;
  final int totalBytes;
  final String batchId;
  JobStatus status;
  int doneBytes;
  double speedBps;
  String? error;

  double get progress =>
      totalBytes <= 0 ? 0 : (doneBytes / totalBytes).clamp(0.0, 1.0);
}

/// Demande d'appairage entrante (avant acceptation du lot).
class IncomingPairRequest {
  IncomingPairRequest({
    required this.batchId,
    required this.peerName,
    required this.host,
    required this.fileCount,
    required this.totalBytes,
  });

  final String batchId;
  final String peerName;
  final String host;
  final int fileCount;
  final int totalBytes;
}

/// Etat global expose a l'UI.
class TransferManagerState {
  TransferManagerState({
    this.peers = const [],
    this.jobs = const [],
    this.incomingPair,
    this.selfName = 'Hyperdrop',
    this.lockedUntil,
    this.receiveMode = false,
    this.receivePin,
    this.autoAccept = true,
    this.storePath,
    this.localIp,
    this.dataPort = 0,
  });

  final List<Peer> peers;
  final List<TransferJob> jobs;
  final IncomingPairRequest? incomingPair;
  final String selfName;

  /// Verrouillage anti brute-force PIN (apres trop d'echecs).
  final DateTime? lockedUntil;

  /// Mode Recevoir actif : l'appareil est visible et accepte les transferts.
  final bool receiveMode;

  /// Code d'appairage de la session de reception (affiche + QR).
  final String? receivePin;

  /// Accepter automatiquement les fichiers entrants (mode Recevoir).
  final bool autoAccept;

  /// Dossier ou les fichiers recus sont enregistres (affiche a l'utilisateur).
  final String? storePath;

  /// Adresse IPv4 LAN de cet appareil (QR de reception : ip:port).
  final String? localIp;

  /// Port TCP de reception annonce (QR de reception : ip:port).
  final int dataPort;

  TransferManagerState copyWith({
    List<Peer>? peers,
    List<TransferJob>? jobs,
    IncomingPairRequest? incomingPair,
    String? selfName,
    DateTime? lockedUntil,
    bool clearIncoming = false,
    bool? receiveMode,
    String? receivePin,
    bool clearReceivePin = false,
    bool? autoAccept,
    String? storePath,
    String? localIp,
    int? dataPort,
  }) =>
      TransferManagerState(
        peers: peers ?? this.peers,
        jobs: jobs ?? this.jobs,
        incomingPair: clearIncoming ? null : (incomingPair ?? this.incomingPair),
        selfName: selfName ?? this.selfName,
        lockedUntil: lockedUntil ?? this.lockedUntil,
        receiveMode: receiveMode ?? this.receiveMode,
        receivePin: clearReceivePin ? null : (receivePin ?? this.receivePin),
        autoAccept: autoAccept ?? this.autoAccept,
        storePath: storePath ?? this.storePath,
        localIp: localIp ?? this.localIp,
        dataPort: dataPort ?? this.dataPort,
      );
}

/// Moteur d'orchestration : couche reseau isolee de l'UI.
///
/// Cycle de vie : [start] -> services de decouverte + reception ;
/// [sendWithSecret] -> emission vers un pair appaire.
class TransferEngine {
  TransferEngine();

  DeviceIdentity? _identity;
  DiscoveryService? _discovery;
  ReceiverSession? _receiver;
  String? _storeRoot;
  int _dataPort = K.dataPort;

  TransferManagerState _state = TransferManagerState();
  final _listeners = <void Function()>[];
  final Map<String, int> _lastBytes = {};
  Timer? _speedTimer;

  TransferManagerState get state => _state;

  void addListener(void Function() l) => _listeners.add(l);
  void removeListener(void Function() l) => _listeners.remove(l);

  void _notify() {
    for (final l in List.of(_listeners)) {
      l();
    }
  }

  /// Demarre discovery + reception. Idempotent.
  ///
  /// [basePortOverride] : port TCP de reception explicite (tests / profils) ;
  /// sinon HYPERDROP_PORT, sinon K.dataPort.
  Future<void> start({int? basePortOverride}) async {
    if (_identity != null) return;

    // Profils multi-instances : HYPERDROP_PROFILE (ex. 'b2') isole l'identite
    // et le repertoire de reception — permet de lancer deux instances sur la
    // meme machine pour tester. HYPERDROP_PORT decale le port TCP de reception
    // (le port reel est annonce dans les beacons, les pairs s'y connectent).
    final profile = Platform.environment['HYPERDROP_PROFILE'];
    final basePort = basePortOverride ??
        int.tryParse(Platform.environment['HYPERDROP_PORT'] ?? '') ??
        K.dataPort;
    _profile = profile;

    final support = (await getApplicationSupportDirectory()).path;
    _identity = await DeviceIdentity.loadOrCreate(
        p.join(support, profile == null ? 'identity' : 'identity-$profile'));

    // Racine de reception par OS (storage scope respecte) :
    _storeRoot = await _resolveStoreRoot();
    Directory(_storeRoot!).createSync(recursive: true);

    final identity = _identity!;
    _state = _state.copyWith(selfName: identity.name);

    _receiver = ReceiverSession(
      identity: identity,
      storeRoot: _storeRoot!,
      host: InternetAddress.anyIPv4,
      port: basePort,
      pskResolver: _resolveIncomingPsk,
      onEvent: _onReceiverEvent,
    );
    _dataPort = await _receiver!.start();
    _state = _state.copyWith(storePath: _storeRoot);

    // Adresse LAN reelle pour le QR de reception (ip:port scannables).
    final lanIp = await localLanIpv4();
    _state = _state.copyWith(localIp: lanIp, dataPort: _dataPort);

    _discovery = DiscoveryService(
      identity: identity,
      dataPort: _dataPort,
      onPeersChanged: (peers) {
        _state = _state.copyWith(peers: peers);
        _notify();
      },
    );
    await _discovery!.start();

    _speedTimer = Timer.periodic(
        const Duration(milliseconds: 100), (_) => _tickSpeed());
    _notify();
  }

  /// Profil multi-instances courant (variable HYPERDROP_PROFILE), null sinon.
  String? _profile;

  Future<String> _resolveStoreRoot() async {
    if (Platform.isAndroid) {
      // Storage scope Android : repertoire externe propre a l'app (aucune
      // permission WRITE_EXTERNAL_STORAGE requise).
      final ext = await getExternalStorageDirectory();
      return p.join(
          ext?.path ?? (await getApplicationDocumentsDirectory()).path,
          'Hyperdrop');
    }
    if (Platform.isIOS || Platform.isMacOS) {
      // Sandbox iOS / conteneur macOS : Documents de l'app.
      return p.join((await getApplicationDocumentsDirectory()).path, 'Hyperdrop');
    }
    // Windows / Linux : repertoire Telechargements (avec repli sur Documents).
    final root = _profile == null ? 'Hyperdrop' : 'Hyperdrop-$_profile';
    try {
      final downloads = await getDownloadsDirectory();
      if (downloads != null) return p.join(downloads.path, root);
    } catch (_) {}
    return p.join((await getApplicationDocumentsDirectory()).path, root);
  }

  /// Fichiers recus via le Share Sheet natif (Android/iOS) en attente d'envoi.
  final List<String> _sharedPathsQueue = [];

  void queueSharedPaths(List<String> paths) => _sharedPathsQueue.addAll(paths);

  /// Consomme la file de partages natifs (l'UI choisit le destinataire).
  List<String> takeSharedPaths() {
    final out = List<String>.of(_sharedPathsQueue);
    _sharedPathsQueue.clear();
    return out;
  }

  void stop() {
    _speedTimer?.cancel();
    _discovery?.stop();
    _receiver?.close();
  }

  // =========================================================================
  // Modes a la SHAREit : Recevoir (visible + en attente) / Envoyer (radar).
  // =========================================================================

  bool _receiveMode = false;
  String? _receivePin;
  bool _autoAccept = true;

  /// Active le mode Reception : l'appareil devient visible sur le reseau
  /// (beacons) et accepte les transferts entrants avec le code affiche.
  Future<void> startReceiveMode({bool autoAccept = true}) async {
    await start(); // idempotent : moteur deja demarre sinon
    _receivePin ??= '${DateTime.now().microsecondsSinceEpoch % 10000}'.padLeft(4, '0');
    _receiveMode = true;
    _autoAccept = autoAccept;
    _discovery!.receiveMode = true;
    _discovery!.announce();
    // iOS/Android : l'ecran reste allume tant que la reception est armee.
    WakeLock.set(true);
    _state = _state.copyWith(
        receiveMode: true, receivePin: _receivePin, autoAccept: autoAccept);
    _notify();
  }

  /// Regle l'acceptation automatique (bascule dans l'ecran d'attente).
  void setAutoAccept(bool value) {
    _autoAccept = value;
    _state = _state.copyWith(autoAccept: value);
    _notify();
  }

  /// Quitte le mode Reception : l'appareil redevient discret.
  void stopReceiveMode() {
    _receiveMode = false;
    _receivePin = null;
    WakeLock.set(false);
    _discovery?.receiveMode = false;
    _discovery?.announce();
    _state = _state.copyWith(
        receiveMode: false, clearReceivePin: true, clearIncoming: true);
    _notify();
  }

  /// Le radar de l'emetteur : uniquement les pairs annoncant le mode
  /// Reception (a la SHAREit, on ne voit que ceux qui attendent).
  List<Peer> receiversOnly() =>
      _state.peers.where((p) => p.receiving).toList();

  // =========================================================================
  // Emission.
  // =========================================================================

  /// Envoie des fichiers a un pair apres appairage (secret PIN/QR).
  Future<void> sendWithSecret(Peer peer, String secret, List<String> paths) async {
    final psk = NoiseSession.derivePsk(secret);
    final job = TransferJob(
      id: const Uuid().v4(),
      direction: TransferDirection.send,
      peerName: peer.name,
      label: _labelFor(paths),
      totalBytes: await _totalBytes(paths),
      batchId: 'send-${const Uuid().v4()}',
      status: JobStatus.queued,
    );
    _pushJob(job);

    final sender = SenderSession(
      host: peer.address,
      port: peer.dataPort,
      psk: psk,
      identity: _identity!,
      localName: _identity!.name,
      onProgress: (delta) {
        // Simple mutation : pas de _notify() ici (ce serait un rebuild UI
        // par chunk). Le tick de progression du moteur (100 ms) detecte le
        // changement de doneBytes et notifie l'UI.
        job.doneBytes += delta;
      },
      onEvent: (e) {
        switch (e.kind) {
          case SenderEventKind.started:
          case SenderEventKind.resumed:
            job.status = JobStatus.running;
          case SenderEventKind.reconnecting:
            job.status = JobStatus.running;
          case SenderEventKind.completed:
            job.status = JobStatus.completed;
            job.doneBytes = job.totalBytes;
          case SenderEventKind.rejected:
            job.status = JobStatus.rejected;
            job.error = "Code incorrect : verifiez le code affiche "
                "sur l'appareil destinataire";
          case SenderEventKind.failed:
            job.status = JobStatus.failed;
            job.error = e.message;
        }
        _notify();
      },
    );
    try {
      await sender.sendBatch(paths, batchId: job.batchId);
    } catch (e) {
      // Un statut terminal (rejet pour code errone) reste affiche tel quel.
      if (job.status == JobStatus.queued || job.status == JobStatus.running) {
        job.status = JobStatus.failed;
        job.error = e.toString();
      }
      _notify();
    }
  }

  // =========================================================================
  // Reception.
  // =========================================================================

  // Cache d'appairage par hote : la premiere socket fait l'appairage (PIN),
  // les sockets paralleles rattachees au meme lot reutilisent le psk sans
  // re-demander a l'utilisateur.
  final Map<String, ({Uint8List psk, DateTime at})> _pskCache = {};
  final Map<String, int> _pairingFailures = {};

  Future<Uint8List?> _resolveIncomingPsk(Uint8List peerId, String host) async {
    // Hors mode Recevoir : aucun appairage entrant n'est accepte (l'appareil
    // n'est de toute facon pas annonce sur le reseau).
    if (!_receiveMode || _receivePin == null) return null;

    if (_state.lockedUntil != null &&
        DateTime.now().isBefore(_state.lockedUntil!)) {
      return null; // verrouille : refus silencieux
    }

    // Cache chaud (5 min) : pas de nouvelle negociation pour le meme hote.
    final cached = _pskCache[host];
    if (cached != null &&
        DateTime.now().difference(cached.at) < const Duration(minutes: 5)) {
      return cached.psk;
    }

    // Mode Recevoir : le code affiche sur l'ecran d'attente EST le secret.
    // L'emetteur doit le saisir (ou scanner le QR) : pas de boite de dialogue
    // a cibte recepteur, l'attente reste passive.
    final psk = NoiseSession.derivePsk(_receivePin!);
    _pskCache[host] = (psk: psk, at: DateTime.now());
    _pairingFailures.remove(host);
    return psk;
  }

  void _onReceiverEvent(ReceiverEvent e) {
    switch (e.kind) {
      case ReceiverEventKind.offerReceived:
        // Mode Recevoir + acceptation auto : aucune interaction requise.
        final batchId = e.batchId;
        if (_receiveMode && _autoAccept && batchId != null) {
          _receiver!.resolveOffer(batchId, true);
        } else {
          _state = _state.copyWith(
            incomingPair: IncomingPairRequest(
              batchId: e.batchId!,
              peerName: e.peerName ?? 'Inconnu',
              host: '',
              fileCount: e.fileCount ?? 0,
              totalBytes: e.totalBytes ?? 0,
            ),
          );
        }
        final job = TransferJob(
          id: const Uuid().v4(),
          direction: TransferDirection.receive,
          peerName: e.peerName ?? 'Inconnu',
          label: '${e.fileCount} fichier(s)',
          totalBytes: e.totalBytes ?? 0,
          batchId: e.batchId!,
        );
        _pushJob(job);
      case ReceiverEventKind.progress:
        final job = _jobByBatch(e.batchId);
        if (job != null) {
          job.doneBytes += e.bytesDelta ?? 0;
          if (job.status == JobStatus.queued) job.status = JobStatus.running;
        }
      case ReceiverEventKind.stripComplete:
        // Progression deja comptabilisee via progress.
        break;
      case ReceiverEventKind.batchComplete:
        final job = _jobByBatch(e.batchId);
        if (job != null) {
          job.status = JobStatus.completed;
          job.doneBytes = job.totalBytes;
        }
        _state = _state.copyWith(clearIncoming: true);
      case ReceiverEventKind.peerError:
        final job = e.batchId == null ? null : _jobByBatch(e.batchId);
        if (job != null && job.status == JobStatus.running) {
          job.status = JobStatus.failed;
          job.error = e.message;
        }
        // Echec d'authentification : compteur anti brute-force PIN.
        if (e.isAuthFailure && e.host != null) {
          registerPairingFailure(e.host!);
        }
    }
    _notify();
  }

  /// L'utilisateur accepte ou refuse un lot entrant.
  void resolveOffer(String batchId, bool accept) {
    _receiver?.resolveOffer(batchId, accept);
    if (!accept) {
      final job = _jobByBatch(batchId);
      if (job != null) job.status = JobStatus.rejected;
      _state = _state.copyWith(clearIncoming: true);
      _notify();
    }
  }

  // =========================================================================
  // Vitesse & utilitaires.
  // =========================================================================

  /// Horloge de progression : toutes les 100 ms, notifie l'UI si des octets
  /// ont progresse (barre fluide). La vitesse reste mesuree sur une fenetre
  /// d'au moins 1 s pour rester lisible (Mo/s stables).
  final Map<String, (int, DateTime)> _speedSample = {};
  final Map<String, int> _lastNotified = {};

  void _tickSpeed() {
    var changed = false;
    final now = DateTime.now();
    for (final job in _state.jobs) {
      if (job.status != JobStatus.running) {
        _speedSample.remove(job.id);
        _lastBytes.remove(job.id);
        _lastNotified.remove(job.id);
        continue;
      }
      // Fenetre de vitesse >= 1 s.
      final sample = _speedSample[job.id];
      if (sample == null) {
        _speedSample[job.id] = (job.doneBytes, now);
      } else {
        final dtMs = now.difference(sample.$2).inMilliseconds;
        if (dtMs >= 1000) {
          job.speedBps = (job.doneBytes - sample.$1) / (dtMs / 1000);
          _speedSample[job.id] = (job.doneBytes, now);
          changed = true;
        }
      }
      // Barre : re-render des que les octets bougent (granularite 100 ms).
      final notified = _lastNotified[job.id] ?? -1;
      if (job.doneBytes != notified) {
        _lastNotified[job.id] = job.doneBytes;
        changed = true;
      }
    }
    // iOS/Android : ecran garde allume pendant un transfert actif.
    final hasRunning =
        _state.jobs.any((j) => j.status == JobStatus.running);
    WakeLock.set(hasRunning || _receiveMode);
    if (changed) _notify();
  }

  TransferJob? _jobByBatch(String? batchId) =>
      batchId == null ? null : _state.jobs.where((j) => j.batchId == batchId).firstOrNull;

  void _pushJob(TransferJob job) {
    _state = _state.copyWith(jobs: [job, ..._state.jobs]);
    _notify();
  }

  static Future<int> _totalBytes(List<String> paths) async {
    var total = 0;
    for (final path in paths) {
      final t = FileSystemEntity.typeSync(path);
      if (t == FileSystemEntityType.directory) {
        await for (final e in Directory(path).list(recursive: true)) {
          if (e is File) total += e.lengthSync();
        }
      } else if (t == FileSystemEntityType.file) {
        total += File(path).lengthSync();
      }
    }
    return total;
  }

  static String _labelFor(List<String> paths) {
    if (paths.length == 1) {
      return paths.first.replaceAll('\\', '/').split('/').last;
    }
    return '${paths.length} elements';
  }

  /// Echec d'appairage repete : verrouillage temporaire (anti brute-force PIN).
  void registerPairingFailure(String host) {
    final n = (_pairingFailures[host] ?? 0) + 1;
    _pairingFailures[host] = n;
    _pskCache.remove(host);
    if (n >= K.maxPairingFailures) {
      final until = DateTime.now().add(K.pairingLockout);
      _state = _state.copyWith(lockedUntil: until);
      _pairingFailures[host] = 0;
    }
    _notify();
  }
}
