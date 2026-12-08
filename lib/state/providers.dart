import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../core/discovery/discovery_service.dart';
import 'engine.dart';

/// Provider racine : le moteur (couche reseau) expose a l'UI (decouplee).
final transferEngineProvider = Provider<TransferEngine>((ref) {
  final engine = TransferEngine();
  ref.onDispose(engine.stop);
  return engine;
});

/// Etat reactif du gestionnaire de transferts (peers + jobs + appairage).
final transferManagerProvider =
    NotifierProvider<TransferManagerNotifier, TransferManagerState>(
        TransferManagerNotifier.new);

class TransferManagerNotifier extends Notifier<TransferManagerState> {
  late TransferEngine _engine;

  @override
  TransferManagerState build() {
    _engine = ref.read(transferEngineProvider);
    _engine.addListener(_onChange);
    ref.onDispose(() => _engine.removeListener(_onChange));
    // Demarrage asynchrone du moteur (idempotent).
    Future<void>(() async {
      try {
        await _engine.start();
      } catch (e, st) {
        debugPrint('Hyperdrop: demarrage moteur echoue: $e\n$st');
      }
      _onChange();
    });
    return _engine.state;
  }

  void _onChange() => state = _engine.state;

  /// Le moteur mute le MEME objet TransferManagerState (jobs mutables pour
  /// la performance) : Riverpod skipperait la notification car
  /// identical(previous, next) est vrai. On notifie donc systématiquement —
  /// les assignations viennent uniquement de _onChange (throttlées à
  /// 100 ms par le tick de progression du moteur).
  @override
  bool updateShouldNotify(TransferManagerState previous,
          TransferManagerState next) =>
      true;

  TransferEngine get engine => _engine;
}

/// Provider derive : pairs vivants tries par nom.
final sortedPeersProvider = Provider<List<Peer>>((ref) {
  final peers = ref.watch(transferManagerProvider).peers;
  final sorted = [...peers]..sort((a, b) => a.name.compareTo(b.name));
  return sorted;
});
