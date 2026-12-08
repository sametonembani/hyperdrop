import 'dart:io';
import 'dart:ui';

import 'package:flutter_background_service/flutter_background_service.dart';

/// Service d'arriere-plan (Android) : notification "transfert en cours"
/// qui empeche Android de tuer le process pendant le verrouillage de l'ecran.
///
/// Le moteur de transfert vit dans l'isolate principal ; le service sert de
/// "garde-fou" de cycle de vie (foreground service) et repond au ping de
/// l'UI pour confirmer que le process est vivant.
///
/// iOS : la politique Apple limite les taches longues en arriere-plan ;
/// la transmission en ecran verrouille reste couverte par la session
/// background audio-less standard tant que l'app reste active.
class BackgroundService {
  BackgroundService._();

  static bool _started = false;

  /// Demarre le foreground service sur Android (no-op ailleurs).
  static Future<void> start() async {
    if (_started || !Platform.isAndroid) return;
    _started = true;

    final service = FlutterBackgroundService();
    await service.configure(
      androidConfiguration: AndroidConfiguration(
        onStart: _onStart,
        isForegroundMode: true,
        autoStart: true,
        notificationChannelId: 'hyperdrop_transfer',
        initialNotificationTitle: 'Hyperdrop',
        initialNotificationContent: 'Transferts locaux actifs',
        foregroundServiceTypes: [AndroidForegroundType.dataSync],
      ),
      iosConfiguration: IosConfiguration(), // pas de service iOS
    );
    await service.startService();
  }

  /// Corps du service : garde le process vivant, repond au ping UI.
  @pragma('vm:entry-point')
  static Future<void> _onStart(ServiceInstance service) async {
    DartPluginRegistrant.ensureInitialized();
    service.on('ping').listen((_) => service.invoke('pong', null));
  }
}
