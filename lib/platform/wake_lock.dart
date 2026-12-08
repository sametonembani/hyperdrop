import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:wakelock_plus/wakelock_plus.dart';

/// Empeche la mise en veille de l'ecran pendant les transferts.
///
/// Preponderant sur mobile (iOS/Android) : le mode Recevoir et les transferts
/// actifs gardent l'ecran allume. No-op sur desktop et dans les tests (aucun
/// plugin enregistre) : chaque erreur, synchrone ou asynchrone, est avalee
/// volontairement — l'echec du wakelock ne doit jamais casser un transfert.
class WakeLock {
  WakeLock._();

  static bool _enabled = false;
  static bool _warned = false;

  static void _warnOnce(Object e) {
    if (!_warned) {
      _warned = true;
      debugPrint('Hyperdrop: wakelock indisponible (${e.runtimeType})');
    }
  }

  /// Garde l'ecran allume si [on] est vrai, le rend a l'application sinon.
  static void set(bool on) {
    if (_enabled == on) return;
    Future<void> f;
    try {
      f = on ? WakelockPlus.enable() : WakelockPlus.disable();
    } catch (e) {
      _warnOnce(e);
      return;
    }
    // Le echec est souvent ASYNCHRONE (PlatformException sur un canal non
    // enregistre) : attrape via then/catchError, jamais laisse s'echapper
    // vers la zone du test/de l'app.
    f.then((_) {
      _enabled = on;
    }).catchError((Object e) {
      _warnOnce(e);
    });
  }
}
