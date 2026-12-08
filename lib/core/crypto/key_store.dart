
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

/// Identite persistante de l'appareil.
///
/// Contient :
///  - [seed]       : graine 32 octets -> cle statique X25519 (deterministe),
///  - [id]         : identifiant court de l'appareil (16 octets, hex),
///  - [name]       : nom lisible affiche aux autres pairs.
///
/// La graine est stockee dans un fichier du repertoire de l'application.
/// Les permissions restreintes de ce repertoire (sandbox Android/iOS,
/// profil utilisateur sur desktop) constituent la frontiere de securite.
class DeviceIdentity {
  DeviceIdentity({required this.seed, required this.id, required this.name});

  final Uint8List seed; // 32 octets
  final Uint8List id; // 16 octets
  String name;

  String get idHex => hexEncode(id);

  /// Charge l'identite depuis le disque ou en cree une nouvelle.
  static Future<DeviceIdentity> loadOrCreate(String dirPath) async {
    final dir = Directory(dirPath);
    if (!dir.existsSync()) dir.createSync(recursive: true);

    final seedFile = File(_join(dirPath, 'identity.seed'));
    final nameFile = File(_join(dirPath, 'identity.name'));

    Uint8List seed;
    if (seedFile.existsSync() && seedFile.lengthSync() == 32) {
      seed = seedFile.readAsBytesSync();
    } else {
      // Graine aleatoire cryptographique (Random.secure de dart:math).
      seed = _secureRandomBytes(32);
      seedFile.writeAsBytesSync(seed, mode: FileMode.write, flush: true);
      // Sur POSIX on retreint au maximum ; Windows ignore silencieusement.
      try {
        if (!Platform.isWindows) await Process.run('chmod', ['600', seedFile.path]);
      } catch (_) {
        // chmod indisponible : on continue (le repertoire reste protege par l'OS).
      }
    }

    String name = '';
    if (nameFile.existsSync()) {
      name = nameFile.readAsStringSync().trim();
    }
    if (name.isEmpty) {
      name = 'Appareil-${_shortSuffix(seed)}';
      nameFile.writeAsStringSync(name, flush: true);
    }

    final id = Uint8List.fromList(sha256.convert(seed).bytes.sublist(0, 16));
    return DeviceIdentity(seed: seed, id: id, name: name);
  }

  static String _join(String a, String b) =>
      a.endsWith(Platform.pathSeparator) ? '$a$b' : '$a${Platform.pathSeparator}$b';

  static String _shortSuffix(Uint8List seed) {
    final h = sha256.convert(seed).toString();
    return h.substring(0, 4).toUpperCase();
  }
}

/// Encode des octets en hexadecimal minuscule.
String hexEncode(List<int> bytes) {
  const digits = '0123456789abcdef';
  final out = StringBuffer();
  for (final b in bytes) {
    out.write(digits[(b >> 4) & 0xF]);
    out.write(digits[b & 0xF]);
  }
  return out.toString();
}

/// Genere des octets aleatoires cryptographiques (Random.secure de dart:math).
Uint8List secureRandomBytes(int n) => _secureRandomBytes(n);

Uint8List _secureRandomBytes(int n) {
  final rnd = Random.secure();
  final out = Uint8List(n);
  for (var i = 0; i < n; i++) {
    out[i] = rnd.nextInt(256);
  }
  return out;
}
