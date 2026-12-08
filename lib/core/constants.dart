/// Constantes globales du protocole Hyperdrop.
///
/// Tout le reseau (decouverte + transfert) vit sur des ports locaux fixes.
/// Aucune connexion Internet requise : uniquement LAN / Wi-Fi Direct / Hotspot.
library;

class K {
  // ---------- Reseau ----------
  /// Port UDP de decouverte ( annonces des pairs ).
  static const int discoveryPort = 52043;

  /// Port TCP par defaut du serveur de transfert.
  static const int dataPort = 52044;

  /// Groupe multicast utilise en complement du broadcast (meilleur support).
  static const String multicastGroup = '239.77.42.55';

  /// Interval entre deux annonces de presence.
  static const Duration beaconInterval = Duration(milliseconds: 1200);

  /// Un pair est considere "vivant" tant que son annonce date de moins que ca.
  static const Duration beaconTtl = Duration(seconds: 5);

  // ---------- Transfert ----------
  /// Taille du chunk la plus petite (demarrage / mesure).
  static const int minChunkBytes = 64 * 1024;

  /// Taille du chunk la plus grande (plafond, adaptatif).
  static const int maxChunkBytes = 8 * 1024 * 1024;

  /// Taille de chunk au premier appel / avant mesure.
  static const int initialChunkBytes = 1 * 1024 * 1024;

  /// Nombre de sockets TCP paralleles par session (multi-thread).
  static const int parallelStreams = 4;

  /// Taille max d'une frame protocole (garde-fou RAM).
  static const int maxFrameBytes = 16 * 1024 * 1024;

  /// Longueur de l'identifiant d'appareil (octets).
  static const int deviceIdBytes = 16;

  /// Longueur de la cle publique X25519 (octets).
  static const int x25519PubBytes = 32;

  /// Longueur du MAC d'authentification de la poignee de main.
  static const int handshakeMacBytes = 32;

  /// Tentatives de reconnexion avant abandon definitif.
  static const int maxReconnectAttempts = 8;

  /// Delai de base entre reconnexion (augmentera exponentiellement).
  static const Duration reconnectBaseDelay = Duration(seconds: 2);

  // ---------- Securite ----------
  /// Nombre d'echecs d'appairage avant verrouillage temporaire (anti brute-force PIN).
  static const int maxPairingFailures = 5;

  /// Duree de verrouillage apres trop d'echecs d'appairage.
  static const Duration pairingLockout = Duration(seconds: 60);
}
