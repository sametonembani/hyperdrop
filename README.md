# Hyperdrop

Transfert de fichiers P2P ultra-rapide **hors-ligne** (type SHAREit / LocalSend),
multi-plateforme (Android, iOS, Windows, macOS, Linux), base de code unique **Flutter**.

## Caracteristiques

| Capacite | Implementation |
|---|---|
| Decouverte automatique (LAN) | UDP broadcast 255.255.255.255 + multicast 239.77.42.55, port 52043 (role mDNS, 100 % Dart natif) |
| Transfert | TCP direct multi-sockets (4 par defaut), streaming disque-a-reseau, RAM constante (fichiers > 50 Go) |
| Chunking dynamique | Bandes contigues + taille de chunk adaptative 64 Ko → 8 Mo selon le debit mesure |
| Integrite | SHA-256 continu par bande + verification au manifeste, des deux cotes |
| Chiffrement | E2E : X25519 (ephemere + statique) + HKDF-SHA256 + ChaCha20-Poly1305 (schema type Noise XX / TLS 1.3 PSK) |
| Appairage | Code PIN a 4 chiffres **ou** QR Code (secret 128 bits) ; verrouillage anti brute-force |
| Reprise sur coupure | Bitmap persiste par bande ; reconnexion avec backoff exponentiel (8 tentatives) |
| File d'attente | Plusieurs lots, progression temps reel en Mo/s |
| UI | Radar des pairs, glisser-deposer (desktop), barres de progression |
| Share natif | Share Sheet Android/iOS (entrants via `receive_sharing_intent`, sortants via `share_plus`), menu contextuel desktop |
| Arriere-plan | Foreground service Android (`flutter_background_service`) |
| Hotspot de secours | Assistant + reglages natifs, ou connexion directe par IP |

## Architecture (modulaire, UI decouplee)

```
lib/
├── main.dart                      # Bootstrap + theme + pont de partage
├── core/                          # COUCHE RESEAU / METIER (zero dependance UI)
│   ├── constants.dart             # Ports, tailles, delais
│   ├── crypto/
│   │   ├── key_store.dart         # Identite persistante (graine X25519)
│   │   ├── noise_hkdf.dart        # HKDF RFC 5869 sur HMAC-SHA256
│   │   └── noise_session.dart     # Handshake + trames chiffrees
│   ├── protocol/messages.dart     # Messages JSON + entetes de donnees
│   ├── discovery/
│   │   └── discovery_service.dart # Beacons UDP + table de pairs
│   └── transfer/
│       ├── chunking.dart          # Bandes + chunking adaptatif + digests
│       ├── resume_store.dart      # Bitmap de reprise persiste
│       ├── sender.dart            # Session d'emission multi-sockets
│       └── receiver.dart          # Session de reception + verification
├── state/
│   ├── engine.dart                # Moteur : jobs, vitesse, appairage entrant
│   └── providers.dart             # Riverpod (pont moteur <-> UI)
├── ui/
│   ├── screens/home_screen.dart   # Radar + liste de transferts + drag&drop
│   ├── screens/pairing_screen.dart# Dialogues PIN / QR (2 cotes)
│   └── widgets/radar_view.dart    # Radar canvas personnalise
└── platform/
    ├── share_bridge.dart          # Share Sheet + arguments de menu contextuel
    └── background_service.dart    # Foreground service Android
```

## Compilation

```bash
flutter pub get
flutter test          # 16 tests unitaires + E2E boucle locale -> tous verts
flutter run           # ou flutter run -d windows / android ...
```

> Les dossiers natifs (`android/`, `ios/`, `windows/`, `macos/`, `linux/`) existent deja.
> En cas de regeneraison : `flutter create . --platforms=android,ios,windows,macos,linux
> --org app.hyperdrop --project-name hyperdrop`

### Windows (exe)

1. Installer **Visual Studio 2022 Community** avec la charge de travail
   **"Developpement pour le bureau .NET et C++"** (compilateur MSVC + Windows SDK).
2. `flutter doctor -v` doit afficher `[√] Visual Studio - develop Windows apps`.
3. Compilation : `flutter build windows --release`
   → executable dans `build/windows/x64/runner/Release/hyperdrop.exe`.

### Android (APK)

1. Installer le **Android SDK** (via Android Studio ou `sdkmanager`).
2. `flutter build apk --release` → `build/app/outputs/flutter-apk/app-release.apk`.

### macOS / Linux

- macOS : Xcode requis (`flutter build macos`).
- Linux : `apt install libgtk-3-dev ninja-build liblzma-dev` puis `flutter build linux`.

## Permissions natives (apres `flutter create`)

### Android — `android/app/src/main/AndroidManifest.xml`
```xml
<uses-permission android:name="android.permission.INTERNET"/>
<uses-permission android:name="android.permission.ACCESS_NETWORK_STATE"/>
<uses-permission android:name="android.permission.ACCESS_WIFI_STATE"/>
<uses-permission android:name="android.permission.CHANGE_WIFI_MULTICAST_STATE"/>
<uses-permission android:name="android.permission.FOREGROUND_SERVICE"/>
<uses-permission android:name="android.permission.FOREGROUND_SERVICE_DATA_SYNC"/>
<uses-permission android:name="android.permission.POST_NOTIFICATIONS"/>
<!-- Stockage scope : aucun WRITE_EXTERNAL_STORAGE requis (repertoire propre a l'app). -->
<application ...>
  <service android:name="id.flutter.flutter_background_service.BackgroundService"
           android:foregroundServiceType="dataSync"/>
</application>
```

### iOS — `ios/Runner/Info.plist`
```xml
<key>NSLocalNetworkUsageDescription</key>
<string>Hyperdrop decouvre et transfere vers les appareils de votre reseau local.</string>
<key>NSBonjourServices</key>
<array><string>_hyperdrop._tcp</string></array>
<key>NSPhotoLibraryAddUsageDescription</key>
<string>Enregistrer les fichiers recus.</string>
<key>UIBackgroundModes</key>
<array><string>fetch</string><string>processing</string></array>
```

### macOS — `macos/Runner/*.entitlements`
```xml
<key>com.apple.security.network.server</key><true/>
<key>com.apple.security.network.client</key><true/>
<key>com.apple.security.files.downloads.read-write</key><true/>
```

### Windows / Linux
Aucune permission spécifique ; le pare-feu Windows peut demander l'autorisation
des ports 52043/52044 au premier lancement.

## Menu contextuel desktop

- **Windows** : cle de registre `HKCU\Software\Classes\*\shell\Hyperdrop`
  (`command` = chemin de l'exe + `"%1"`) → les fichiers arrives en arguments
  sont mis en file par `ShareBridge`.
- **Linux** : entrée `.desktop` dans `~/.local/share/applications/` avec
  `%F` (fichiers multiples).
- **macOS** : service Automator "Envoyer vers Hyperdrop" ou
  `open -a Hyperdrop fichier1 fichier2`.

## Tests

```bash
flutter test
```
- `test/chunking_test.dart` : chunking dynamique, bandes, digests.
- `test/noise_session_test.dart` : HKDF (vecteur RFC 5869), handshake complet
  en boucle locale, rejet d'un mauvais PIN.
- `test/engine_e2e_test.dart` : transfert reseau reel 127.0.0.1, multi-bandes,
  dossier aplati, integrite octet par octet.
- `test/disconnect_test.dart` : coupure brutale (reconnexions + abandon),
  reprise sans reenvoi des bandes acquises.

## Securite — notes de conception

- Le PIN 4 chiffres est un compromis convenience/securite **sur reseau local
  de confiance** : le serveur verrouille apres `K.maxPairingFailures` echecs
  (anti brute-force). Pour un lien sensible, preferer le QR (secret aleatoire
  128 bits).
- Les cles statiques X25519 sont derivees d'une graine persistee dans le
  repertoire support de l'application (sandbox par OS).
- Aucune donnee en clair ne transite apres la poignee de main (tout est
  ChaCha20-Poly1305, nonce unique par direction).
