package app.hyperdrop.hyperdrop

import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

// Canal chiffrement : AES-256-GCM MATERIEL (AES-NI via le JIT Android /
// conscrypt). Utilise par la couche Noise pour le chiffrement des trames
// (lib/core/crypto/aead_android.dart). Format : ciphertext+tag(16) concat.
class MainActivity : FlutterActivity() {
    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "hyperdrop/crypto")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "aeadSeal", "aeadOpen" -> {
                        try {
                            val key = call.argument<ByteArray>("key")!!
                            val nonce = call.argument<ByteArray>("nonce")!!
                            val data = call.argument<ByteArray>("data")!!
                            val open = call.method == "aeadOpen"
                            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                            cipher.init(
                                if (open) Cipher.DECRYPT_MODE else Cipher.ENCRYPT_MODE,
                                SecretKeySpec(key, "AES"),
                                GCMParameterSpec(128, nonce)
                            )
                            result.success(cipher.doFinal(data))
                        } catch (e: Exception) {
                            result.error("AEAD", e.message ?: "erreur AEAD", null)
                        }
                    }
                    else -> result.notImplemented()
                }
            }
    }
}
