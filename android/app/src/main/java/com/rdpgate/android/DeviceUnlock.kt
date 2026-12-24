package com.rdpgate.android

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.io.File
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

/**
 * Keeps the secret that opens this phone's remembered sign-in (see
 * crates/rdpgate-android/src/remember.rs) encrypted by an RSA key in the
 * Android Keystore. Encrypting needs only the public key, so staying signed
 * in asks for nothing extra. Decrypting needs the private key, which never
 * leaves the Keystore and works only right after a fingerprint, face or
 * screen-lock check. It stops working for good when a fingerprint is added
 * or the screen lock is removed; then the phone signs in with passphrase and
 * code again.
 *
 * Android 11 or later: the first version where a Keystore key can require
 * "strong biometric or screen lock" for each use.
 */
object DeviceUnlock {
    private const val ALIAS = "rdpgate-remembered"
    private const val KEYSTORE = "AndroidKeyStore"
    private const val TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"

    // The Keystore supports SHA-1 for OAEP's mask function, SHA-256 for its digest.
    private val oaep = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)
    private const val AUTHENTICATORS = BIOMETRIC_STRONG or DEVICE_CREDENTIAL

    /** What [unlock] ended with. */
    sealed interface Outcome {
        class Secret(val secret: String) : Outcome

        /** The person closed the prompt: nothing to report. */
        data object Cancelled : Outcome

        /** Not remembered any more (the key was invalidated or is missing). */
        class Gone(val message: String) : Outcome

        class Failed(val message: String) : Outcome
    }

    /** Whether this phone can keep a sign-in: Android 11+ with a fingerprint, face or screen lock set up. */
    fun available(context: Context): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
            BiometricManager.from(context).canAuthenticate(AUTHENTICATORS) == BiometricManager.BIOMETRIC_SUCCESS

    /** Why [available] is false, to show next to the option. */
    fun unavailableReason(context: Context): String = when {
        Build.VERSION.SDK_INT < Build.VERSION_CODES.R -> "Staying signed in needs Android 11 or later."
        else -> "To stay signed in, set up a fingerprint, face unlock or screen lock on this phone."
    }

    private fun file(context: Context) = File(File(context.filesDir, "rdpgate"), "unlock.bin")

    fun hasSecret(context: Context): Boolean = file(context).exists()

    /**
     * Encrypts [secret] under a new Keystore key and saves it. No prompt:
     * only the public key is used. Throws if the phone can't keep it.
     */
    @RequiresApi(Build.VERSION_CODES.R)
    fun store(context: Context, secret: String) {
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, KEYSTORE)
        generator.initialize(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(2048)
                .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                .setUserAuthenticationRequired(true)
                // 0: a check for every use, not a time window after unlocking the phone.
                .setUserAuthenticationParameters(
                    0,
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                )
                .setInvalidatedByBiometricEnrollment(true)
                .build(),
        )
        val pair = generator.generateKeyPair()
        // A plain copy of the public key: the Keystore's own would ask for a check to encrypt too.
        val public = KeyFactory.getInstance(pair.public.algorithm).generatePublic(X509EncodedKeySpec(pair.public.encoded))
        val cipher = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, public, oaep) }
        val plain = secret.toByteArray(Charsets.US_ASCII)
        try {
            file(context).apply { parentFile?.mkdirs() }.writeBytes(cipher.doFinal(plain))
        } finally {
            plain.fill(0)
        }
    }

    /**
     * Asks for a fingerprint, face or screen lock, then decrypts the secret
     * and hands it to [done] on the main thread.
     */
    fun unlock(activity: FragmentActivity, title: String, done: (Outcome) -> Unit) {
        val sealed = file(activity).takeIf { it.exists() }?.readBytes()
            ?: return done(Outcome.Gone("This phone isn't signed in any more. Sign in with your passphrase and code."))
        val cipher = try {
            val key = KeyStore.getInstance(KEYSTORE).apply { load(null) }.getKey(ALIAS, null) as? PrivateKey
                ?: throw KeyPermanentlyInvalidatedException()
            Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.DECRYPT_MODE, key, oaep) }
        } catch (e: KeyPermanentlyInvalidatedException) {
            forget(activity)
            return done(
                Outcome.Gone(
                    "This phone's fingerprints or screen lock changed, so it signed out. " +
                        "Sign in with your passphrase and code.",
                ),
            )
        } catch (e: GeneralSecurityException) {
            return done(Outcome.Failed("The phone's Keystore couldn't open the sign-in: ${e.message}"))
        }

        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val ready = result.cryptoObject?.cipher
                    ?: return done(Outcome.Failed("The phone didn't unlock the sign-in."))
                try {
                    val plain = ready.doFinal(sealed)
                    val secret = String(plain, Charsets.US_ASCII)
                    plain.fill(0)
                    done(Outcome.Secret(secret))
                } catch (e: GeneralSecurityException) {
                    done(Outcome.Failed("The phone couldn't open the sign-in: ${e.message}"))
                }
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                done(
                    when (errorCode) {
                        BiometricPrompt.ERROR_USER_CANCELED,
                        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                        BiometricPrompt.ERROR_CANCELED,
                        -> Outcome.Cancelled
                        else -> Outcome.Failed(errString.toString())
                    },
                )
            }
            // onAuthenticationFailed (a finger that didn't match): the prompt says so and keeps waiting.
        }
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle("RDP Gate")
            .setAllowedAuthenticators(AUTHENTICATORS)
            .build()
        BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
            .authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    /** Deletes the Keystore key and the encrypted secret. */
    fun forget(context: Context) {
        file(context).delete()
        runCatching { KeyStore.getInstance(KEYSTORE).apply { load(null) }.deleteEntry(ALIAS) }
    }
}
