package com.rdpgate.android

/**
 * The JNI surface of librdpgate_android.so (crates/rdpgate-android).
 *
 * Every function returns a JSON object: `{"ok":false,"error":"…"}` on failure,
 * otherwise `"ok":true` plus the fields [RdpGateRepository] reads. `dir` is the
 * app's private RDP Gate folder. Calls can block for seconds (Argon2, network):
 * never call these on the main thread.
 */
object Native {
    init {
        System.loadLibrary("rdpgate_android")
    }

    @JvmStatic external fun version(): String
    @JvmStatic external fun status(dir: String): String
    @JvmStatic external fun createDevice(dir: String, device: String, passphrase: String, rdpUsername: String): String
    @JvmStatic external fun setCard(dir: String, card: String): String
    @JvmStatic external fun setRdpUsername(dir: String, user: String): String
    @JvmStatic external fun signIn(dir: String, passphrase: String, code: String, keep: Boolean, androidId: String): String
    @JvmStatic external fun openRemembered(dir: String, secret: String, androidId: String): String
    @JvmStatic external fun unlockRemembered(dir: String, secret: String): String
    @JvmStatic external fun forgetRemembered(dir: String): String
    @JvmStatic external fun lock(dir: String): String
    @JvmStatic external fun forget(): String
    @JvmStatic external fun reset(dir: String): String
}
