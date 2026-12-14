package com.rdpgate.android

import android.content.Context
import org.json.JSONException
import org.json.JSONObject
import java.io.File

/** A failure with a message meant for the user. */
class GateException(message: String, val interception: Boolean = false) : Exception(message)

data class GateStatus(
    val setUp: Boolean,
    val device: String?,
    val publicKey: String?,
    val fingerprint: String?,
    /** "rdpgate-server device-add NAME KEY": pasting it on the server fills in the name too. */
    val enrollCommand: String?,
    val rdpUsername: String?,
    val hasCard: Boolean,
    val serverFingerprint: String?,
    /** The unlocked key is held in memory, so [RdpGateRepository.lock] can close access. */
    val signedIn: Boolean,
)

data class DeviceKey(val device: String, val publicKey: String, val fingerprint: String, val enrollCommand: String)

enum class RdpCheck { Verified, Unchecked }

/** What the server opened after a successful sign-in. */
data class Grant(
    val ip: String,
    /** Unix seconds: Remote Desktop must start by then. */
    val expires: Long,
    /** Unix seconds: access ends by then at the latest, if the server set a limit. */
    val hardExpires: Long?,
    val whileConnected: String,
    /** "host:port", IPv6 in brackets. */
    val rdpTarget: String,
    val rdpCheck: RdpCheck,
    val rdpCheckNote: String?,
    val rdpUri: String,
    val rdpFile: String,
)

/**
 * Typed wrapper around [Native]. Every function blocks and throws
 * [GateException] on failure; call them from Dispatchers.IO.
 */
class RdpGateRepository(context: Context) {
    private val dir: File = File(context.filesDir, "rdpgate")
    private val path: String = dir.absolutePath

    fun version(): String = call { Native.version() }.getString("version")

    fun status(): GateStatus {
        val j = call { Native.status(path) }
        return GateStatus(
            setUp = j.optBoolean("setUp"),
            device = j.stringOrNull("device"),
            publicKey = j.stringOrNull("publicKey"),
            fingerprint = j.stringOrNull("fingerprint"),
            enrollCommand = j.stringOrNull("enrollCommand"),
            rdpUsername = j.stringOrNull("rdpUsername"),
            hasCard = j.optBoolean("hasCard"),
            serverFingerprint = j.stringOrNull("serverFingerprint"),
            signedIn = j.optBoolean("signedIn"),
        )
    }

    fun createDevice(device: String, passphrase: String, rdpUsername: String): DeviceKey {
        val j = call { Native.createDevice(path, device, passphrase, rdpUsername) }
        return DeviceKey(
            device = j.getString("device"),
            publicKey = j.getString("publicKey"),
            fingerprint = j.getString("fingerprint"),
            enrollCommand = j.getString("enrollCommand"),
        )
    }

    /** Saves the server card; returns the server key's fingerprint. */
    fun setCard(card: String): String = call { Native.setCard(path, card) }.getString("serverFingerprint")

    fun setRdpUsername(user: String) {
        call { Native.setRdpUsername(path, user) }
    }

    fun signIn(passphrase: String, code: String): Grant {
        val j = call { Native.signIn(path, passphrase, code) }
        return Grant(
            ip = j.getString("ip"),
            expires = j.getLong("expires"),
            hardExpires = j.longOrNull("hardExpires"),
            whileConnected = j.stringOrNull("whileConnected").orEmpty(),
            rdpTarget = j.getString("rdpTarget"),
            rdpCheck = if (j.stringOrNull("rdpCheck") == "verified") RdpCheck.Verified else RdpCheck.Unchecked,
            rdpCheckNote = j.stringOrNull("rdpCheckNote"),
            rdpUri = j.stringOrNull("rdpUri").orEmpty(),
            rdpFile = j.stringOrNull("rdpFile").orEmpty(),
        )
    }

    /** Closes access now; returns the IP that was closed (may be empty). */
    fun lock(): String = call { Native.lock(path) }.stringOrNull("ip").orEmpty()

    /** Drops the unlocked key from memory. Access stays open until it expires. */
    fun forget() {
        call { Native.forget() }
    }

    /** Deletes this phone's key and server card. */
    fun reset() {
        call { Native.reset(path) }
    }

    private inline fun call(native: () -> String): JSONObject {
        dir.mkdirs()
        val raw = try {
            native()
        } catch (e: LinkageError) {
            // UnsatisfiedLinkError / NoClassDefFoundError: the .so isn't in this APK.
            throw GateException("This copy of RDP Gate is missing its native library (librdpgate_android.so). Install the APK from the RDP Gate releases page.")
        }
        val json = try {
            JSONObject(raw)
        } catch (e: JSONException) {
            throw GateException("RDP Gate's library gave an answer the app couldn't read.")
        }
        if (!json.optBoolean("ok", false)) {
            throw GateException(
                message = json.stringOrNull("error") ?: "Something went wrong.",
                interception = json.optBoolean("interception", false),
            )
        }
        return json
    }
}

/** `optString` turns JSON null into "null"; this returns Kotlin null for missing or null keys. */
private fun JSONObject.stringOrNull(key: String): String? = if (isNull(key)) null else optString(key)

private fun JSONObject.longOrNull(key: String): Long? = if (isNull(key)) null else optLong(key)
