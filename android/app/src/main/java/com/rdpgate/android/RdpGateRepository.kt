package com.rdpgate.android

import android.annotation.SuppressLint
import android.content.Context
import android.provider.Settings
import org.json.JSONException
import org.json.JSONObject
import java.io.File

/**
 * A failure with a message meant for the user. [forgotten]: the phone is no
 * longer remembered, so it signs in with passphrase and code again.
 */
class GateException(
    message: String,
    val interception: Boolean = false,
    val forgotten: Boolean = false,
) : Exception(message)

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
    /** This phone stays signed in: a fingerprint or screen lock opens access again. */
    val remembered: Boolean,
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

/** A sign-in with passphrase and code. */
class SignedIn(
    val grant: Grant,
    /** Opens access again next time; keep it with [DeviceUnlock.store]. Null: not staying signed in. */
    val unlockSecret: String?,
    /** Why staying signed in didn't work, when it was asked for. */
    val notKept: String?,
)

/**
 * Typed wrapper around [Native]. Every function blocks and throws
 * [GateException] on failure; call them from Dispatchers.IO.
 */
class RdpGateRepository(context: Context) {
    private val dir: File = File(context.filesDir, "rdpgate")
    private val path: String = dir.absolutePath

    /**
     * This phone's ID for this app. The server keeps only a digest of it, mixed
     * with the device key, to tell that a remembered phone is still the same one.
     */
    @SuppressLint("HardwareIds")
    private val androidId: String =
        Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID).orEmpty()

    /** The access last opened, so the app shows it again after Android closed it. */
    private val grantFile = File(dir, "grant.json")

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
            remembered = j.optBoolean("remembered"),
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

    /** Passphrase and code. With [keep], also asks the server to remember this phone. */
    fun signIn(passphrase: String, code: String, keep: Boolean): SignedIn {
        val j = call { Native.signIn(path, passphrase, code, keep, androidId) }
        val grant = grantFrom(j)
        saveGrant(grant)
        return SignedIn(grant, j.stringOrNull("unlockSecret"), j.stringOrNull("notKept"))
    }

    /** Opens access with no passphrase or code, for a phone that stayed signed in. */
    fun openRemembered(secret: String): Grant {
        val grant = grantFrom(call { Native.openRemembered(path, secret, androidId) })
        saveGrant(grant)
        return grant
    }

    /** Holds the remembered key again (after a restart), so [lock] can close access. */
    fun unlockRemembered(secret: String) {
        call { Native.unlockRemembered(path, secret) }
    }

    /** Stops staying signed in on this phone. */
    fun forgetRemembered() {
        call { Native.forgetRemembered(path) }
    }

    /** Closes access now; returns the IP that was closed (may be empty). */
    fun lock(): String {
        val ip = call { Native.lock(path) }.stringOrNull("ip").orEmpty()
        clearGrant()
        return ip
    }

    /** Drops the unlocked key from memory. Access stays open until it expires. */
    fun forget() {
        call { Native.forget() }
    }

    /** Deletes this phone's key and server card. */
    fun reset() {
        call { Native.reset(path) }
    }

    /** The access last opened, while Remote Desktop can still start with it. */
    fun savedGrant(): Grant? = runCatching {
        grantFrom(JSONObject(grantFile.readText()))
    }.getOrNull()?.takeIf { it.expires > System.currentTimeMillis() / 1000 }

    fun clearGrant() {
        grantFile.delete()
    }

    private fun saveGrant(g: Grant) {
        val j = JSONObject()
            .put("ip", g.ip)
            .put("expires", g.expires)
            .put("hardExpires", g.hardExpires ?: JSONObject.NULL)
            .put("whileConnected", g.whileConnected)
            .put("rdpTarget", g.rdpTarget)
            .put("rdpCheck", if (g.rdpCheck == RdpCheck.Verified) "verified" else "unchecked")
            .put("rdpCheckNote", g.rdpCheckNote ?: JSONObject.NULL)
            .put("rdpUri", g.rdpUri)
            .put("rdpFile", g.rdpFile)
        runCatching { grantFile.writeText(j.toString()) }
    }

    private fun grantFrom(j: JSONObject) = Grant(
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
                forgotten = json.optBoolean("forgotten", false),
            )
        }
        return json
    }
}

/** `optString` turns JSON null into "null"; this returns Kotlin null for missing or null keys. */
private fun JSONObject.stringOrNull(key: String): String? = if (isNull(key)) null else optString(key)

private fun JSONObject.longOrNull(key: String): Long? = if (isNull(key)) null else optLong(key)
