package com.rdpgate.android

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import androidx.core.content.FileProvider
import java.io.File
import java.io.IOException

/**
 * Opens the Remote Desktop session in Microsoft's Windows App.
 *
 * Windows App documents the `rdp://full%20address=s:host:port&…` link on
 * Android, but it doesn't always take it, so this falls back to handing over
 * an .rdp file, then to opening Windows App with the address on the clipboard.
 */
object RemoteDesktopLauncher {
    const val WINDOWS_APP_PACKAGE = "com.microsoft.rdc.androidx"

    private const val RDP_DIR = "rdp"
    private const val RDP_FILE = "RDP Gate.rdp"
    private const val RDP_MIME = "application/x-rdp"

    enum class Outcome {
        /** An app took the rdp:// link. */
        OpenedLink,

        /** An app took the .rdp file. */
        OpenedFile,

        /** Windows App is installed but took neither; it was opened with the address copied. */
        OpenedWindowsApp,

        /** No app for Remote Desktop; the address was copied. */
        NoRemoteDesktopApp,
    }

    /** Tries the rdp:// link, then the .rdp file ([fileFirst] swaps the order), then the fallbacks. */
    fun open(context: Context, grant: Grant, fileFirst: Boolean = false): Outcome {
        val link: Pair<Outcome, () -> Boolean> = Outcome.OpenedLink to { openLink(context, grant.rdpUri) }
        val file: Pair<Outcome, () -> Boolean> = Outcome.OpenedFile to { openFile(context, grant.rdpFile) }
        val attempts = if (fileFirst) listOf(file, link) else listOf(link, file)
        for ((outcome, attempt) in attempts) {
            if (attempt()) return outcome
        }
        SystemActions.copy(context, "Remote Desktop address", grant.rdpTarget, "Address copied")
        val launch = context.packageManager.getLaunchIntentForPackage(WINDOWS_APP_PACKAGE)
        if (launch != null && start(context, launch)) return Outcome.OpenedWindowsApp
        return Outcome.NoRemoteDesktopApp
    }

    fun isWindowsAppInstalled(context: Context): Boolean =
        context.packageManager.getLaunchIntentForPackage(WINDOWS_APP_PACKAGE) != null

    /** Opens Windows App's page in the Play Store (or in the browser without one). */
    fun installWindowsApp(context: Context) {
        val market = Intent(Intent.ACTION_VIEW, Uri.parse("market://details?id=$WINDOWS_APP_PACKAGE"))
        if (start(context, market)) return
        val web = Intent(Intent.ACTION_VIEW, Uri.parse("https://play.google.com/store/apps/details?id=$WINDOWS_APP_PACKAGE"))
        if (!start(context, web)) SystemActions.toast(context, "Couldn't open the Play Store")
    }

    /** Deletes the generated .rdp file. */
    fun clearFiles(context: Context) {
        File(context.cacheDir, RDP_DIR).deleteRecursively()
    }

    private fun openLink(context: Context, uri: String): Boolean {
        if (uri.isBlank()) return false
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(uri))
        return canHandle(context, intent) && start(context, intent)
    }

    private fun openFile(context: Context, text: String): Boolean {
        if (text.isBlank()) return false
        val file = try {
            val folder = File(context.cacheDir, RDP_DIR).apply { mkdirs() }
            File(folder, RDP_FILE).apply { writeText(text) }
        } catch (e: IOException) {
            return false
        }
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.files", file)
        val intent = Intent(Intent.ACTION_VIEW)
            .setDataAndType(uri, RDP_MIME)
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        return canHandle(context, intent) && start(context, intent)
    }

    @Suppress("DEPRECATION")
    private fun canHandle(context: Context, intent: Intent): Boolean {
        val pm = context.packageManager
        val match = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.resolveActivity(intent, PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY.toLong()))
        } else {
            pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)
        }
        return match != null
    }

    private fun start(context: Context, intent: Intent): Boolean = try {
        context.startActivity(intent)
        true
    } catch (e: ActivityNotFoundException) {
        false
    } catch (e: SecurityException) {
        false
    }
}
