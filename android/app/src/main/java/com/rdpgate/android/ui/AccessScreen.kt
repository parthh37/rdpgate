package com.rdpgate.android.ui

import android.content.Context
import android.text.format.DateUtils
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.rdpgate.android.Grant
import com.rdpgate.android.MainViewModel
import com.rdpgate.android.RdpCheck
import com.rdpgate.android.RemoteDesktopLauncher
import com.rdpgate.android.RemoteDesktopLauncher.Outcome
import com.rdpgate.android.SystemActions
import kotlinx.coroutines.delay

/** Signed in: access is open for this phone's IP. */
@Composable
fun AccessScreen(vm: MainViewModel, grant: Grant) {
    val context = LocalContext.current
    val busy = vm.state.busy
    val idle = busy == null
    val unlock = rememberUnlock(vm)
    val status = vm.state.status
    val remembered = status?.remembered == true

    // Open Remote Desktop by itself right after a sign-in whose certificate check passed.
    LaunchedEffect(grant) {
        if (vm.state.autoOpen) vm.onLaunched(RemoteDesktopLauncher.open(context, grant))
    }

    val now by produceState(initialValue = nowSeconds()) {
        while (true) {
            value = nowSeconds()
            delay(1_000)
        }
    }

    SectionCard(null) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Icon(Icons.Filled.CheckCircle, contentDescription = null, tint = goodColor)
            Text("Access open for ${grant.ip}", style = MaterialTheme.typography.titleMedium)
        }
        val left = grant.expires - now
        Text(
            if (left > 0) {
                "Start Remote Desktop within ${formatDuration(left)}."
            } else {
                "The time to start Remote Desktop has run out. If it didn't connect, sign in again."
            },
        )
        if (grant.whileConnected.isNotBlank()) Text(grant.whileConnected)
        grant.hardExpires?.let { Hint("Access ends by ${formatTime(context, it)} at the latest.") }
    }

    CertificateCard(grant)

    SectionCard("Remote Desktop") {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Address", style = MaterialTheme.typography.labelMedium)
            CodeBlock(grant.rdpTarget)
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = {
                SystemActions.copy(context, "Remote Desktop address", grant.rdpTarget, "Address copied")
            }) { Text("Copy address") }
        }
        PrimaryButton(
            "Open Remote Desktop",
            onClick = { vm.onLaunched(RemoteDesktopLauncher.open(context, grant)) },
            busy = busy,
        )
        LaunchOutcome(vm.state.launch, onInstall = { RemoteDesktopLauncher.installWindowsApp(context) })
        TextButton(
            onClick = { vm.onLaunched(RemoteDesktopLauncher.open(context, grant, fileFirst = true)) },
            enabled = idle,
        ) { Text("Not opening? Try with an .rdp file") }
        Hint("You can also add a PC in Windows App by hand with the address above.")
    }

    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
        OutlinedButton(
            onClick = {
                // Reopened after Android closed the app: the key isn't held any more.
                if (status?.signedIn != true && remembered) {
                    unlock("Close access") { vm.closeAccess(it) }
                } else {
                    vm.closeAccess()
                }
            },
            enabled = idle,
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) { Text("Close access") }
        Button(
            onClick = vm::done,
            enabled = idle,
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) { Text("Done") }
    }
    Hint(
        if (remembered) {
            "Close access shuts Remote Desktop in the PC's firewall now. Done leaves access to close by " +
                "itself, as described above. This phone stays signed in: your fingerprint opens access again."
        } else {
            "Close access shuts Remote Desktop in the PC's firewall now. Done locks this phone's key " +
                "again and leaves access to close by itself, as described above."
        },
    )
}

/** The result of checking the PC's Remote Desktop certificate during sign-in. */
@Composable
private fun CertificateCard(grant: Grant) {
    SectionCard(null) {
        when (grant.rdpCheck) {
            RdpCheck.Verified -> Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Icon(Icons.Filled.CheckCircle, contentDescription = null, tint = goodColor)
                Text("Remote Desktop certificate verified ✓")
            }
            RdpCheck.Unchecked -> Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(Icons.Filled.Warning, contentDescription = null, tint = cautionColor)
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Couldn't verify the Remote Desktop certificate")
                    Hint(
                        grant.rdpCheckNote
                            ?: "Windows App may ask you to accept the PC's certificate. Only accept it if you expect it.",
                    )
                }
            }
        }
    }
}

@Composable
private fun LaunchOutcome(outcome: Outcome?, onInstall: () -> Unit) {
    when (outcome) {
        Outcome.OpenedWindowsApp -> Hint(
            "Windows App didn't take the connection, so it was opened on its own. " +
                "The address is copied: add a PC with it, then connect.",
        )
        Outcome.NoRemoteDesktopApp -> Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                "Remote Desktop on Android needs Microsoft's Windows App. Install it, come back, " +
                    "and tap Open Remote Desktop. The address is copied.",
                color = MaterialTheme.colorScheme.error,
            )
            Button(onClick = onInstall) { Text("Install Windows App") }
        }
        Outcome.OpenedLink, Outcome.OpenedFile, null -> Unit
    }
}

private fun nowSeconds(): Long = System.currentTimeMillis() / 1000

private fun formatDuration(seconds: Long): String = when {
    seconds < 60 -> "$seconds s"
    seconds < 3600 -> "${seconds / 60} min ${seconds % 60} s"
    else -> "${seconds / 3600} h ${(seconds % 3600) / 60} min"
}

private fun formatTime(context: Context, unixSeconds: Long): String {
    val millis = unixSeconds * 1000
    val flags = if (DateUtils.isToday(millis)) {
        DateUtils.FORMAT_SHOW_TIME
    } else {
        DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_ABBREV_MONTH
    }
    return DateUtils.formatDateTime(context, millis, flags)
}
