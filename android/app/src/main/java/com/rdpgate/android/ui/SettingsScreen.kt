package com.rdpgate.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import com.rdpgate.android.DeviceUnlock
import com.rdpgate.android.GateStatus
import com.rdpgate.android.MainViewModel

@Composable
fun SettingsScreen(vm: MainViewModel, status: GateStatus) {
    val busy = vm.state.busy
    val idle = busy == null
    var confirmRemove by remember { mutableStateOf(false) }

    SectionCard("Windows user name", subtitle = "Filled in when Remote Desktop opens. Leave it empty to type it in Windows App.") {
        OutlinedTextField(
            value = vm.userField,
            onValueChange = { vm.userField = it },
            label = { Text("Windows user name (optional)") },
            singleLine = true,
            enabled = idle,
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = { vm.saveRdpUsername() }),
            modifier = Modifier.fillMaxWidth(),
        )
        PrimaryButton(
            "Save",
            onClick = vm::saveRdpUsername,
            busy = busy,
            enabled = vm.userField.trim() != status.rdpUsername.orEmpty(),
        )
    }

    SectionCard(
        "This phone's device key",
        subtitle = status.device?.let { "Device name: $it" },
    ) {
        DeviceKeyBlock(status.enrollCommand ?: status.publicKey.orEmpty(), status.fingerprint)
    }

    SectionCard(
        "Server card",
        subtitle = "Replace it if the server was set up again or this phone should use a different PC.",
    ) {
        status.serverFingerprint?.let { fingerprint ->
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text("Server key fingerprint", style = MaterialTheme.typography.labelMedium)
                SelectionContainer {
                    Text(fingerprint, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyMedium)
                }
            }
        }
        ServerCardInput(vm, buttonText = "Replace server card")
    }

    SectionCard("Stay signed in") {
        val context = LocalContext.current
        when {
            status.remembered -> {
                Text(
                    "This phone stays signed in: your fingerprint, face or screen lock opens access, " +
                        "with no passphrase or code. It signs out by itself if its fingerprints or screen " +
                        "lock change, or if you remove it on the server.",
                )
                OutlinedButton(onClick = vm::stopStayingSignedIn, enabled = idle) { Text("Sign out of this phone") }
            }
            DeviceUnlock.available(context) -> Hint(
                "Off. Tick Keep me signed in when you next sign in, and from then on your fingerprint, " +
                    "face or screen lock opens access.",
            )
            else -> Hint(DeviceUnlock.unavailableReason(context))
        }
    }

    SectionCard(
        "Remove this phone's key",
        subtitle = "Deletes the device key and server card from this phone. To use RDP Gate here again " +
            "you'd set it up from the start. Also remove this phone under RDP Gate Server → Computers.",
    ) {
        OutlinedButton(
            onClick = { confirmRemove = true },
            enabled = idle,
            colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
        ) { Text("Remove this phone's key") }
    }

    Hint(
        "RDP Gate for Android ${vm.state.version}".trim(),
        modifier = Modifier.fillMaxWidth(),
    )

    if (confirmRemove) {
        AlertDialog(
            onDismissRequest = { confirmRemove = false },
            title = { Text("Remove this phone's key?") },
            text = {
                Text(
                    "This can't be undone. The phone can't sign in until you set it up again " +
                        "and add its new key on the server.",
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirmRemove = false
                    vm.removeKey()
                }) { Text("Remove", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = {
                TextButton(onClick = { confirmRemove = false }) { Text("Cancel") }
            },
        )
    }
}
