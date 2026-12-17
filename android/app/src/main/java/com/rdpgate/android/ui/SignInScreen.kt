package com.rdpgate.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Checkbox
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.rdpgate.android.DeviceUnlock
import com.rdpgate.android.GateStatus
import com.rdpgate.android.MainViewModel

/** Ready: a fingerprint for a phone that stayed signed in, otherwise passphrase + 6-digit code. */
@Composable
fun SignInScreen(vm: MainViewModel, status: GateStatus) {
    val busy = vm.state.busy
    val idle = busy == null
    val unlock = rememberUnlock(vm)
    val openRemembered = { unlock("Open Remote Desktop") { vm.openRemembered(it) } }

    if (status.signedIn) {
        // The app was reopened while the key from an earlier sign-in is still unlocked.
        SectionCard(null) {
            Text("Access may still be open from your last sign-in.")
            OutlinedButton(onClick = { vm.closeAccess() }, enabled = idle) { Text("Close access") }
        }
    }

    val who = listOfNotNull(status.device, status.rdpUsername?.let { "Windows user $it" }).joinToString(" · ")

    if (status.remembered && !vm.usePassphrase) {
        // Opening the app is enough: the prompt comes up by itself once.
        LaunchedEffect(Unit) {
            if (vm.takeAutoUnlock()) openRemembered()
        }
        SectionCard("Open Remote Desktop", subtitle = who.ifEmpty { null }) {
            Text("This phone stays signed in: your fingerprint, face or screen lock opens access, with no passphrase or code.")
            PrimaryButton("Unlock and open Remote Desktop", onClick = openRemembered, busy = busy)
            TextButton(onClick = { vm.usePassphrase = true }, enabled = idle) {
                Text("Use passphrase and code instead")
            }
        }
        return
    }

    SectionCard("Sign in to Remote Desktop", subtitle = who.ifEmpty { null }) {
        PassphraseField(
            value = vm.passphrase,
            onValueChange = { vm.passphrase = it },
            label = "Passphrase",
            enabled = idle,
        )
        OutlinedTextField(
            value = vm.code,
            onValueChange = vm::onCodeChange,
            label = { Text("6-digit code") },
            supportingText = { Text("From your authenticator app.") },
            singleLine = true,
            enabled = idle,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword, imeAction = ImeAction.Go),
            keyboardActions = KeyboardActions(onGo = { vm.signIn() }),
            textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, letterSpacing = 4.sp),
            modifier = Modifier.fillMaxWidth(),
        )
        KeepSignedIn(vm, enabled = idle)
        PrimaryButton("Sign in and open Remote Desktop", onClick = vm::signIn, busy = busy)
        if (status.remembered) {
            TextButton(onClick = { vm.usePassphrase = false }, enabled = idle) { Text("Use fingerprint instead") }
        }
    }
}

/** "Keep me signed in on this phone", or why this phone can't. */
@Composable
private fun KeepSignedIn(vm: MainViewModel, enabled: Boolean) {
    val context = LocalContext.current
    if (!DeviceUnlock.available(context)) {
        Hint(DeviceUnlock.unavailableReason(context))
        return
    }
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxWidth()
                .toggleable(
                    value = vm.keepSignedIn,
                    enabled = enabled,
                    role = Role.Checkbox,
                    onValueChange = { vm.keepSignedIn = it },
                ),
        ) {
            Checkbox(checked = vm.keepSignedIn, onCheckedChange = null, enabled = enabled)
            Text("Keep me signed in on this phone")
        }
        Hint("Next time, your fingerprint, face or screen lock opens access, with no passphrase or code.")
    }
}
