package com.rdpgate.android.ui

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.sp
import com.rdpgate.android.GateStatus
import com.rdpgate.android.MainViewModel

/** Ready: passphrase + 6-digit code. */
@Composable
fun SignInScreen(vm: MainViewModel, status: GateStatus) {
    val busy = vm.state.busy
    val idle = busy == null

    if (status.signedIn) {
        // The app was reopened while the key from an earlier sign-in is still unlocked.
        SectionCard(null) {
            Text("Access may still be open from your last sign-in.")
            OutlinedButton(onClick = vm::closeAccess, enabled = idle) { Text("Close access") }
        }
    }

    val who = listOfNotNull(status.device, status.rdpUsername?.let { "Windows user $it" }).joinToString(" · ")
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
        PrimaryButton("Sign in and open Remote Desktop", onClick = vm::signIn, busy = busy)
    }
}
