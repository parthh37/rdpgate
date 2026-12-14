package com.rdpgate.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import com.rdpgate.android.GateStatus
import com.rdpgate.android.MainViewModel
import com.rdpgate.android.SystemActions
import com.rdpgate.android.sanitizeDeviceName

/** Step 1: create this phone's device key. */
@Composable
fun SetupScreen(vm: MainViewModel) {
    val busy = vm.state.busy
    val idle = busy == null
    SectionCard(
        "Set up this phone",
        subtitle = "RDP Gate creates a key for this phone, locked with a passphrase. " +
            "Next you add the key to RDP Gate Server on your Windows PC.",
    ) {
        OutlinedTextField(
            value = vm.setupDevice,
            onValueChange = { vm.setupDevice = sanitizeDeviceName(it) },
            label = { Text("Device name") },
            supportingText = { Text("How this phone shows up on the server. Letters, digits, . _ -") },
            singleLine = true,
            enabled = idle,
            keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, imeAction = ImeAction.Next),
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = vm.setupUser,
            onValueChange = { vm.setupUser = it },
            label = { Text("Windows user name (optional)") },
            supportingText = { Text("The account you sign in to Windows with, like alex or DOMAIN\\alex.") },
            singleLine = true,
            enabled = idle,
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
            modifier = Modifier.fillMaxWidth(),
        )
        PassphraseField(
            value = vm.setupPassphrase,
            onValueChange = { vm.setupPassphrase = it },
            label = "Passphrase (at least ${MainViewModel.MIN_PASSPHRASE} characters)",
            enabled = idle,
        )
        PassphraseField(
            value = vm.setupConfirm,
            onValueChange = { vm.setupConfirm = it },
            label = "Repeat passphrase",
            enabled = idle,
            imeAction = ImeAction.Done,
            onDone = vm::createDevice,
        )
        Hint("A forgotten passphrase can't be recovered: you'd remove this phone's key and set it up again.")
        PrimaryButton("Create device key", onClick = vm::createDevice, busy = busy)
    }
}

/** Step 2: add the device key on the server, then paste the server card. */
@Composable
fun CardScreen(vm: MainViewModel, status: GateStatus) {
    SectionCard(
        "1  Add this phone on your PC",
        subtitle = "On the Windows PC, open RDP Gate Server → Computers → Add a computer and paste " +
            "this whole line: it fills in the phone's name too. Then choose Copy server card.",
    ) {
        DeviceKeyBlock(status.enrollCommand ?: status.publicKey.orEmpty(), status.fingerprint)
    }
    SectionCard(
        "2  Paste the server card",
        subtitle = "The server shows it once the computer is added. Get it onto this phone " +
            "privately, for example by messaging it to yourself.",
    ) {
        ServerCardInput(vm, buttonText = "Save server card")
    }
}

/** The server card field with Paste and a save button. Shared with Settings. */
@Composable
fun ServerCardInput(vm: MainViewModel, buttonText: String) {
    val context = LocalContext.current
    val busy = vm.state.busy
    OutlinedTextField(
        value = vm.cardText,
        onValueChange = { vm.cardText = it },
        label = { Text("Server card") },
        placeholder = { Text("rdpgate-card:…") },
        minLines = 3,
        maxLines = 6,
        enabled = busy == null,
        textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace),
        modifier = Modifier.fillMaxWidth(),
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(
            onClick = {
                val text = SystemActions.paste(context)?.trim()
                if (text.isNullOrEmpty()) {
                    SystemActions.toast(context, "The clipboard is empty")
                } else {
                    vm.cardText = text
                }
            },
            enabled = busy == null,
        ) { Text("Paste") }
    }
    PrimaryButton(buttonText, onClick = vm::saveCard, busy = busy, enabled = vm.cardText.isNotBlank())
}
