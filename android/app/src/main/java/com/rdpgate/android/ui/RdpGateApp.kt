package com.rdpgate.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.rdpgate.android.MainViewModel
import com.rdpgate.android.Screen
import com.rdpgate.android.screen

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun RdpGateApp(vm: MainViewModel) {
    val state = vm.state
    val screen = state.screen

    BackHandler(enabled = screen == Screen.Settings) { vm.closeSettings() }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(if (screen == Screen.Settings) "Settings" else "RDP Gate") },
                navigationIcon = {
                    if (screen == Screen.Settings) {
                        IconButton(onClick = vm::closeSettings) {
                            Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                        }
                    }
                },
                actions = {
                    if (state.status?.setUp == true && screen != Screen.Settings) {
                        IconButton(onClick = vm::openSettings, enabled = state.busy == null) {
                            Icon(Icons.Filled.Settings, contentDescription = "Settings")
                        }
                    }
                },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .consumeWindowInsets(padding)
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            state.error?.let { ErrorBanner(it, state.interception) }
            state.notice?.let { NoticeBanner(it) }

            val status = state.status
            val grant = state.grant
            when (screen) {
                Screen.Loading -> BusyRow(state.busy ?: "Loading…")
                Screen.Problem -> SectionCard(
                    "RDP Gate couldn't start",
                    subtitle = "The message above says what went wrong.",
                ) {
                    Button(onClick = vm::refresh) { Text("Try again") }
                }
                Screen.Setup -> SetupScreen(vm)
                Screen.Card -> status?.let { CardScreen(vm, it) }
                Screen.SignIn -> status?.let { SignInScreen(vm, it) }
                Screen.Access -> grant?.let { AccessScreen(vm, it) }
                Screen.Settings -> status?.let { SettingsScreen(vm, it) }
            }
        }
    }
}
