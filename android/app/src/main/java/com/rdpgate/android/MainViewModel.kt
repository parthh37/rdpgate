package com.rdpgate.android

import android.app.Application
import android.os.Build
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class UiState(
    val version: String = "",
    /** Null until the first status read succeeds. */
    val status: GateStatus? = null,
    /** Set after a successful sign-in, until Close access or Done. */
    val grant: Grant? = null,
    /** Progress text while a native call runs; null when idle. */
    val busy: String? = null,
    val error: String? = null,
    /** The error says the connection may be intercepted. */
    val interception: Boolean = false,
    val notice: String? = null,
    val showSettings: Boolean = false,
    /** Open Remote Desktop by itself once the access screen shows. */
    val autoOpen: Boolean = false,
    val launch: RemoteDesktopLauncher.Outcome? = null,
)

/** Which screen [UiState] calls for. */
enum class Screen { Loading, Problem, Setup, Card, SignIn, Access, Settings }

val UiState.screen: Screen
    get() {
        val current = this.status ?: return if (busy != null) Screen.Loading else Screen.Problem
        return when {
            !current.setUp -> Screen.Setup
            showSettings -> Screen.Settings
            !current.hasCard -> Screen.Card
            grant != null -> Screen.Access
            else -> Screen.SignIn
        }
    }

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val repo = RdpGateRepository(application)

    var state by mutableStateOf(UiState())
        private set

    // Form fields live here rather than in saved instance state, so passphrases
    // never end up in a Bundle. They're cleared as soon as they've been used.
    var setupDevice by mutableStateOf(defaultDeviceName())
    var setupUser by mutableStateOf("")
    var setupPassphrase by mutableStateOf("")
    var setupConfirm by mutableStateOf("")
    var cardText by mutableStateOf("")
    var passphrase by mutableStateOf("")
    var code by mutableStateOf("")
        private set
    var userField by mutableStateOf("")

    init {
        refresh()
    }

    fun refresh() {
        perform("Loading…", task = {
            val version = runCatching { repo.version() }.getOrDefault("")
            version to repo.status()
        }) { (version, status) ->
            state = state.copy(version = version, status = status)
        }
    }

    fun createDevice() {
        val device = setupDevice.trim()
        val user = setupUser.trim()
        val pass = setupPassphrase
        when {
            device.isEmpty() -> return showError("Enter a name for this phone.")
            pass.length < MIN_PASSPHRASE -> return showError("Use a passphrase of at least $MIN_PASSPHRASE characters.")
            pass != setupConfirm -> return showError("The passphrases don't match.")
        }
        perform("Creating this phone's key…", task = {
            repo.createDevice(device, pass, user)
            repo.status()
        }) { status ->
            setupPassphrase = ""
            setupConfirm = ""
            state = state.copy(status = status)
        }
    }

    fun saveCard() {
        val card = cardText.trim()
        if (card.isEmpty()) return showError("Paste the server card first.")
        perform("Checking the server card…", task = {
            repo.setCard(card) to statusOrNull()
        }) { (serverFingerprint, status) ->
            cardText = ""
            state = state.copy(
                status = status ?: state.status,
                notice = "Server card saved. Server key fingerprint: $serverFingerprint. " +
                    "Check that it matches the one in the RDP Gate Server window.",
            )
        }
    }

    fun onCodeChange(value: String) {
        code = value.filter { it in '0'..'9' }.take(CODE_LENGTH)
        if (code.length == CODE_LENGTH && passphrase.isNotEmpty() && state.busy == null) signIn()
    }

    fun signIn() {
        val pass = passphrase
        val totp = code
        if (pass.isEmpty()) return showError("Enter your passphrase.")
        if (totp.length != CODE_LENGTH) return showError("Enter the 6-digit code from your authenticator app.")
        perform("Finding your PC, checking its identity…", task = {
            repo.signIn(pass, totp) to statusOrNull()
        }, orElse = {
            code = ""
        }) { (grant, status) ->
            passphrase = ""
            code = ""
            state = state.copy(
                grant = grant,
                status = status ?: state.status,
                // Like the desktop app: open straight away only when the PC's
                // Remote Desktop certificate checked out.
                autoOpen = grant.rdpCheck == RdpCheck.Verified,
                launch = null,
            )
        }
    }

    fun onLaunched(outcome: RemoteDesktopLauncher.Outcome) {
        state = state.copy(launch = outcome, autoOpen = false)
    }

    fun closeAccess() {
        perform("Closing access…", task = {
            val ip = repo.lock()
            RemoteDesktopLauncher.clearFiles(getApplication<Application>())
            ip to statusOrNull()
        }) { (ip, status) ->
            state = state.copy(
                grant = null,
                launch = null,
                autoOpen = false,
                status = status ?: state.status,
                notice = if (ip.isBlank()) "Access closed." else "Access closed for $ip.",
            )
        }
    }

    fun done() {
        perform("Signing out…", task = {
            repo.forget()
            RemoteDesktopLauncher.clearFiles(getApplication<Application>())
            statusOrNull()
        }) { status ->
            state = state.copy(grant = null, launch = null, autoOpen = false, status = status ?: state.status)
        }
    }

    fun openSettings() {
        userField = state.status?.rdpUsername.orEmpty()
        cardText = ""
        state = state.copy(showSettings = true, error = null, interception = false, notice = null)
    }

    fun closeSettings() {
        cardText = ""
        state = state.copy(showSettings = false, error = null, interception = false, notice = null)
    }

    fun saveRdpUsername() {
        val user = userField.trim()
        perform("Saving…", task = {
            repo.setRdpUsername(user)
            statusOrNull()
        }) { status ->
            userField = user
            state = state.copy(
                status = status ?: state.status,
                notice = if (user.isEmpty()) "Windows user name cleared." else "Windows user name saved.",
            )
        }
    }

    fun removeKey() {
        perform("Removing this phone's key…", task = {
            repo.reset()
            RemoteDesktopLauncher.clearFiles(getApplication<Application>())
            repo.status()
        }) { status ->
            setupDevice = defaultDeviceName()
            setupUser = ""
            setupPassphrase = ""
            setupConfirm = ""
            cardText = ""
            passphrase = ""
            code = ""
            userField = ""
            state = state.copy(
                status = status,
                grant = null,
                launch = null,
                autoOpen = false,
                showSettings = false,
                notice = "This phone's key was removed. Remember to remove it under RDP Gate Server → Computers too.",
            )
        }
    }

    fun showError(message: String) {
        state = state.copy(error = message, interception = false, notice = null)
    }

    private fun statusOrNull(): GateStatus? = runCatching { repo.status() }.getOrNull()

    /**
     * Runs [task] on Dispatchers.IO (native calls block for seconds), showing
     * [busy] meanwhile, then [then] with its result on the main thread. A
     * failure shows its message, then runs [orElse]. Ignored while busy.
     */
    private fun <T> perform(busy: String, task: () -> T, orElse: () -> Unit = {}, then: (T) -> Unit) {
        if (state.busy != null) return
        state = state.copy(busy = busy, error = null, interception = false, notice = null)
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) { runCatching { task() } }
            state = state.copy(busy = null)
            result.fold(
                onSuccess = { then(it) },
                onFailure = { e ->
                    val gate = e as? GateException
                    state = state.copy(
                        error = e.message ?: "Something went wrong.",
                        interception = gate?.interception == true,
                    )
                    orElse()
                },
            )
        }
    }

    companion object {
        const val MIN_PASSPHRASE = 10
        const val CODE_LENGTH = 6
        const val MAX_DEVICE_NAME = 32
    }
}

/** Keeps what the server accepts in a device name: A-Z a-z 0-9 . _ - (spaces become -). */
fun sanitizeDeviceName(input: String): String =
    input.replace(' ', '-')
        .filter { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '.' || it == '_' || it == '-' }
        .take(MainViewModel.MAX_DEVICE_NAME)

private fun defaultDeviceName(): String =
    sanitizeDeviceName(Build.MODEL.orEmpty().trim().replace(Regex("\\s+"), "-"))
        .trim('-', '.', '_')
        .ifEmpty { "android-phone" }
