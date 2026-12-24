package com.rdpgate.android.ui

import android.content.Context
import android.content.ContextWrapper
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import androidx.fragment.app.FragmentActivity
import com.rdpgate.android.DeviceUnlock
import com.rdpgate.android.MainViewModel

/**
 * A function that asks for a fingerprint, face or screen lock (prompt
 * [title]) and then runs `use` with the secret of the remembered sign-in.
 */
@Composable
fun rememberUnlock(vm: MainViewModel): (title: String, use: (String) -> Unit) -> Unit {
    val context = LocalContext.current
    return remember(context, vm) {
        { title: String, use: (String) -> Unit ->
            val activity = context.findActivity()
            if (activity == null) {
                vm.showError("The fingerprint prompt couldn't open here.")
            } else {
                DeviceUnlock.unlock(activity, title) { vm.onUnlock(it, use) }
            }
        }
    }
}

private tailrec fun Context.findActivity(): FragmentActivity? = when (this) {
    is FragmentActivity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}
