package com.rdpgate.android

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ViewModelProvider
import com.rdpgate.android.ui.RdpGateApp
import com.rdpgate.android.ui.RdpGateTheme

// A FragmentActivity (still a ComponentActivity) so the fingerprint prompt can attach to it.
class MainActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Passphrases, codes and keys are on screen: keep them out of
        // screenshots, screen recordings and the recent-apps preview.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        val viewModel = ViewModelProvider(this)[MainViewModel::class.java]
        setContent {
            RdpGateTheme {
                RdpGateApp(viewModel)
            }
        }
    }
}
