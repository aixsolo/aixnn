package com.aixnew.aixnn

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.pm.PackageManager
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Bundle
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts

/**
 * Main Tauri Android activity extended with MediaProjection consent handling
 * and lifecycle permission synchronization with the Rust CTUN runtime.
 */
class MainActivity : TauriActivity() {
  private var awaitingConsent = false
  private val screenCaptureLauncher = registerForActivityResult(
    ActivityResultContracts.StartActivityForResult()
  ) { result ->
    awaitingConsent = false
    val data = result.data
    if (result.resultCode == Activity.RESULT_OK && data != null) {
      ScreenCaptureService.start(applicationContext, result.resultCode, data)
    } else {
      AixnnNativeBridge.setScreenCaptureActive(false)
    }
  }

  // Request POST_NOTIFICATIONS before launching MediaProjection so Android does not
  // stack both system permission dialogs on top of each other.
  private val notificationPermissionLauncher = registerForActivityResult(
    ActivityResultContracts.RequestPermission()
  ) {
    launchMediaProjectionConsent()
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    super.onCreate(savedInstanceState)
    AixnnNativeBridge.attach(this)
  }

  override fun onResume() {
    super.onResume()
    AixnnNativeBridge.syncDisplayMetrics(this)
    AixnnNativeBridge.setAccessibilityActive(AixnnAccessibilityService.instance != null)
  }

  /** Prompts the user for MediaProjection screen-sharing consent and starts ScreenCaptureService. */
  fun requestScreenCapture() {
    if (awaitingConsent || isFinishing || isDestroyed) return
    awaitingConsent = true
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
      checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
    ) {
      notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
      return
    }
    launchMediaProjectionConsent()
  }

  private fun launchMediaProjectionConsent() {
    val manager = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
    screenCaptureLauncher.launch(manager.createScreenCaptureIntent())
  }
}
