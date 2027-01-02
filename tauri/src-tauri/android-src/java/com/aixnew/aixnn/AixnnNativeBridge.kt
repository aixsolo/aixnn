package com.aixnew.aixnn

import android.content.Context
import android.content.Intent
import android.content.pm.ActivityInfo
import android.os.Build
import android.provider.Settings
import android.util.DisplayMetrics
import android.util.Log
import android.view.WindowManager
import androidx.core.content.FileProvider
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import org.json.JSONObject
import java.io.File
import java.lang.ref.WeakReference
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Kotlin <-> Rust JNI bridge for Android remote screen capture and input control.
 *
 * Keeps platform permissions, display geometry, MediaProjection RGBA frames, and
 * AccessibilityService control commands synchronized without coupling Android UI
 * lifecycle directly into Rust threads.
 */
object AixnnNativeBridge {
  private var previousOrientation: Int? = null
  private const val TAG = "aixnn_android"

  private val loaded = AtomicBoolean(false)
  private val commandWorkerStarted = AtomicBoolean(false)
  private val screenCaptureGranted = AtomicBoolean(false)
  private val accessibilityGranted = AtomicBoolean(false)

  @Volatile
  private var activityRef: WeakReference<MainActivity>? = null

  @Volatile
  private var appContext: Context? = null

  @JvmStatic
  private external fun nativeHardwareAvc(name: String, color: Int)

  @JvmStatic
  external fun nativeCaptureInterval(): Int

  private fun selectHardwareAvc() {
    val list = android.media.MediaCodecList(android.media.MediaCodecList.REGULAR_CODECS)
    for (codec in list.codecInfos) {
      if (!codec.isEncoder || codec.supportedTypes.none { it.equals("video/avc", true) }) continue
      if (Build.VERSION.SDK_INT >= 29) {
        if (!codec.isHardwareAccelerated) continue
      } else if (codec.name.startsWith("OMX.google.") || codec.name.startsWith("c2.android.")) continue
      val formats = runCatching { codec.getCapabilitiesForType("video/avc").colorFormats }.getOrNull() ?: continue
      val color = listOf(21, 19).firstOrNull { it in formats } ?: continue
      nativeHardwareAvc(codec.name, color)
      return
    }
  }

  @JvmStatic
  private external fun nativeSetPermissions(screenCapture: Boolean, accessibility: Boolean)

  @JvmStatic
  private external fun nativeSetDisplayMetrics(width: Int, height: Int, densityDpi: Int)

  @JvmStatic
  private external fun nativePushScreenFrame(
    width: Int,
    height: Int,
    rowStride: Int,
    rgba: ByteArray
  )

  @JvmStatic
  private external fun nativePollCommand(timeoutMs: Int): String?

  private fun ensureLoaded(): Boolean {
    if (loaded.get()) return true
    return try {
      System.loadLibrary("aixnn_lib")
      loaded.set(true)
      true
    } catch (_: UnsatisfiedLinkError) {
      false
    }
  }

  /** Attaches the foreground Activity and starts the background native command loop once. */
  fun attach(activity: MainActivity) {
    appContext = activity.applicationContext
    activityRef = WeakReference(activity)
    if (ensureLoaded()) runCatching { selectHardwareAvc() }
    syncDisplayMetrics(activity)
    setAccessibilityActive(AixnnAccessibilityService.instance != null)
    startCommandWorkerIfNeeded()
  }

  fun inputReady() = screenCaptureGranted.get() && accessibilityGranted.get()

  fun setScreenCaptureActive(active: Boolean) {
    screenCaptureGranted.set(active)
    if (!active) AixnnAccessibilityService.instance?.cancelPendingInput()
    syncPermissions()
  }

  fun setAccessibilityActive(active: Boolean) {
    accessibilityGranted.set(active)
    syncPermissions()
  }

  fun syncPermissions() {
    if (!ensureLoaded()) return
    try {
      nativeSetPermissions(screenCaptureGranted.get(), accessibilityGranted.get())
    } catch (t: Throwable) {
      Log.w(TAG, "syncPermissions failed", t)
    }
  }

  /** Reports physical screen dimensions to Rust so CTUN coordinates map 1:1 to touch pixels. */
  fun syncDisplayMetrics(context: Context) {
    if (!ensureLoaded()) return
    try {
      val wm = context.getSystemService(Context.WINDOW_SERVICE) as? WindowManager ?: return
      val (width, height, density) = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        val bounds = wm.maximumWindowMetrics.bounds
        val dpi = context.resources.displayMetrics.densityDpi
        Triple(bounds.width(), bounds.height(), dpi)
      } else {
        val dm = DisplayMetrics()
        @Suppress("DEPRECATION")
        wm.defaultDisplay.getRealMetrics(dm)
        Triple(dm.widthPixels, dm.heightPixels, dm.densityDpi)
      }
      if (width > 0 && height > 0 && density > 0) {
        nativeSetDisplayMetrics(width, height, density)
      }
    } catch (t: Throwable) {
      Log.w(TAG, "syncDisplayMetrics failed", t)
    }
  }

  fun pushScreenFrame(width: Int, height: Int, rowStride: Int, rgba: ByteArray) {
    if (!ensureLoaded()) return
    try {
      nativePushScreenFrame(width, height, rowStride, rgba)
    } catch (t: Throwable) {
      Log.w(TAG, "pushScreenFrame failed", t)
    }
  }

  private fun startCommandWorkerIfNeeded() {
    if (!commandWorkerStarted.compareAndSet(false, true)) return
    val worker = Thread(
      {
        while (true) {
          if (!ensureLoaded()) {
            Thread.sleep(250)
            continue
          }
          val raw = try {
            nativePollCommand(1000)
          } catch (_: Throwable) {
            null
          } ?: continue
          try {
            handleCommand(JSONObject(raw))
          } catch (t: Throwable) {
            Log.w(TAG, "Failed handling remote command", t)
          }
        }
      },
      "aixnn-remote-cmd"
    )
    worker.isDaemon = true
    worker.start()
  }

  private fun handleCommand(cmd: JSONObject) {
    when (cmd.optString("type")) {
      "viewer_fullscreen" -> {
        val activity = activityRef?.get() ?: return
        activity.runOnUiThread {
          val window = activity.window
          val bars = WindowCompat.getInsetsController(window, window.decorView)
          if (cmd.optBoolean("enabled")) {
            if (previousOrientation == null) previousOrientation = activity.requestedOrientation
            activity.requestedOrientation = when (cmd.optString("orientation")) {
              "landscape" -> ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE
              "reverseLandscape" -> ActivityInfo.SCREEN_ORIENTATION_REVERSE_LANDSCAPE
              "portrait" -> ActivityInfo.SCREEN_ORIENTATION_PORTRAIT
              "reversePortrait" -> ActivityInfo.SCREEN_ORIENTATION_REVERSE_PORTRAIT
              else -> ActivityInfo.SCREEN_ORIENTATION_FULL_SENSOR
            }
            bars.systemBarsBehavior = WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
            bars.hide(WindowInsetsCompat.Type.systemBars())
          } else {
            previousOrientation?.let { activity.requestedOrientation = it }
            previousOrientation = null
            bars.systemBarsBehavior = WindowInsetsControllerCompat.BEHAVIOR_DEFAULT
            bars.show(WindowInsetsCompat.Type.systemBars())
          }
        }
      }
      "request_screen_capture" -> {
        val activity = activityRef?.get() ?: return
        activity.runOnUiThread { activity.requestScreenCapture() }
      }
      "stop_screen_capture" -> {
        val ctx = appContext ?: activityRef?.get()?.applicationContext ?: return
        ScreenCaptureService.stop(ctx)
      }
      "open_accessibility_settings" -> {
        val ctx = activityRef?.get() ?: appContext ?: return
        val intent = Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS).apply {
          addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        ctx.startActivity(intent)
      }
      "install_apk" -> {
        val ctx = activityRef?.get() ?: appContext ?: return
        val rawPath = cmd.optString("path")
        if (rawPath.isBlank()) return
        runCatching {
          val updatesDir = File(ctx.cacheDir.canonicalFile, "updates").canonicalFile
          val apkFile = File(rawPath).canonicalFile
          // Enforce strict containment inside <cacheDir>/updates/ and .apk extension before handing off.
          val prefix = updatesDir.path + File.separator
          if (!apkFile.path.startsWith(prefix) || !apkFile.isFile || !apkFile.name.endsWith(".apk")) {
            Log.w(TAG, "Refusing APK install outside updates dir: ${apkFile.path}")
            return@runCatching
          }
          val uri = FileProvider.getUriForFile(ctx, "${ctx.packageName}.fileprovider", apkFile)
          val intent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
          }
          // Prefer launching from the foreground Activity to comply with Android background launch limits.
          val activity = activityRef?.get()
          if (activity != null && !activity.isFinishing && !activity.isDestroyed) {
            activity.runOnUiThread {
              runCatching { activity.startActivity(intent) }
                .onFailure { Log.w(TAG, "Failed launching APK installer from activity", it) }
            }
          } else {
            ctx.startActivity(intent)
          }
        }.onFailure { Log.w(TAG, "Failed handling install_apk command", it) }
      }
      "pointer_move", "pointer_button", "scroll", "key" -> {
        if (inputReady()) AixnnAccessibilityService.instance?.handleCommand(cmd)
      }
    }
  }
}
