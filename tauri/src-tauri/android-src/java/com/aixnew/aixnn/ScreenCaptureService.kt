package com.aixnew.aixnn

import android.app.Activity
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.content.pm.ServiceInfo
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.ImageReader
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.SystemClock
import android.util.DisplayMetrics
import android.util.Log
import android.view.WindowManager
import kotlin.math.max
import kotlin.math.roundToInt

/**
 * Foreground service owning an Android MediaProjection session.
 *
 * Strictly enforces Android 14+ (API 34+) call order:
 * 1. Call `startForeground(..., FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION)` BEFORE `getMediaProjection()`.
 * 2. Register `MediaProjection.Callback` BEFORE `createVirtualDisplay()`.
 */
class ScreenCaptureService : Service() {
  private var captureThread: HandlerThread? = null
  private var captureHandler: Handler? = null
  private var mediaProjection: MediaProjection? = null
  private var virtualDisplay: VirtualDisplay? = null
  @Volatile private var imageReader: ImageReader? = null
  private var projectionCallback: MediaProjection.Callback? = null


  override fun onBind(intent: Intent?): IBinder? = null

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    if (intent?.action == ACTION_STOP) {
      teardownProjection()
      stopForegroundCompat()
      stopSelf()
      return START_NOT_STICKY
    }

    val resultCode = intent?.getIntExtra(EXTRA_RESULT_CODE, Activity.RESULT_CANCELED)
      ?: Activity.RESULT_CANCELED
    @Suppress("DEPRECATION")
    val resultData = intent?.getParcelableExtra<Intent>(EXTRA_RESULT_DATA)
    if (resultCode != Activity.RESULT_OK || resultData == null) {
      stopSelf()
      return START_NOT_STICKY
    }

    // Android 14+ requires startForeground(mediaProjection) BEFORE calling getMediaProjection().
    startForegroundWithMediaProjectionType()

    try {
      teardownProjection()
      val manager = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
      val projection = manager.getMediaProjection(resultCode, resultData)
      if (projection == null) {
        AixnnNativeBridge.setScreenCaptureActive(false)
        stopForegroundCompat()
        stopSelf()
        return START_NOT_STICKY
      }
      mediaProjection = projection

      val thread = HandlerThread("aixnn-capture").also { it.start() }
      val handler = Handler(thread.looper)
      captureThread = thread
      captureHandler = handler

      // Android 14+ requires registering a callback BEFORE createVirtualDisplay().
      val callback = object : MediaProjection.Callback() {
        override fun onStop() {
          if (mediaProjection !== projection) return
          Log.i(TAG, "MediaProjection stopped by system or user")
          teardownProjection()
          stopForegroundCompat()
          stopSelf()
        }
      }
      projectionCallback = callback
      projection.registerCallback(callback, Handler(mainLooper))

      AixnnNativeBridge.syncDisplayMetrics(this)
      val (physWidth, physHeight, densityDpi) = readDisplayMetrics()
      val (capWidth, capHeight) = boundedCaptureSize(physWidth, physHeight)

      val reader = createReader(capWidth, capHeight, handler)
      imageReader = reader
      virtualDisplay = projection.createVirtualDisplay(
        "aixnn-remote-display",
        capWidth,
        capHeight,
        densityDpi,
        DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
        reader.surface,
        null,
        handler
      )

      AixnnNativeBridge.setScreenCaptureActive(true)
    } catch (t: Throwable) {
      Log.e(TAG, "Failed starting MediaProjection capture", t)
      teardownProjection()
      stopForegroundCompat()
      stopSelf()
    }

    return START_NOT_STICKY
  }

  // Reuse the consented display on rotation. Creating a second display would
  // invalidate the projection on Android 14 and newer.
  override fun onConfigurationChanged(newConfig: Configuration) {
    super.onConfigurationChanged(newConfig)
    val display = virtualDisplay ?: return
    val handler = captureHandler ?: return
    val old = imageReader ?: return
    AixnnNativeBridge.syncDisplayMetrics(this)
    val (w, h, dpi) = readDisplayMetrics()
    val (width, height) = boundedCaptureSize(w, h)
    if (old.width == width && old.height == height) return
    try {
      val next = createReader(width, height, handler)
      imageReader = next
      display.resize(width, height, dpi)
      display.setSurface(next.surface)
    } catch (error: Exception) {
      Log.e(TAG, "Cannot resize screen sharing", error)
      teardownProjection()
      stopSelf()
    } finally {
      old.setOnImageAvailableListener(null, null)
      handler.post { old.close() }
    }
  }

  private fun createReader(capWidth: Int, capHeight: Int, handler: Handler): ImageReader {
    val reader = ImageReader.newInstance(capWidth, capHeight, PixelFormat.RGBA_8888, 2)
    var bytes = ByteArray(0)
    var lastFrame = 0L
    reader.setOnImageAvailableListener({ r ->
      val image = try {
        r.acquireLatestImage()
      } catch (_: Throwable) {
        null
      } ?: return@setOnImageAvailableListener
      try {
        if (r !== imageReader) return@setOnImageAvailableListener
        val now = SystemClock.elapsedRealtime()
        if (now - lastFrame < AixnnNativeBridge.nativeCaptureInterval()) {
          return@setOnImageAvailableListener
        }
        val plane = image.planes.firstOrNull() ?: return@setOnImageAvailableListener
        val buffer = plane.buffer ?: return@setOnImageAvailableListener
        val rowStride = plane.rowStride
        val needed = (capHeight - 1) * rowStride + capWidth * plane.pixelStride
        if (buffer.remaining() < needed) {
          return@setOnImageAvailableListener
        }
        if (bytes.size != buffer.remaining()) bytes = ByteArray(buffer.remaining())
        buffer.get(bytes)
        lastFrame = now
        AixnnNativeBridge.pushScreenFrame(capWidth, capHeight, rowStride, bytes)
      } finally {
        image.close()
      }
    }, handler)
    return reader
  }

  override fun onDestroy() {
    teardownProjection()
    super.onDestroy()
  }

  private fun teardownProjection() {
    AixnnNativeBridge.setScreenCaptureActive(false)
    try {
      virtualDisplay?.release()
    } catch (_: Throwable) {}
    virtualDisplay = null

    try {
      imageReader?.setOnImageAvailableListener(null, null)
      imageReader?.close()
    } catch (_: Throwable) {}
    imageReader = null

    try {
      projectionCallback?.let { cb -> mediaProjection?.unregisterCallback(cb) }
    } catch (_: Throwable) {}
    projectionCallback = null

    try {
      mediaProjection?.stop()
    } catch (_: Throwable) {}
    mediaProjection = null

    try {
      captureThread?.quitSafely()
    } catch (_: Throwable) {}
    captureThread = null
    captureHandler = null
  }

  private fun stopForegroundCompat() {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
      stopForeground(STOP_FOREGROUND_REMOVE)
    } else {
      @Suppress("DEPRECATION")
      stopForeground(true)
    }
  }

  private fun startForegroundWithMediaProjectionType() {
    ensureChannel()
    val launchIntent = packageManager.getLaunchIntentForPackage(packageName)
    val contentIntent = launchIntent?.let {
      PendingIntent.getActivity(
        this,
        0,
        it,
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
      )
    }
    val stopIntent = Intent(this, ScreenCaptureService::class.java).apply { action = ACTION_STOP }
    val stopPending = PendingIntent.getService(
      this,
      1,
      stopIntent,
      PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    )

    val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
      Notification.Builder(this, CHANNEL_ID)
    } else {
      @Suppress("DEPRECATION")
      Notification.Builder(this)
    }
    val notification = builder
      .setContentTitle("Aixnn Screen Sharing Active")
      .setContentText("Your screen can be viewed by authorized Aixnn remote sessions.")
      .setSmallIcon(android.R.drawable.presence_video_online)
      .setOngoing(true)
      .apply {
        if (contentIntent != null) setContentIntent(contentIntent)
        addAction(
          @Suppress("DEPRECATION")
          Notification.Action.Builder(null, "Stop", stopPending).build()
        )
      }
      .build()

    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
      startForeground(
        NOTIFICATION_ID,
        notification,
        ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
      )
    } else {
      startForeground(NOTIFICATION_ID, notification)
    }
  }

  private fun ensureChannel() {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
    val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
    if (nm.getNotificationChannel(CHANNEL_ID) != null) return
    val channel = NotificationChannel(
      CHANNEL_ID,
      "Aixnn Remote Screen Share",
      NotificationManager.IMPORTANCE_LOW
    ).apply {
      description = "Active while remote screen sharing is enabled"
    }
    nm.createNotificationChannel(channel)
  }

  private fun readDisplayMetrics(): Triple<Int, Int, Int> {
    val wm = getSystemService(Context.WINDOW_SERVICE) as WindowManager
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      val bounds = wm.maximumWindowMetrics.bounds
      Triple(max(2, bounds.width()), max(2, bounds.height()), resources.displayMetrics.densityDpi)
    } else {
      val dm = DisplayMetrics()
      @Suppress("DEPRECATION")
      wm.defaultDisplay.getRealMetrics(dm)
      Triple(max(2, dm.widthPixels), max(2, dm.heightPixels), dm.densityDpi)
    }
  }

  /** Scales VirtualDisplay to <=1280px longest edge to keep per-frame JPEG encoding fast (~15fps). */
  private fun boundedCaptureSize(width: Int, height: Int): Pair<Int, Int> {
    val maxDim = max(width, height)
    if (maxDim <= MAX_CAPTURE_DIMENSION) {
      return Pair((width / 2) * 2, (height / 2) * 2)
    }
    val scale = MAX_CAPTURE_DIMENSION.toDouble() / maxDim.toDouble()
    val scaledW = max(2, ((width * scale).roundToInt() / 2) * 2)
    val scaledH = max(2, ((height * scale).roundToInt() / 2) * 2)
    return Pair(scaledW, scaledH)
  }

  companion object {
    private const val TAG = "aixnn_capture"
    private const val CHANNEL_ID = "aixnn_screen_capture"
    private const val NOTIFICATION_ID = 41001
    private const val MAX_CAPTURE_DIMENSION = 1280

    const val ACTION_START = "com.aixnew.aixnn.action.START_CAPTURE"
    const val ACTION_STOP = "com.aixnew.aixnn.action.STOP_CAPTURE"
    const val EXTRA_RESULT_CODE = "result_code"
    const val EXTRA_RESULT_DATA = "result_data"

    fun start(context: Context, resultCode: Int, data: Intent) {
      val intent = Intent(context, ScreenCaptureService::class.java).apply {
        action = ACTION_START
        putExtra(EXTRA_RESULT_CODE, resultCode)
        putExtra(EXTRA_RESULT_DATA, data)
      }
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
        context.startForegroundService(intent)
      } else {
        context.startService(intent)
      }
    }

    fun stop(context: Context) {
      val intent = Intent(context, ScreenCaptureService::class.java).apply {
        action = ACTION_STOP
      }
      context.startService(intent)
    }
  }
}
