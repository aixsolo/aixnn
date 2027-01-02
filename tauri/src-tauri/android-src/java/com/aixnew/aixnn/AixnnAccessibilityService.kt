package com.aixnew.aixnn

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.Path
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.text.TextUtils
import android.util.DisplayMetrics
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import org.json.JSONObject
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.min

/**
 * Android AccessibilityService executing authorized remote touch, scroll,
 * navigation, and focused-field text input commands pushed by Rust CTUN.
 */
class AixnnAccessibilityService : AccessibilityService() {
  private val mainHandler = Handler(Looper.getMainLooper())

  private var primaryPressed = false
  private var downTimeMs = 0L
  private var lastX = 0f
  private var lastY = 0f
  private val dragPoints = mutableListOf<Pair<Float, Float>>()

  override fun onServiceConnected() {
    super.onServiceConnected()
    instance = this
    AixnnNativeBridge.setAccessibilityActive(true)
    AixnnNativeBridge.syncDisplayMetrics(this)
  }

  override fun onAccessibilityEvent(event: AccessibilityEvent?) {
    // No background scraping of third-party content is performed; events are ignored.
  }

  override fun onInterrupt() = cancelPendingInput()

  fun cancelPendingInput() {
    mainHandler.removeCallbacksAndMessages(null)
    mainHandler.post {
      primaryPressed = false
      dragPoints.clear()
    }
  }

  override fun onUnbind(intent: Intent?): Boolean {
    cancelPendingInput()
    if (instance === this) {
      instance = null
      AixnnNativeBridge.setAccessibilityActive(false)
    }
    return super.onUnbind(intent)
  }

  override fun onDestroy() {
    cancelPendingInput()
    if (instance === this) {
      instance = null
      AixnnNativeBridge.setAccessibilityActive(false)
    }
    super.onDestroy()
  }

  fun handleCommand(cmd: JSONObject) {
    mainHandler.post { if (instance === this && AixnnNativeBridge.inputReady()) executeOnMain(cmd) }
  }

  private fun executeOnMain(cmd: JSONObject) {
    val (maxW, maxH) = screenBounds()
    fun clampX(x: Double): Float = x.toFloat().coerceIn(0f, max(1f, maxW - 1f))
    fun clampY(y: Double): Float = y.toFloat().coerceIn(0f, max(1f, maxH - 1f))

    when (cmd.optString("type")) {
      "pointer_move" -> {
        val x = clampX(cmd.optDouble("x", lastX.toDouble()))
        val y = clampY(cmd.optDouble("y", lastY.toDouble()))
        lastX = x
        lastY = y
        if (primaryPressed && dragPoints.size < MAX_DRAG_POINTS) {
          val prev = dragPoints.lastOrNull()
          if (prev == null || hypot((x - prev.first).toDouble(), (y - prev.second).toDouble()) >= 4.0) {
            dragPoints.add(x to y)
          }
        }
      }
      "pointer_button" -> {
        val button = cmd.optString("button", "primary")
        val down = cmd.optBoolean("down", false)
        val x = clampX(cmd.optDouble("x", lastX.toDouble()))
        val y = clampY(cmd.optDouble("y", lastY.toDouble()))
        lastX = x
        lastY = y

        when (button) {
          "primary" -> {
            if (down) {
              primaryPressed = true
              downTimeMs = SystemClock.elapsedRealtime()
              dragPoints.clear()
              dragPoints.add(x to y)
            } else if (primaryPressed) {
              primaryPressed = false
              val elapsedMs = max(1L, SystemClock.elapsedRealtime() - downTimeMs)
              dragPoints.add(x to y)
              val first = dragPoints.first()
              val maxDisplacement = dragPoints.maxOf { pt ->
                hypot((pt.first - first.first).toDouble(), (pt.second - first.second).toDouble())
              }
              if (maxDisplacement < 12.0 || dragPoints.size < 2) {
                val tapDuration = if (elapsedMs >= 400L) 550L else 50L
                dispatchSingleTap(x, y, tapDuration)
              } else {
                dispatchPathGesture(dragPoints, elapsedMs.coerceIn(80L, 600L))
              }
              dragPoints.clear()
            }
          }
          // Desktop secondary click maps naturally to Android system Back; middle click maps to Home.
          "secondary" -> if (down) performGlobalAction(GLOBAL_ACTION_BACK)
          "middle" -> if (down) performGlobalAction(GLOBAL_ACTION_HOME)
        }
      }
      "scroll" -> {
        val x = clampX(cmd.optDouble("x", (maxW / 2f).toDouble()))
        val y = clampY(cmd.optDouble("y", (maxH / 2f).toDouble()))
        val dx = cmd.optInt("dx", 0)
        val dy = cmd.optInt("dy", 0)
        val step = min(maxW, maxH) * 0.25f
        val endX = clampX(x.toDouble() - dx.coerceIn(-120, 120) / 120.0 * step)
        val endY = clampY(y.toDouble() - dy.coerceIn(-120, 120) / 120.0 * step)
        if (hypot((endX - x).toDouble(), (endY - y).toDouble()) >= 4.0) {
          dispatchPathGesture(listOf(x to y, endX to endY), 180L)
        }
      }
      "key" -> handleKeyCommand(cmd.optString("action"), cmd.optString("text", ""))
    }
  }

  private fun handleKeyCommand(action: String, text: String) {
    when (action) {
      "global_back" -> performGlobalAction(GLOBAL_ACTION_BACK)
      "global_home" -> performGlobalAction(GLOBAL_ACTION_HOME)
      "global_recents" -> performGlobalAction(GLOBAL_ACTION_RECENTS)
      "backspace" -> editFocusedText { current ->
        if (current.isEmpty()) current else current.dropLast(1)
      }
      "enter" -> {
        val focus = findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return
        try {
          if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            focus.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.id)
          }
        } finally {
          @Suppress("DEPRECATION")
          focus.recycle()
        }
      }
      "text" -> if (text.isNotEmpty()) {
        editFocusedText { current -> current + text }
      }
    }
  }

  private fun editFocusedText(transform: (String) -> String) {
    val focus = findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return
    try {
      if (!focus.isEditable) return
      // Android returns placeholder text via getText() when isShowingHintText is true; treat as empty.
      val existing = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && focus.isShowingHintText) {
        ""
      } else {
        focus.text?.toString().orEmpty()
      }
      val updated = transform(existing)
      val args = Bundle().apply {
        putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, updated)
      }
      focus.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
    } finally {
      @Suppress("DEPRECATION")
      focus.recycle()
    }
  }

  private fun dispatchSingleTap(x: Float, y: Float, durationMs: Long) {
    val path = Path().apply { moveTo(x, y) }
    val stroke = GestureDescription.StrokeDescription(path, 0L, durationMs)
    dispatchGesture(GestureDescription.Builder().addStroke(stroke).build(), null, null)
  }

  private fun dispatchPathGesture(points: List<Pair<Float, Float>>, durationMs: Long) {
    if (points.isEmpty()) return
    val path = Path().apply {
      moveTo(points.first().first, points.first().second)
      for (i in 1 until points.size) {
        lineTo(points[i].first, points[i].second)
      }
    }
    val stroke = GestureDescription.StrokeDescription(path, 0L, durationMs)
    dispatchGesture(GestureDescription.Builder().addStroke(stroke).build(), null, null)
  }

  private fun screenBounds(): Pair<Float, Float> {
    val wm = getSystemService(Context.WINDOW_SERVICE) as WindowManager
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      val bounds = wm.maximumWindowMetrics.bounds
      bounds.width().toFloat() to bounds.height().toFloat()
    } else {
      val dm = DisplayMetrics()
      @Suppress("DEPRECATION")
      wm.defaultDisplay.getRealMetrics(dm)
      dm.widthPixels.toFloat() to dm.heightPixels.toFloat()
    }
  }

  companion object {
    private const val MAX_DRAG_POINTS = 120

    @Volatile
    var instance: AixnnAccessibilityService? = null
      private set

    fun isActiveForApp(context: Context): Boolean {
      if (instance != null) return true
      val enabled = Settings.Secure.getString(
        context.contentResolver,
        Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
      ) ?: return false
      val target = ComponentName(context, AixnnAccessibilityService::class.java)
      val splitter = TextUtils.SimpleStringSplitter(':')
      splitter.setString(enabled)
      for (entry in splitter) {
        if (ComponentName.unflattenFromString(entry) == target) {
          return true
        }
      }
      return false
    }
  }
}
