package io.github.lkyauto.lynkco.engine

import android.app.KeyguardManager
import android.content.Context
import android.os.PowerManager
import io.github.lkyauto.lynkco.rules.SelectorEngine
import io.github.lkyauto.lynkco.rules.UiNode
import io.github.lkyauto.lynkco.shizuku.AccessibilityBackend
import io.github.lkyauto.lynkco.shizuku.PrivilegedShell
import io.github.lkyauto.lynkco.shizuku.ShellExecResult

data class LockStatus(
    val screenOn: Boolean?,
    val isLocked: Boolean,
    val reason: String
)

open class DeviceController(
    private val shell: PrivilegedShell,
    private val a11y: AccessibilityBackend,
    private val systemLockReader: () -> LockStatus? = { null }
) {
    @Volatile
    var usedGestureFallback: Boolean = false
        private set

    open fun isShizukuAliveAndAuthorized(): Boolean = shell.isShizukuAliveAndAuthorized()

    open suspend fun checkLockStatus(): LockStatus {
        val sys = runCatching { systemLockReader() }.getOrNull()
        if (sys != null && sys.screenOn != null) {
            val locked = sys.isLocked || (sys.screenOn == false)
            val reason = when {
                sys.screenOn == false -> "screen_off"
                locked -> sys.reason.ifBlank { "keyguard_locked" }
                else -> "unlocked"
            }
            return LockStatus(screenOn = sys.screenOn, isLocked = locked, reason = reason)
        }

        val powerOut = shell.exec("dumpsys power | grep -E 'mWakefulness|Display Power'", 5_000L).stdout
        val windowOut = shell.exec("dumpsys window policy | grep -E 'mShowingLockscreen|isStatusBarKeyguard|mDreamingLockscreen|KeyguardServiceDelegate|showing='", 5_000L).stdout
        val trustOut = shell.exec("dumpsys trust | grep -E 'User |deviceLocked='", 5_000L).stdout
        val parsed = parseLockStatusFromDumpsys(powerOut, windowOut, trustOut)

        if (sys != null) {
            val screenOn = parsed.screenOn
            val locked = sys.isLocked || (screenOn == false)
            val reason = when {
                screenOn == false -> "screen_off"
                sys.isLocked -> sys.reason.ifBlank { "keyguard_locked" }
                else -> "unlocked"
            }
            return LockStatus(screenOn = screenOn, isLocked = locked, reason = reason)
        }
        return parsed
    }

    open suspend fun dumpRoots(): List<UiNode> = a11y.dumpRoots()

    open suspend fun captureScreenPng(): ByteArray? = shell.captureScreenPng()

    open suspend fun windowSize(): Pair<Int, Int> {
        val size = shell.getScreenSize()
        return if (size.first > 0 && size.second > 0) size else (1080 to 2400)
    }

    open suspend fun getForegroundComponent(): String {
        val winOut = shell.exec("dumpsys window displays | grep -E 'mCurrentFocus|mFocusedApp'", 5_000L).stdout
        val actOut = shell.exec("dumpsys activity activities | grep -E 'topResumedActivity|mResumedActivity'", 5_000L).stdout
        return parseForegroundComponentFromDumpsys(actOut, winOut)
    }

    open suspend fun getForegroundPackage(roots: List<UiNode>? = null): String {
        val fromXml = roots?.let { SelectorEngine.extractForegroundPackage(it) }.orEmpty()
        if (fromXml.isNotBlank()) return fromXml
        val comp = getForegroundComponent()
        if (comp.contains('/')) {
            return comp.substringBefore('/').trim()
        }
        return comp.trim()
    }

    open suspend fun startApp(packageName: String) {
        val resolved = shell.exec(
            "cmd package resolve-activity --brief -c android.intent.category.LAUNCHER $packageName",
            5_000L
        ).stdout.lines().map { it.trim() }.lastOrNull { it.contains('/') }

        if (!resolved.isNullOrBlank()) {
            val startRes = shell.exec("am start -n $resolved", 8_000L)
            if (startRes.isSuccess) return
        }
        shell.exec("monkey -p $packageName -c android.intent.category.LAUNCHER 1", 8_000L)
    }

    open suspend fun tap(x: Int, y: Int) {
        val res = shell.exec("input tap $x $y", 6_000L)
        if (res.isSuccess) return
        if (isInputInjectionBlocked(res) && a11y.isConnected) {
            usedGestureFallback = true
            val ok = a11y.dispatchTap(x, y)
            if (ok) return
        }
        throw IllegalStateException("点击 ($x,$y) 失败: ${res.combinedOutput.ifBlank { "exit=${res.exitCode}" }}")
    }

    open suspend fun swipe(x1: Int, y1: Int, x2: Int, y2: Int, durationMs: Int = 350) {
        val safeDur = durationMs.coerceIn(80, 2000)
        val res = shell.exec("input swipe $x1 $y1 $x2 $y2 $safeDur", 8_000L)
        if (res.isSuccess) return
        if (isInputInjectionBlocked(res) && a11y.isConnected) {
            usedGestureFallback = true
            val ok = a11y.dispatchSwipe(x1, y1, x2, y2, safeDur.toLong())
            if (ok) return
        }
        throw IllegalStateException("滑动失败: ${res.combinedOutput.ifBlank { "exit=${res.exitCode}" }}")
    }

    open suspend fun pressBack() {
        val res = shell.exec("input keyevent 4", 5_000L)
        if (res.isSuccess) return
        if (isInputInjectionBlocked(res) && a11y.isConnected) {
            usedGestureFallback = true
            if (a11y.performBack()) return
        }
        throw IllegalStateException("返回键注入失败: ${res.combinedOutput.ifBlank { "exit=${res.exitCode}" }}")
    }

    open suspend fun wakeScreen() {
        shell.exec("input keyevent 224", 5_000L)
    }

    open suspend fun sleepScreen() {
        val res = shell.exec("input keyevent 223", 5_000L)
        if (!res.isSuccess || isInputInjectionBlocked(res)) {
            throw IllegalStateException("息屏按键注入失败（当前 ROM 可能限制 shell input）: ${res.combinedOutput}")
        }
    }

    open suspend fun openPinBouncerByEnter() {
        shell.exec("input keyevent 66", 5_000L)
    }

    open suspend fun swipeUpToUnlock() {
        val (w, h) = windowSize()
        // Avoid in-display fingerprint sensor at bottom-center by swiping along left lane x=22%
        val x = (w * 0.22).toInt().coerceAtLeast(40)
        val y1 = (h * 0.82).toInt()
        val y2 = (h * 0.25).toInt()
        swipe(x, y1, x, y2, 320)
    }

    open suspend fun inputPinKeyevents(pin: String, pressEnter: Boolean) {
        require(pin.isNotEmpty() && pin.all { it in '0'..'9' }) { "PIN 必须为纯数字" }
        val keycodes = pin.map { digit -> 7 + (digit - '0') }.toMutableList()
        if (pressEnter) {
            keycodes += 66
        }
        val script = keycodes.joinToString(" && sleep 0.08 && ") { code -> "input keyevent $code" }
        val res = shell.exec(script, 10_000L)
        if (!res.isSuccess) {
            throw IllegalStateException("PIN 按键注入失败（当前 ROM 可能禁止 shell 注入按键）: ${res.combinedOutput}")
        }
    }

    private fun isInputInjectionBlocked(res: ShellExecResult): Boolean {
        val text = res.combinedOutput
        return text.contains("SecurityException", ignoreCase = true) ||
            text.contains("INJECT_EVENTS", ignoreCase = true) ||
            text.contains("Permission Denial", ignoreCase = true)
    }

    companion object {
        private val CURRENT_FOCUS_REGEX = Regex("""mCurrentFocus=Window\{[^\s]+\s+u\d+\s+([^\s/}]+/[^\s}]+)\}""")
        private val FOCUSED_APP_REGEX = Regex("""mFocusedApp=ActivityRecord\{[^\s]+\s+u\d+\s+([^\s/}]+/[^\s}]+)""")
        private val RESUMED_ACTIVITY_REGEX = Regex("""(?:topResumedActivity|mResumedActivity)=ActivityRecord\{[^\s]+\s+u\d+\s+([^\s/}]+/[^\s}]+)""")
        private val TRUST_USER_HEADER_REGEX = Regex("""\b(?:User\b[^\r\n]*?\bid\s*=\s*(\d+)|User\s+(\d+)|user\s*=\s*(\d+))""", RegexOption.IGNORE_CASE)
        private val TRUST_DEVICE_LOCKED_REGEX = Regex("""\bdeviceLocked\s*=\s*([01])\b""", RegexOption.IGNORE_CASE)

        fun createSystemLockReader(context: Context): () -> LockStatus? = {
            val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
            val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
            if (pm != null && km != null) {
                val screenOn = pm.isInteractive
                val locked = km.isKeyguardLocked || km.isDeviceLocked || !screenOn
                val reason = when {
                    !screenOn -> "screen_off"
                    km.isDeviceLocked -> "device_locked"
                    km.isKeyguardLocked -> "keyguard_locked"
                    else -> "unlocked"
                }
                LockStatus(screenOn = screenOn, isLocked = locked, reason = reason)
            } else {
                null
            }
        }

        fun parseLockStatusFromDumpsys(
            powerOut: String,
            windowPolicyOut: String,
            trustOut: String
        ): LockStatus {
            val screenOn: Boolean? = when {
                powerOut.contains("mWakefulness=Awake", ignoreCase = true) -> true
                powerOut.contains("mWakefulness=Asleep", ignoreCase = true) ||
                    powerOut.contains("mWakefulness=Dozing", ignoreCase = true) ||
                    powerOut.contains("state=OFF", ignoreCase = true) -> false
                else -> null
            }
            val keyguardDelegateShowing = isKeyguardServiceDelegateShowing(windowPolicyOut)
            val keyguardShown = windowPolicyOut.contains("mShowingLockscreen=true", ignoreCase = true) ||
                windowPolicyOut.contains("isStatusBarKeyguard=true", ignoreCase = true) ||
                windowPolicyOut.contains("mDreamingLockscreen=true", ignoreCase = true) ||
                keyguardDelegateShowing
            val trustLocked = isPrimaryUserTrustLocked(trustOut)
            val isLocked = (screenOn == false) || keyguardShown || trustLocked
            val reason = when {
                screenOn == false -> "screen_off"
                keyguardShown -> "keyguard_showing"
                trustLocked -> "trust_device_locked"
                else -> "unlocked"
            }
            return LockStatus(screenOn = screenOn, isLocked = isLocked, reason = reason)
        }

        internal fun isPrimaryUserTrustLocked(trustOut: String): Boolean {
            val hasCurrentMarker = trustOut.contains("(current)", ignoreCase = true)
            var seenUserHeader = false
            var inTargetUser = false
            for (rawLine in trustOut.lines()) {
                val line = rawLine.trim()
                if (line.isEmpty()) continue
                val headerMatch = TRUST_USER_HEADER_REGEX.find(line)
                if (headerMatch != null) {
                    seenUserHeader = true
                    val uid = headerMatch.groupValues.drop(1).firstOrNull { it.isNotEmpty() }.orEmpty()
                    inTargetUser = if (hasCurrentMarker) {
                        line.contains("(current)", ignoreCase = true)
                    } else {
                        uid == "0"
                    }
                }
                val lockMatch = TRUST_DEVICE_LOCKED_REGEX.find(line)
                if (lockMatch != null) {
                    val locked = lockMatch.groupValues[1] == "1"
                    if (seenUserHeader) {
                        if (inTargetUser) return locked
                    } else {
                        return locked
                    }
                }
            }
            return false
        }

        private fun isKeyguardServiceDelegateShowing(windowPolicyOut: String): Boolean {
            var remainingDelegateLines = 0
            for (rawLine in windowPolicyOut.lines()) {
                val trimmed = rawLine.trim()
                if (trimmed.contains("KeyguardServiceDelegate", ignoreCase = true)) {
                    if (trimmed.contains("showing=true", ignoreCase = true)) return true
                    remainingDelegateLines = 6
                    continue
                }
                if (remainingDelegateLines > 0) {
                    if (trimmed.startsWith("showing=true", ignoreCase = true)) return true
                    if (trimmed.startsWith("showing=false", ignoreCase = true)) return false
                    remainingDelegateLines--
                }
            }
            return false
        }

        fun parseForegroundComponentFromDumpsys(activitiesOut: String, windowsOut: String): String {
            CURRENT_FOCUS_REGEX.find(windowsOut)?.groupValues?.getOrNull(1)?.let { comp ->
                if (!comp.startsWith("com.android.systemui/")) return comp
            }
            RESUMED_ACTIVITY_REGEX.find(activitiesOut)?.groupValues?.getOrNull(1)?.let { comp ->
                if (!comp.startsWith("com.android.systemui/")) return comp
            }
            FOCUSED_APP_REGEX.find(windowsOut)?.groupValues?.getOrNull(1)?.let { comp ->
                if (!comp.startsWith("com.android.systemui/")) return comp
            }
            return ""
        }
    }
}
