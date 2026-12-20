package io.github.lkyauto.lynkco.shizuku

import io.github.lkyauto.lynkco.engine.DeviceController
import io.github.lkyauto.lynkco.rules.UiNode
import io.github.lkyauto.lynkco.state.EncryptedConfigStore
import io.github.lkyauto.lynkco.state.SecretCipher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class AccessibilityGuardAndDeviceTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val passThroughCipher = object : SecretCipher {
        override fun encrypt(plain: String): String = plain
        override fun decrypt(cipherText: String): String = cipherText
    }

    private class FakeShell(
        initialEnabledServices: String = "",
        initialA11yEnabled: String = "0",
        var blockInputWithSecurityException: Boolean = false,
        var failSettingsGet: Boolean = false,
        var failSettingsPut: Boolean = false
    ) : PrivilegedShell {
        val executedCommands = mutableListOf<String>()
        var enabledServices: String = initialEnabledServices
        var a11yEnabled: String = initialA11yEnabled
        var onServicesChanged: ((String) -> Unit)? = null
        var dumpsysPower: String = "mWakefulness=Awake"
        var dumpsysWindowPolicy: String = "mShowingLockscreen=false"
        var dumpsysTrust: String = "deviceLocked=0"
        var dumpsysActivities: String = ""
        var dumpsysWindows: String = ""
        var screenSize: Pair<Int, Int> = 1080 to 2400

        override suspend fun exec(cmd: String, timeoutMs: Long): ShellExecResult {
            executedCommands += cmd
            return when {
                cmd.startsWith("settings get secure enabled_accessibility_services") ->
                    if (failSettingsGet) ShellExecResult(1, "", "binder timeout") else ShellExecResult(0, enabledServices, "")
                cmd.startsWith("settings get secure accessibility_enabled") ->
                    if (failSettingsGet) ShellExecResult(1, "", "binder timeout") else ShellExecResult(0, a11yEnabled, "")
                cmd.startsWith("settings put secure enabled_accessibility_services ") -> {
                    if (failSettingsPut) return ShellExecResult(1, "", "write failed")
                    val value = cmd.removePrefix("settings put secure enabled_accessibility_services ")
                        .trim().removeSurrounding("'").removeSurrounding("\"")
                    enabledServices = value
                    onServicesChanged?.invoke(value)
                    ShellExecResult(0, "", "")
                }
                cmd.startsWith("settings put secure accessibility_enabled ") -> {
                    if (failSettingsPut) return ShellExecResult(1, "", "write failed")
                    a11yEnabled = cmd.removePrefix("settings put secure accessibility_enabled ").trim()
                    ShellExecResult(0, "", "")
                }
                cmd.startsWith("settings delete secure enabled_accessibility_services") -> {
                    if (failSettingsPut) return ShellExecResult(1, "", "delete failed")
                    enabledServices = ""
                    onServicesChanged?.invoke("")
                    ShellExecResult(0, "", "")
                }
                cmd.startsWith("cmd appops set ") -> ShellExecResult(0, "", "")
                cmd.startsWith("input ") && blockInputWithSecurityException ->
                    ShellExecResult(1, "", "java.lang.SecurityException: Injecting input events requires INJECT_EVENTS")
                cmd.startsWith("input ") -> ShellExecResult(0, "", "")
                cmd.startsWith("dumpsys power") -> ShellExecResult(0, dumpsysPower, "")
                cmd.startsWith("dumpsys window policy") -> ShellExecResult(0, dumpsysWindowPolicy, "")
                cmd.startsWith("dumpsys trust") -> ShellExecResult(0, dumpsysTrust, "")
                cmd.startsWith("dumpsys activity activities") -> ShellExecResult(0, dumpsysActivities, "")
                cmd.startsWith("dumpsys window displays") -> ShellExecResult(0, dumpsysWindows, "")
                else -> ShellExecResult(0, "", "")
            }
        }

        override suspend fun captureScreenPng(): ByteArray? = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47)
        override suspend fun getScreenSize(): Pair<Int, Int> = screenSize
        override fun isShizukuAliveAndAuthorized(): Boolean = true
    }

    private class FakeA11y(override var isConnected: Boolean = false) : AccessibilityBackend {
        val tappedPoints = mutableListOf<Pair<Int, Int>>()
        val swipedPaths = mutableListOf<List<Int>>()
        var backCount = 0
        var roots: List<UiNode> = emptyList()

        override fun dumpRoots(): List<UiNode> = roots
        override suspend fun dispatchTap(x: Int, y: Int): Boolean {
            tappedPoints += x to y
            return true
        }

        override suspend fun dispatchSwipe(x1: Int, y1: Int, x2: Int, y2: Int, durationMs: Long): Boolean {
            swipedPaths += listOf(x1, y1, x2, y2)
            return true
        }

        override fun performBack(): Boolean {
            backCount++
            return true
        }
    }

    @Test
    fun acquirePreservesExistingServicesAndReleaseRemovesOnlyOurs() = runTest {
        val ourComponent = "io.github.lkyauto.lynkco/io.github.lkyauto.lynkco.a11y.LynkCoAccessibilityService"
        val talkback = "com.google.android.marvin.talkback/com.google.android.marvin.talkback.TalkBackService"
        val shell = FakeShell(initialEnabledServices = talkback, initialA11yEnabled = "1")
        val a11y = FakeA11y(isConnected = false)
        shell.onServicesChanged = { services ->
            a11y.isConnected = services.contains(ourComponent)
        }
        val cfgStore = EncryptedConfigStore(File(tempFolder.root, "cfg.json"), passThroughCipher)
        val guard = AccessibilityGuard(shell, a11y, cfgStore, ourComponent, delayFn = {})

        val session = guard.acquire()
        assertTrue(session.ownedByRun)
        assertTrue(shell.enabledServices.contains(talkback))
        assertTrue(shell.enabledServices.contains(ourComponent))
        assertTrue(cfgStore.load().pendingA11yCleanup)

        guard.release(session)
        assertEquals(talkback, shell.enabledServices)
        assertEquals("1", shell.a11yEnabled)
        assertFalse(cfgStore.load().pendingA11yCleanup)
    }

    @Test
    fun acquireDoesNotDisableUserManuallyEnabledServiceOnRelease() = runTest {
        val ourComponent = "io.github.lkyauto.lynkco/io.github.lkyauto.lynkco.a11y.LynkCoAccessibilityService"
        val shell = FakeShell(initialEnabledServices = ourComponent, initialA11yEnabled = "1")
        val a11y = FakeA11y(isConnected = true)
        val cfgStore = EncryptedConfigStore(File(tempFolder.root, "cfg.json"), passThroughCipher)
        val guard = AccessibilityGuard(shell, a11y, cfgStore, ourComponent, delayFn = {})

        val session = guard.acquire()
        assertFalse(session.ownedByRun)
        guard.release(session)

        assertTrue(
            "Should never call settings put when user manually enabled accessibility",
            shell.executedCommands.none { it.startsWith("settings put") || it.startsWith("settings delete") }
        )
        assertEquals(ourComponent, shell.enabledServices)
    }

    @Test
    fun recoverPendingCleanupRestoresAfterSimulatedCrash() = runTest {
        val ourComponent = "io.github.lkyauto.lynkco/io.github.lkyauto.lynkco.a11y.LynkCoAccessibilityService"
        val otherSvc = "com.example.helper/.HelperService"
        val shell = FakeShell(
            initialEnabledServices = "$otherSvc:$ourComponent",
            initialA11yEnabled = "1"
        )
        val a11y = FakeA11y(isConnected = true)
        val cfgStore = EncryptedConfigStore(File(tempFolder.root, "cfg.json"), passThroughCipher)
        cfgStore.update { it.copy(pendingA11yCleanup = true, a11yWasEnabledBeforeRun = true) }

        val guard = AccessibilityGuard(shell, a11y, cfgStore, ourComponent, delayFn = {})
        guard.recoverPendingCleanupIfNeeded()

        assertEquals(otherSvc, shell.enabledServices)
        assertEquals("1", shell.a11yEnabled)
        assertFalse(cfgStore.load().pendingA11yCleanup)
    }

    @Test
    fun deviceControllerFallsBackToAccessibilityGestureOnOemSecurityException() = runTest {
        val shell = FakeShell(blockInputWithSecurityException = true)
        val a11y = FakeA11y(isConnected = true)
        val device = DeviceController(shell, a11y)

        device.tap(540, 1200)
        device.swipe(540, 1800, 540, 600, 300)
        device.pressBack()

        assertTrue(device.usedGestureFallback)
        assertEquals(listOf(540 to 1200), a11y.tappedPoints)
        assertEquals(listOf(listOf(540, 1800, 540, 600)), a11y.swipedPaths)
        assertEquals(1, a11y.backCount)
    }

    @Test
    fun parseLockStatusAndForegroundPackageFromDumpsys() = runTest {
        val shell = FakeShell().apply {
            dumpsysPower = "  mWakefulness=Asleep\n  mWakefulnessRaw=Asleep"
            dumpsysWindowPolicy = "  mShowingLockscreen=true\n  mDreamingLockscreen=false"
            dumpsysTrust = "  user=0 deviceLocked=1"
            dumpsysWindows = "  mCurrentFocus=Window{a1b2c3 u0 com.tencent.mm/com.tencent.mm.ui.transmit.SelectConversationUI}"
        }
        val a11y = FakeA11y(isConnected = true).apply {
            roots = emptyList() // WeChat exposes zero accessibility nodes
        }
        val device = DeviceController(shell, a11y)

        val lock = device.checkLockStatus()
        assertEquals(false, lock.screenOn)
        assertTrue(lock.isLocked)

        assertEquals("com.tencent.mm", device.getForegroundPackage(emptyList()))
        assertEquals(
            "com.tencent.mm/com.tencent.mm.ui.transmit.SelectConversationUI",
            device.getForegroundComponent()
        )
    }

    @Test
    fun acquireAndRestoreDoNotWipeExistingServicesOnSettingsFailure() = runTest {
        val ourComponent = "io.github.lkyauto.lynkco/io.github.lkyauto.lynkco.a11y.LynkCoAccessibilityService"
        val talkback = "com.google.android.marvin.talkback/.TalkBackService"
        val shell = FakeShell(initialEnabledServices = talkback, initialA11yEnabled = "1", failSettingsGet = true)
        val a11y = FakeA11y(isConnected = false)
        val cfgStore = EncryptedConfigStore(File(tempFolder.root, "cfg_fail.json"), passThroughCipher)
        val guard = AccessibilityGuard(shell, a11y, cfgStore, ourComponent, delayFn = {})

        val acquireThrew = runCatching { guard.acquire() }.isFailure
        assertTrue("acquire must fail when settings get fails", acquireThrew)
        assertEquals("Existing services must never be wiped", talkback, shell.enabledServices)

        // Failed restore must keep pendingA11yCleanup = true for crash recovery
        cfgStore.update { it.copy(pendingA11yCleanup = true, a11yWasEnabledBeforeRun = true) }
        shell.failSettingsGet = false
        shell.failSettingsPut = true
        shell.enabledServices = "$talkback:$ourComponent"
        runCatching { guard.recoverPendingCleanupIfNeeded() }
        assertTrue("pendingA11yCleanup must stay true when restore write fails", cfgStore.load().pendingA11yCleanup)
    }

    @Test
    fun parseLockStatusIgnoresUnrelatedShowingTrueLines() = runTest {
        val shell = FakeShell().apply {
            dumpsysPower = "  mWakefulness=Awake"
            dumpsysWindowPolicy = """
                mShowingLockscreen=false
                StatusBar showing=true
                NavigationBar showing=true
                KeyguardServiceDelegate
                  showing=false
            """.trimIndent()
            dumpsysTrust = "  deviceLocked=0"
        }
        val device = DeviceController(shell, FakeA11y())
        val status = device.checkLockStatus()
        assertFalse("Unrelated StatusBar showing=true must NOT mark unlocked phone as locked", status.isLocked)

        // KeyguardServiceDelegate showing=true MUST still detect locked state
        val kgLocked = DeviceController.parseLockStatusFromDumpsys(
            powerOut = "mWakefulness=Awake",
            windowPolicyOut = "KeyguardServiceDelegate\n  showing=true\n  inputRestricted=true",
            trustOut = "deviceLocked=0"
        )
        assertTrue("KeyguardServiceDelegate showing=true must mark locked", kgLocked.isLocked)
    }

    @Test
    fun checkLockStatusTrustsSystemApiOverStaleDumpsysTrustAndSkipsShellCalls() = runTest {
        val shell = FakeShell().apply {
            dumpsysTrust = "User \"Owner\" (id=0): (current)\n  deviceLocked=1"
        }
        val device = DeviceController(shell, FakeA11y()) {
            io.github.lkyauto.lynkco.engine.LockStatus(screenOn = true, isLocked = false, reason = "unlocked")
        }

        val status = device.checkLockStatus()
        assertEquals(true, status.screenOn)
        assertFalse(status.isLocked)
        assertEquals("unlocked", status.reason)
        assertTrue("System API short-circuit must skip dumpsys shell calls", shell.executedCommands.isEmpty())
    }

    @Test
    fun parseLockStatusFromDumpsysIgnoresSecondaryUserAndTrailingDeviceLocked() {
        val dualAppStatus = DeviceController.parseLockStatusFromDumpsys(
            powerOut = "mWakefulness=Awake",
            windowPolicyOut = "mShowingLockscreen=false",
            trustOut = """
                User "Owner" (id=0, flags=0x13): (current)
                  trusted=0, deviceLocked=0
                User "DualApp" (id=999, flags=0x0):
                  trusted=0, deviceLocked=1
            """.trimIndent()
        )
        assertFalse(dualAppStatus.isLocked)

        val primaryLockedStatus = DeviceController.parseLockStatusFromDumpsys(
            powerOut = "mWakefulness=Awake",
            windowPolicyOut = "mShowingLockscreen=false",
            trustOut = """
                User "Owner" (id=0): (current)
                  deviceLocked=1
            """.trimIndent()
        )
        assertTrue(primaryLockedStatus.isLocked)
        assertEquals("trust_device_locked", primaryLockedStatus.reason)

        val trailingLogStatus = DeviceController.parseLockStatusFromDumpsys(
            powerOut = "mWakefulness=Awake",
            windowPolicyOut = "mShowingLockscreen=false",
            trustOut = "deviceLocked=0\ndeviceLocked=1"
        )
        assertFalse(trailingLogStatus.isLocked)
    }

    @Test
    fun sleepScreenThrowsWhenShellBlocksInputKeyevent() = runTest {
        val shell = FakeShell(blockInputWithSecurityException = true)
        val device = DeviceController(shell, FakeA11y())
        val failed = runCatching { device.sleepScreen() }.isFailure
        assertTrue("sleepScreen must throw when input keyevent 223 fails", failed)
    }
}
