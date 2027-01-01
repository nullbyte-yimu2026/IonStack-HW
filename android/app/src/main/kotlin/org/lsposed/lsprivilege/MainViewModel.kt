package org.lsposed.lsprivilege

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import org.lsposed.lsprivilege.orchestration.OrchestrationRunner
import java.io.File

class MainViewModel(app: Application) : AndroidViewModel(app) {

    data class UiState(
        val kernel: String = System.getProperty("os.version").orEmpty(),
        val kernelSupported: Boolean = kernel.startsWith(DeviceProfile.KERNEL_PREFIX),
        val running: Boolean = false,
        val exitCode: Int? = null,
        val steps: Map<String, String> = emptyMap(),
        val logLines: List<String> = emptyList(),
        /** Import dir for ko/libksud.so; null until resolved. */
        val importDir: String? = null,
        val managerPackage: String = DeviceProfile.DEFAULT_MANAGER_PACKAGE,
        val assetStatus: String = "",
    )

    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state

    private var runner: OrchestrationRunner? = null

    init {
        refreshAssetStatus()
    }

    /** Default import dir: the app's own external files (no storage permission
     *  needed; `adb push ... /sdcard/Android/data/org.lsposed.lsprivilege/files/IonRoot/`). */
    fun defaultImportDir(): File =
        getApplication<Application>().getExternalFilesDir("IonRoot")
            ?: File(getApplication<Application>().filesDir, "IonRoot")

    fun refreshAssetStatus() {
        val dir = defaultImportDir()
        val ko = File(dir, DeviceProfile.ART_MODULE).isFile
        val ksud = File(dir, DeviceProfile.ART_KSUD).isFile
        val status = buildString {
            append(if (ko) "ko ✓" else "ko ✗")
            append("  ")
            append(if (ksud) "ksud ✓" else "ksud ✗")
        }
        _state.value = _state.value.copy(
            importDir = dir.absolutePath,
            assetStatus = status,
        )
    }

    fun setManagerPackage(pkg: String) {
        _state.value = _state.value.copy(managerPackage = pkg)
    }

    fun run() {
        if (_state.value.running) return
        val importDir = _state.value.importDir ?: return
        val managerPackage = _state.value.managerPackage

        _state.value = _state.value.copy(
            running = true,
            exitCode = null,
            steps = emptyMap(),
            logLines = emptyList(),
        )

        viewModelScope.launch(Dispatchers.IO) {
            val r = OrchestrationRunner(
                context = getApplication(),
                log = { line ->
                    _state.value = _state.value.let { s ->
                        s.copy(logLines = s.logLines + line)
                    }
                },
                onStep = { step, status ->
                    _state.value = _state.value.let { s ->
                        s.copy(steps = s.steps + (step to status))
                    }
                },
            )
            runner = r
            val rc = r.run(importDir, managerPackage)
            runner = null
            _state.value = _state.value.copy(running = false, exitCode = rc)
            refreshAssetStatus()
        }
    }

    fun cancel() {
        runner?.cancel()
    }

    override fun onCleared() {
        runner?.cancel()
        super.onCleared()
    }
}
