package org.lsposed.lsprivilege

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

class MainActivity : ComponentActivity() {

    private val viewModel: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Screen(viewModel)
            }
        }
    }
}

@Composable
private fun Screen(vm: MainViewModel) {
    val state by vm.state.collectAsState()
    val listState = rememberLazyListState()

    LaunchedEffect(state.logLines.size) {
        if (state.logLines.isNotEmpty()) {
            listState.animateScrollToItem(state.logLines.lastIndex)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .padding(12.dp),
    ) {
        StatusCard(state)
        Spacer(Modifier.height(8.dp))
        RunButton(vm, state)
        Spacer(Modifier.height(8.dp))
        StepPanel(state)
        Spacer(Modifier.height(8.dp))
        Text(
            "Log",
            style = MaterialTheme.typography.titleSmall,
            color = MaterialTheme.colorScheme.onBackground,
        )
        Spacer(Modifier.height(4.dp))
        LazyColumn(
            state = listState,
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .background(
                    MaterialTheme.colorScheme.surfaceVariant,
                    RoundedCornerShape(8.dp),
                )
                .padding(6.dp),
        ) {
            items(state.logLines) { line ->
                Text(
                    line,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    color = when {
                        line.contains("[+]") -> Color(0xFF2E7D32)
                        line.contains("[-]") || line.contains("[!]") -> Color(0xFFC62828)
                        line.startsWith("<o>") -> Color(0xFF1565C0)
                        else -> MaterialTheme.colorScheme.onSurfaceVariant
                    },
                )
            }
        }
    }
}

@Composable
private fun StatusCard(state: MainViewModel.UiState) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp)) {
            Text("IonStack · NOH-AN01-192", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(4.dp))
            Text(
                "kernel: ${state.kernel}" + if (state.kernelSupported) "  ✓" else "  ✗ (unsupported)",
                style = MaterialTheme.typography.bodySmall,
            )
            Text("imports: ${state.assetStatus}", style = MaterialTheme.typography.bodySmall)
            Text("dir: ${state.importDir ?: "-"}", style = MaterialTheme.typography.bodySmall)
            state.exitCode?.let { rc ->
                Text(
                    if (rc == 0) "RESULT: OK — root delivered" else "RESULT: FAILED (code $rc)",
                    style = MaterialTheme.typography.bodySmall,
                    color = if (rc == 0) Color(0xFF2E7D32) else Color(0xFFC62828),
                )
            }
        }
    }
}

@Composable
private fun RunButton(vm: MainViewModel, state: MainViewModel.UiState) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Button(
            onClick = { if (state.running) vm.cancel() else vm.run() },
            enabled = state.kernelSupported,
            colors = if (state.running) {
                ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
            } else {
                ButtonDefaults.buttonColors()
            },
        ) {
            Text(if (state.running) "Cancel" else "Run")
        }
        OutlinedButton(onClick = { vm.refreshAssetStatus() }) {
            Text("Refresh imports")
        }
    }
}

@Composable
private fun StepPanel(state: MainViewModel.UiState) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(10.dp)) {
            Steps.ORDER.forEach { id ->
                val status = state.steps[id]
                val (label, color) = when (status) {
                    "run" -> "▶ running" to Color(0xFF1565C0)
                    "pass" -> "✓ pass" to Color(0xFF2E7D32)
                    "fail" -> "✗ fail" to Color(0xFFC62828)
                    "skip" -> "- skip" to Color(0xFF9E9E9E)
                    else -> "· pending" to Color(0xFF9E9E9E)
                }
                Row(Modifier.fillMaxWidth().padding(vertical = 1.dp)) {
                    Text(
                        id.padEnd(8),
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        label,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        color = color,
                    )
                }
            }
        }
    }
}
