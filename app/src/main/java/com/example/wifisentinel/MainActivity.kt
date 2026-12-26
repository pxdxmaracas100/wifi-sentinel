package com.example.wifisentinel

import android.Manifest
import android.content.pm.PackageManager
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.example.wifisentinel.analysis.*
import com.example.wifisentinel.wifi.WifiScanner

private enum class Screen { GATE, HOME, SCANNER, PASSWORD_CHECK }

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Surface {
                    App()
                }
            }
        }
    }
}

@Composable
private fun App() {
    var screen by remember { mutableStateOf(Screen.GATE) }
    var authorized by remember { mutableStateOf(false) }

    when (screen) {
        Screen.GATE -> AuthorizationGate(
            onAccept = { authorized = true; screen = Screen.HOME }
        )
        Screen.HOME -> HomeScreen(
            onOpenScanner = { screen = Screen.SCANNER },
            onOpenPasswordCheck = { screen = Screen.PASSWORD_CHECK }
        )
        Screen.SCANNER -> ScannerScreen(onBack = { screen = Screen.HOME })
        Screen.PASSWORD_CHECK -> PasswordCheckScreen(onBack = { screen = Screen.HOME })
    }
}

@Composable
private fun AuthorizationGate(onAccept: () -> Unit) {
    var checked by remember { mutableStateOf(false) }
    Column(
        Modifier.fillMaxSize().padding(24.dp),
        verticalArrangement = Arrangement.Center
    ) {
        Text("Uso autorizado únicamente", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(16.dp))
        Text(
            "Esta app es una herramienta de auditoría defensiva. Úsala únicamente en: " +
                "(1) redes WiFi de tu propiedad, o (2) redes para las que tengas autorización " +
                "explícita por escrito del propietario (p. ej. un contrato de pentesting).\n\n" +
                "Analizar o intentar acceder a redes ajenas sin autorización es ilegal en la " +
                "mayoría de países. Esta app no transmite ninguna contraseña introducida: todo " +
                "el análisis ocurre localmente en tu dispositivo."
        )
        Spacer(Modifier.height(24.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(checked = checked, onCheckedChange = { checked = it })
            Text("Confirmo que solo auditaré redes propias o con autorización explícita.")
        }
        Spacer(Modifier.height(16.dp))
        Button(onClick = onAccept, enabled = checked) {
            Text("Continuar")
        }
    }
}

@Composable
private fun HomeScreen(onOpenScanner: () -> Unit, onOpenPasswordCheck: () -> Unit) {
    Column(Modifier.fillMaxSize().padding(24.dp)) {
        Text("WiFi Sentinel", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(8.dp))
        Text("Auditoría defensiva de tu propia red WiFi.", style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(24.dp))

        Card(onClick = onOpenScanner, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("Escanear redes cercanas", fontWeight = FontWeight.Bold)
                Text("Detecta nivel de cifrado y riesgo de las redes visibles.")
            }
        }
        Spacer(Modifier.height(12.dp))
        Card(onClick = onOpenPasswordCheck, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("Verificar fortaleza de mi contraseña", fontWeight = FontWeight.Bold)
                Text("Análisis 100% local. Nunca se envía ni se guarda.")
            }
        }
    }
}

@Composable
private fun ScannerScreen(onBack: () -> Unit) {
    val context = androidx.compose.ui.platform.LocalContext.current
    var networks by remember { mutableStateOf<List<WifiNetworkInfo>>(emptyList()) }
    var status by remember { mutableStateOf("Pulsa \"Escanear\" para empezar.") }
    var hasPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    val permissionLauncher = androidx.activity.compose.rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted -> hasPermission = granted }

    val scanner = remember { WifiScanner(context) }

    Column(Modifier.fillMaxSize().padding(24.dp)) {
        TopBarBack(title = "Escáner de redes", onBack = onBack)
        Spacer(Modifier.height(12.dp))

        if (!hasPermission) {
            Text("Android requiere permiso de ubicación para leer resultados de escaneo WiFi.")
            Spacer(Modifier.height(8.dp))
            Button(onClick = { permissionLauncher.launch(Manifest.permission.ACCESS_FINE_LOCATION) }) {
                Text("Conceder permiso")
            }
        } else {
            Button(onClick = {
                status = "Escaneando..."
                scanner.startSingleScan { outcome ->
                    when (outcome) {
                        is WifiScanner.ScanOutcome.Success -> {
                            networks = outcome.networks
                            status = "Redes encontradas: ${outcome.networks.size}"
                        }
                        is WifiScanner.ScanOutcome.Failure -> {
                            status = outcome.reason
                        }
                    }
                }
            }) {
                Text("Escanear")
            }
            Spacer(Modifier.height(8.dp))
            Text(status, style = MaterialTheme.typography.bodySmall)
            Spacer(Modifier.height(12.dp))

            LazyColumn {
                items(networks) { net ->
                    val assessment = NetworkRiskClassifier.assess(net)
                    NetworkRow(net, assessment)
                    Spacer(Modifier.height(8.dp))
                }
            }
        }
    }
}

@Composable
private fun NetworkRow(net: WifiNetworkInfo, assessment: NetworkRiskAssessment) {
    val color = when (assessment.riskLevel) {
        RiskLevel.CRITICO -> MaterialTheme.colorScheme.error
        RiskLevel.ALTO -> MaterialTheme.colorScheme.error
        RiskLevel.MEDIO -> MaterialTheme.colorScheme.tertiary
        RiskLevel.BAJO -> MaterialTheme.colorScheme.primary
    }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp)) {
            Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                Text(net.ssid, fontWeight = FontWeight.Bold)
                Text(assessment.riskLevel.name, color = color, fontWeight = FontWeight.Bold)
            }
            Text(assessment.securityLabel, style = MaterialTheme.typography.bodySmall)
            Text("Señal: ${net.signalLevelDbm} dBm · ${net.frequencyMhz} MHz", style = MaterialTheme.typography.bodySmall)
            assessment.findings.forEach { f ->
                Text("• $f", style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

@Composable
private fun PasswordCheckScreen(onBack: () -> Unit) {
    var password by remember { mutableStateOf("") }
    var result by remember { mutableStateOf<PasswordAnalyzer.Result?>(null) }

    Column(Modifier.fillMaxSize().padding(24.dp)) {
        TopBarBack(title = "Verificar contraseña", onBack = onBack)
        Spacer(Modifier.height(12.dp))
        Text(
            "Introduce la contraseña de TU red WiFi. No se envía a ningún servidor ni se guarda en disco.",
            style = MaterialTheme.typography.bodySmall
        )
        Spacer(Modifier.height(12.dp))
        OutlinedTextField(
            value = password,
            onValueChange = {
                password = it
                result = if (it.isNotEmpty()) PasswordAnalyzer.analyze(it) else null
            },
            label = { Text("Contraseña WiFi") },
            visualTransformation = PasswordVisualTransformation(),
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(16.dp))

        result?.let { r ->
            val color = when (r.verdict) {
                PasswordAnalyzer.Verdict.CRITICO -> MaterialTheme.colorScheme.error
                PasswordAnalyzer.Verdict.DEBIL -> MaterialTheme.colorScheme.error
                PasswordAnalyzer.Verdict.ACEPTABLE -> MaterialTheme.colorScheme.tertiary
                PasswordAnalyzer.Verdict.FUERTE -> MaterialTheme.colorScheme.primary
            }
            Text(r.verdict.name, color = color, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text("Entropía estimada: ${"%.0f".format(r.entropyBits)} bits")
            Text("Tiempo estimado de crackeo (ataque offline doméstico): ${r.estimatedCrackTime}")
            if (r.reasons.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                Text("Problemas detectados:", fontWeight = FontWeight.Bold)
                r.reasons.forEach { Text("• $it") }
            }
            if (r.suggestions.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                Text("Sugerencias:", fontWeight = FontWeight.Bold)
                r.suggestions.forEach { Text("• $it") }
            }
        }

        Spacer(Modifier.height(24.dp))
        Divider()
        Spacer(Modifier.height(12.dp))
        var suggestion by remember { mutableStateOf<String?>(null) }
        Button(onClick = { suggestion = PasswordAnalyzer.generateSuggestion() }) {
            Text("Generar sugerencia de contraseña fuerte")
        }
        suggestion?.let {
            Spacer(Modifier.height(8.dp))
            Text(it, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
        }
    }
}

@Composable
private fun TopBarBack(title: String, onBack: () -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        TextButton(onClick = onBack) { Text("← Atrás") }
        Spacer(Modifier.width(8.dp))
        Text(title, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
    }
}
