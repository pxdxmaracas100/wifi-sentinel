package com.example.wifisentinel.wifi

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.wifi.WifiManager
import androidx.core.content.ContextCompat
import com.example.wifisentinel.analysis.WifiNetworkInfo

/**
 * Envuelve WifiManager para exponer escaneos como Flow. Solo lee resultados
 * de escaneo ya difundidos por las redes cercanas (pasivo): no envía nada,
 * no intenta conectar, no modifica configuración de ninguna red ajena.
 */
class WifiScanner(private val context: Context) {

    private val wifiManager: WifiManager by lazy {
        context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
    }

    sealed class ScanOutcome {
        data class Success(val networks: List<WifiNetworkInfo>) : ScanOutcome()
        data class Failure(val reason: String) : ScanOutcome()
    }

    @SuppressLint("MissingPermission")
    fun startSingleScan(onResult: (ScanOutcome) -> Unit) {
        val filter = IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION)
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                context.unregisterReceiver(this)
                val success = intent?.getBooleanExtra(WifiManager.EXTRA_RESULTS_UPDATED, false) ?: false
                if (!success) {
                    onResult(ScanOutcome.Failure("El sistema devolvió resultados en caché (throttling de Android)."))
                }
                val results = wifiManager.scanResults.map {
                    WifiNetworkInfo(
                        ssid = it.SSID.ifBlank { "<oculto>" },
                        bssid = it.BSSID,
                        frequencyMhz = it.frequency,
                        signalLevelDbm = it.level,
                        capabilities = it.capabilities
                    )
                }
                onResult(ScanOutcome.Success(results))
            }
        }
        ContextCompat.registerReceiver(
            context, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED
        )

        val started = wifiManager.startScan()
        if (!started) {
            context.unregisterReceiver(receiver)
            onResult(ScanOutcome.Failure("No se pudo iniciar el escaneo (límite de frecuencia de Android)."))
        }
    }
}
