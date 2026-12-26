package com.example.wifisentinel.analysis

/** Representación simplificada de una red WiFi detectada, independiente de la API de Android. */
data class WifiNetworkInfo(
    val ssid: String,
    val bssid: String,
    val frequencyMhz: Int,
    val signalLevelDbm: Int,
    val capabilities: String // string crudo de ScanResult.capabilities, p.ej. "[WPA2-PSK-CCMP][ESS]"
)

enum class RiskLevel { CRITICO, ALTO, MEDIO, BAJO }

data class NetworkRiskAssessment(
    val riskLevel: RiskLevel,
    val securityLabel: String,
    val findings: List<String>
)

/**
 * Clasifica el riesgo de una red a partir de sus capacidades anunciadas.
 * Puramente pasivo: solo interpreta lo que la propia red ya difunde
 * públicamente en sus beacons (ningún intento de conexión ni de ataque).
 */
object NetworkRiskClassifier {

    fun assess(network: WifiNetworkInfo): NetworkRiskAssessment {
        val caps = network.capabilities.uppercase()
        val findings = mutableListOf<String>()

        val isOpen = !caps.contains("WPA") && !caps.contains("WEP") && !caps.contains("EAP")
        val isWep = caps.contains("WEP") && !caps.contains("WPA")
        val isWpa1Only = caps.contains("WPA-") && !caps.contains("WPA2") && !caps.contains("WPA3")
        val isTkip = caps.contains("TKIP")
        val isWpa3 = caps.contains("WPA3") || caps.contains("SAE")
        val hasWps = caps.contains("WPS")

        if (hasWps) findings += "WPS habilitado: vector de ataque común por PIN; se recomienda desactivarlo en el router."

        val (level, label) = when {
            isOpen -> RiskLevel.CRITICO to "Abierta (sin cifrado)"
            isWep -> RiskLevel.CRITICO to "WEP (obsoleto, crackeable en minutos)"
            isWpa1Only -> RiskLevel.ALTO to "WPA1"
            isTkip -> RiskLevel.ALTO to "WPA2-TKIP (cifrado débil)"
            isWpa3 -> RiskLevel.BAJO to "WPA3"
            caps.contains("WPA2") -> RiskLevel.MEDIO to "WPA2-PSK (AES)"
            else -> RiskLevel.MEDIO to "Desconocido/mixto"
        }

        if (isOpen) findings += "Cualquier dispositivo cercano puede conectarse y ver el tráfico no cifrado."
        if (isWep) findings += "WEP puede romperse en minutos con herramientas estándar; migrar a WPA2/WPA3 de inmediato."
        if (isWpa1Only || isTkip) findings += "Actualiza la configuración del router a WPA2-AES o WPA3 si está disponible."

        return NetworkRiskAssessment(level, label, findings)
    }
}
