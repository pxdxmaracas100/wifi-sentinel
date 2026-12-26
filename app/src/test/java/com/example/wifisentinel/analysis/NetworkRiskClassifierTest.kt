package com.example.wifisentinel.analysis

import org.junit.Assert.assertEquals
import org.junit.Test

class NetworkRiskClassifierTest {

    private fun net(caps: String) = WifiNetworkInfo(
        ssid = "Test", bssid = "AA:BB:CC:DD:EE:FF", frequencyMhz = 2437, signalLevelDbm = -50, capabilities = caps
    )

    @Test
    fun `open network is critical`() {
        val result = NetworkRiskClassifier.assess(net("[ESS]"))
        assertEquals(RiskLevel.CRITICO, result.riskLevel)
    }

    @Test
    fun `wep is critical`() {
        val result = NetworkRiskClassifier.assess(net("[WEP][ESS]"))
        assertEquals(RiskLevel.CRITICO, result.riskLevel)
    }

    @Test
    fun `wpa2 psk is medium`() {
        val result = NetworkRiskClassifier.assess(net("[WPA2-PSK-CCMP][ESS]"))
        assertEquals(RiskLevel.MEDIO, result.riskLevel)
    }

    @Test
    fun `wpa3 sae is low`() {
        val result = NetworkRiskClassifier.assess(net("[WPA3-SAE-CCMP][ESS]"))
        assertEquals(RiskLevel.BAJO, result.riskLevel)
    }

    @Test
    fun `wps flag is reported`() {
        val result = NetworkRiskClassifier.assess(net("[WPA2-PSK-CCMP][WPS][ESS]"))
        assertEquals(1, result.findings.count { it.contains("WPS") })
    }
}
