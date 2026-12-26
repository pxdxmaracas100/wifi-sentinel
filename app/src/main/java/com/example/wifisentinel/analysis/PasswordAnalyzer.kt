package com.example.wifisentinel.analysis

import kotlin.math.log2
import kotlin.math.pow

/**
 * Analizador de fortaleza de contraseñas WiFi.
 *
 * Todo el cálculo ocurre en el dispositivo: la contraseña introducida por el
 * usuario NUNCA se transmite por red ni se persiste en disco. Esta clase no
 * tiene ninguna dependencia de red ni de almacenamiento.
 */
object PasswordAnalyzer {

    enum class Verdict { CRITICO, DEBIL, ACEPTABLE, FUERTE }

    data class Result(
        val verdict: Verdict,
        val entropyBits: Double,
        val estimatedCrackTime: String,
        val reasons: List<String>,
        val suggestions: List<String>
    )

    // Tasa de intentos/seg asumida para un ataque offline contra un handshake
    // WPA2-PSK capturado, usando una GPU doméstica de gama media (orden de
    // magnitud conservador, no un valor exacto de ningún hardware concreto).
    private const val ASSUMED_GUESSES_PER_SECOND = 50_000.0

    /**
     * Lista reducida de contraseñas/patrones extremadamente comunes en redes
     * domésticas. En producción esto se cargaría desde un recurso embebido
     * (p.ej. top 10k de listas públicas de contraseñas filtradas) en vez de
     * una lista hardcodeada; aquí se deja un subconjunto representativo.
     */
    private val COMMON_PASSWORDS = setOf(
        "12345678", "123456789", "password", "qwertyui", "11111111",
        "00000000", "87654321", "abcdefgh", "iloveyou", "admin123",
        "password1", "qwerty123", "1q2w3e4r", "wifi12345"
    )

    fun analyze(password: String): Result {
        val reasons = mutableListOf<String>()
        val suggestions = mutableListOf<String>()

        if (password.length < 8) {
            reasons += "WPA2/WPA3 exige mínimo 8 caracteres; estás muy cerca o por debajo del mínimo técnico."
        }

        val lower = password.lowercase()
        val isCommon = lower in COMMON_PASSWORDS
        if (isCommon) {
            reasons += "Esta contraseña está en listas públicas de contraseñas filtradas/comunes."
            suggestions += "Nunca uses contraseñas de listas conocidas, aunque parezcan complejas."
        }

        val hasLower = password.any { it.isLowerCase() }
        val hasUpper = password.any { it.isUpperCase() }
        val hasDigit = password.any { it.isDigit() }
        val hasSymbol = password.any { !it.isLetterOrDigit() }

        val poolSize = listOf(
            hasLower to 26,
            hasUpper to 26,
            hasDigit to 10,
            hasSymbol to 32
        ).filter { it.first }.sumOf { it.second }.coerceAtLeast(1)

        val entropyBits = if (password.isEmpty()) 0.0 else password.length * log2(poolSize.toDouble())

        if (password.length < 15) {
            suggestions += "Aumenta la longitud a 15-16+ caracteres; la longitud pesa más que la complejidad forzada."
        }
        if (!hasSymbol) suggestions += "Añade algún símbolo (!, -, _, #...)."
        if (!hasUpper || !hasLower) suggestions += "Mezcla mayúsculas y minúsculas."

        // Detección simple de patrones secuenciales o repetidos
        val hasSequential = containsSequential(lower)
        if (hasSequential) {
            reasons += "Contiene una secuencia predecible (ej. '1234', 'abcd')."
            suggestions += "Evita secuencias de teclado o numéricas."
        }
        val hasRepeats = Regex("(.)\\1{3,}").containsMatchIn(password)
        if (hasRepeats) {
            reasons += "Contiene un carácter repetido muchas veces seguidas."
        }

        val effectiveEntropy = when {
            isCommon -> 0.0
            hasSequential || hasRepeats -> entropyBits * 0.4
            else -> entropyBits
        }

        val secondsToCrack = 2.0.pow(effectiveEntropy) / ASSUMED_GUESSES_PER_SECOND
        val crackTimeText = formatDuration(secondsToCrack)

        val verdict = when {
            isCommon || password.length < 8 -> Verdict.CRITICO
            effectiveEntropy < 40 -> Verdict.DEBIL
            effectiveEntropy < 70 -> Verdict.ACEPTABLE
            else -> Verdict.FUERTE
        }

        if (suggestions.isEmpty() && verdict == Verdict.FUERTE) {
            suggestions += "Buena longitud y variedad. Mantenla en un gestor de contraseñas y no la reutilices en otros servicios."
        }

        return Result(
            verdict = verdict,
            entropyBits = effectiveEntropy,
            estimatedCrackTime = crackTimeText,
            reasons = reasons,
            suggestions = suggestions
        )
    }

    private fun containsSequential(s: String): Boolean {
        val sequences = listOf("0123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm")
        for (seq in sequences) {
            for (i in 0..seq.length - 4) {
                val chunk = seq.substring(i, i + 4)
                if (s.contains(chunk) || s.contains(chunk.reversed())) return true
            }
        }
        return false
    }

    private fun formatDuration(seconds: Double): String {
        if (seconds.isNaN() || seconds <= 1.0) return "instantáneo"
        val minute = 60.0
        val hour = 3600.0
        val day = hour * 24
        val year = day * 365.25
        val century = year * 100

        return when {
            seconds < minute -> "${seconds.toInt()} segundos"
            seconds < hour -> "${(seconds / minute).toInt()} minutos"
            seconds < day -> "${(seconds / hour).toInt()} horas"
            seconds < year -> "${(seconds / day).toInt()} días"
            seconds < century -> "${"%.1f".format(seconds / year)} años"
            else -> "más de un siglo"
        }
    }

    /** Genera una sugerencia de passphrase fuerte, de forma local. */
    fun generateSuggestion(): String {
        val words = listOf(
            "lampara", "rio", "tigre", "montaña", "cobre", "nube", "brasa",
            "sendero", "faro", "cedro", "trueno", "jade", "ceniza", "roble"
        )
        val chosen = words.shuffled().take(4)
        val symbol = listOf("!", "-", "_", "#", "%").random()
        val number = (10..99).random()
        return chosen.joinToString("-") + symbol + number
    }
}
