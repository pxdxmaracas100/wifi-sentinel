package com.example.wifisentinel.analysis

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PasswordAnalyzerTest {

    @Test
    fun `common password is marked critical`() {
        val result = PasswordAnalyzer.analyze("password1")
        assertEquals(PasswordAnalyzer.Verdict.CRITICO, result.verdict)
    }

    @Test
    fun `short password is marked critical`() {
        val result = PasswordAnalyzer.analyze("Ab1!")
        assertEquals(PasswordAnalyzer.Verdict.CRITICO, result.verdict)
    }

    @Test
    fun `sequential digits reduce effective entropy`() {
        val result = PasswordAnalyzer.analyze("x1234567y")
        assertTrue(result.reasons.any { it.contains("secuencia") })
    }

    @Test
    fun `long random-looking password is strong`() {
        val result = PasswordAnalyzer.analyze("Tr0mb0n-Nub3_Cedr0#92")
        assertEquals(PasswordAnalyzer.Verdict.FUERTE, result.verdict)
    }

    @Test
    fun `generated suggestion meets minimum length`() {
        val suggestion = PasswordAnalyzer.generateSuggestion()
        assertTrue(suggestion.length >= 15)
    }
}
