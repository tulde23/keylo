package dev.keylo.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FieldRulesTest {
  @Test
  fun suggestionsMatchAnyFilterText() {
    // Android shows a dataset while its filter matches the text (Matcher.matches on the whole text).
    for (text in listOf("", "a", "localhost:8766", "123456", "two\nlines", "  spaced  ")) {
      assertTrue("filter text \"$text\"", FieldRules.SHOW_ALWAYS.matcher(text).matches())
    }
  }

  private fun otp(hints: List<String> = emptyList(), html: Map<String, String>? = null, words: List<String> = emptyList(), max: Int = 0) =
    FieldRules.isOneTimeCode(hints, html, words, max)

  @Test
  fun codeFieldsAreFoundByWhatThePageOrAppSays() {
    assertTrue(otp(html = mapOf("type" to "text", "autocomplete" to "one-time-code")))
    assertTrue(otp(html = mapOf("autocomplete" to "section-login one-time-code")))
    assertTrue(otp(hints = listOf("smsOTPCode")))
    assertTrue(otp(hints = listOf("smsOTPCode3")), "androidx's per-digit hints")
    assertTrue(otp(hints = listOf("2faAppOTPCode")))
    assertTrue(otp(hints = listOf("otp")))
  }

  @Test
  fun codeFieldsAreGuessedByNameOnlyWithACodesLength() {
    assertTrue(otp(html = mapOf("name" to "otp", "maxlength" to "6")))
    assertTrue(otp(html = mapOf("id" to "totpCode"), max = 6))
    assertTrue(otp(html = mapOf("name" to "mfa_code", "inputmode" to "numeric"), max = 8))
    assertTrue(otp(words = listOf("verification_code_input"), max = 6))
    assertTrue(otp(html = mapOf("placeholder" to "One-time code", "maxlength" to "7")))
    // No length to go on, or too long: not a code.
    assertFalse(otp(html = mapOf("name" to "otp")))
    assertFalse(otp(html = mapOf("name" to "verification_code", "maxlength" to "40")))
  }

  @Test
  fun otherFieldsAreNotCodes() {
    assertFalse(otp(html = mapOf("name" to "username", "maxlength" to "8")))
    assertFalse(otp(html = mapOf("name" to "cvv_code", "maxlength" to "6")), "a card's security code")
    assertFalse(otp(html = mapOf("name" to "zip_code", "maxlength" to "6")))
    assertFalse(otp(html = mapOf("name" to "promo_code", "maxlength" to "8")))
    assertFalse(otp(html = mapOf("name" to "otp", "type" to "password", "maxlength" to "6")))
    assertFalse(otp(html = mapOf("name" to "otp", "autocomplete" to "username", "maxlength" to "6")), "the page said it's a username")
    assertFalse(otp(html = mapOf("name" to "hotpink", "maxlength" to "6")), "words, not substrings")
  }

  @Test
  fun pageAddressesKeepHttp() {
    assertEquals("http://localhost", FieldRules.pageAddress("http", "localhost"))
    assertEquals("http://192.168.1.1", FieldRules.pageAddress("HTTP", "192.168.1.1"))
    assertEquals("example.com", FieldRules.pageAddress("https", "example.com"))
    assertEquals("example.com", FieldRules.pageAddress(null, "example.com"), "unknown: saved as https")
    assertNull(FieldRules.pageAddress("http", null))
  }

  private fun assertTrue(value: Boolean, message: String) = org.junit.Assert.assertTrue(message, value)
  private fun assertFalse(value: Boolean, message: String) = org.junit.Assert.assertFalse(message, value)
  private fun assertEquals(expected: String, actual: String?, message: String) = org.junit.Assert.assertEquals(message, expected, actual)
}
