package org.tunaos.tuta.smoke

import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.tunaos.tuta.SearchQuery
import org.tunaos.tuta.TutaClient
import org.tunaos.tuta.TutaErrorCode
import org.tunaos.tuta.TutaException
import org.tunaos.tuta.TutaSession

/**
 * Smoke tests for the built `tuta-sdk-android` AAR on an Android runtime.
 *
 * Proves the AAR packages `libtuta_ffi.so` and JNA cleanly, the native library
 * loads on Android, the uniffi surface matches the Kotlin layer, and
 * `TutaClient` constructs and answers offline checks without credentials or
 * network access.
 */
@RunWith(AndroidJUnit4::class)
class AndroidSmokeTest {
    private val dummySession = TutaSession.fromJson(
        """{"login":"a@tuta.com","user_id":"u","access_token":"AAECAwQFBgcICQoLDA0ODw","encrypted_passphrase_key":[1,2]}""",
    )

    @Test
    fun nativeLibraryLoadsAndMatchesProtocolSurface() {
        assertEquals(
            TutaErrorCode.entries.filter { it != TutaErrorCode.UNKNOWN }.map { it.wire },
            TutaClient.nativeErrorCodes(),
        )
        assertEquals(TutaClient.PROTOCOL_VERSION, TutaClient.nativeProtocolVersion())
    }

    @Test
    fun clientConstructsAndAnswersOfflineChecks() {
        // Exercises Android trust-store setup and tokio runtime creation without I/O.
        TutaClient("tuta-sdk-android-smoke").use { }

        assertEquals("a@tuta.com", dummySession.login)
        assertEquals("u", dummySession.userId)
        assertEquals("TutaSession(login=<redacted>)", dummySession.toString())

        TutaClient.withBaseUrl("tuta-sdk-android-smoke", "http://127.0.0.1:1").use { client ->
            runBlocking {
                assertEquals(
                    """{"error":{"code":"invalid_request"},"version":1}""",
                    client.rawRequest("garbage"),
                )
                assertTrue(client.contactPasswords(dummySession, emptyList()).isEmpty())

                assertFails<TutaException.InvalidRequest>(TutaErrorCode.INVALID_ID) {
                    client.markRead(dummySession, listOf("nope"), true)
                }
                assertFails<TutaException.InvalidRequest>(TutaErrorCode.INVALID_BATCH) {
                    client.move(dummySession, emptyList(), "a/b")
                }
                assertFails<TutaException.Folders>(TutaErrorCode.INVALID_NAME) {
                    client.createFolder(dummySession, "  ")
                }
                assertFails<TutaException.InvalidRequest>(TutaErrorCode.INVALID_REQUEST) {
                    client.search(dummySession, SearchQuery())
                }
            }
        }
    }

    // The client calls are suspend functions, so the block must be a suspend
    // lambda (run via runBlocking here, as in NativeContractTest's fails());
    // a plain () -> Unit does not compile against them.
    private inline fun <reified T : TutaException> assertFails(
        expectedCode: TutaErrorCode,
        noinline block: suspend () -> Unit,
    ) {
        try {
            runBlocking { block() }
            fail("expected ${T::class.java.simpleName}($expectedCode)")
        } catch (error: TutaException) {
            assertTrue(
                "expected ${T::class.java.simpleName}, got ${error::class.java.simpleName}",
                error is T,
            )
            assertEquals(expectedCode, error.code)
            assertEquals(expectedCode.wire, error.message)
        }
    }
}
