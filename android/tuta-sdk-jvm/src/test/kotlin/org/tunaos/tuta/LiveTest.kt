package org.tunaos.tuta

import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assume.assumeTrue
import org.junit.Ignore
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * One sign-in against Tuta's servers through the Kotlin layer, gated on
 * `TUTA_LIVE=1` with a test account's `TUTA_LIVE_EMAIL`,
 * `TUTA_LIVE_PASSWORD` and, when it has a second factor, `TUTA_LIVE_TOTP`
 * (a fresh code: each is good for one sign-in). When `TUTA_LIVE_TOTP` is
 * set, it first starts a sign-in without a code and cancels the pending
 * second-factor session (`cancelSignIn`), then signs in with the code,
 * syncs the Inbox, reads the newest mail and exports its MIME (`getMime`),
 * runs a bounded search (`search`), lists labels, waits for `Ready` on
 * `watch`, and revokes its session. It changes nothing on the account and
 * never prints account data.
 *
 * Ignored by default, so no build ever signs in by accident: remove the
 * `@Ignore` locally, export the variables and run
 * `./gradlew --no-daemon --no-configuration-cache :tuta-sdk-jvm:test --tests '*LiveTest*'`.
 */
class LiveTest {
    @Ignore("live: signs in to a real Tuta account; see the class comment")
    @Test
    fun signInSyncReadWatchAndRevoke() {
        assumeTrue("set TUTA_LIVE=1 to run", System.getenv("TUTA_LIVE") == "1")
        val email = System.getenv("TUTA_LIVE_EMAIL") ?: error("TUTA_LIVE_EMAIL")
        val password = System.getenv("TUTA_LIVE_PASSWORD") ?: error("TUTA_LIVE_PASSWORD")
        val totp = System.getenv("TUTA_LIVE_TOTP")?.takeIf { it.isNotBlank() }
        TutaClient("tuta-sdk-jvm-live").use { client ->
            runBlocking {
                if (totp != null) {
                    val waiting = assertFailsWith<TutaException> { client.login(email, password, null) }
                    assertEquals(TutaErrorCode.SECOND_FACTOR_REQUIRED, waiting.code)
                    val pending = assertNotNull(waiting.pendingSession, "pendingSession")
                    client.cancelSignIn(pending)
                }

                val session = client.login(email, password, totp)
                try {
                    assertEquals(email.lowercase(), session.login.lowercase())
                    // A saved session restores to the same one.
                    val restored = TutaSession.fromJson(session.json)

                    val page = client.sync(restored, limit = 10)
                    val inbox = page.folders.single { it.role == FolderRole.INBOX }
                    assertEquals(inbox.id, page.folder)
                    assertTrue(page.messages.size <= 10)
                    assertTrue(page.allIds != null, "the first page lists every id")
                    for (role in listOf(FolderRole.SENT, FolderRole.TRASH, FolderRole.JUNK, FolderRole.DRAFTS)) {
                        assertTrue(page.folders.any { it.role == role }, "a $role folder")
                    }

                    val newest = page.messages.firstOrNull()
                    if (newest != null) {
                        val message = client.message(restored, newest.header.id)
                        assertEquals(newest.header.id, message.header.id)
                        assertEquals(newest.header.subject, message.header.subject)

                        val mime = client.getMime(restored, newest.header.id)
                        assertTrue(mime.isNotEmpty(), "MIME export is not empty")
                        val mimeText = String(mime, Charsets.ISO_8859_1)
                        assertTrue("\r\n\r\n" in mimeText || "\n\n" in mimeText, "MIME export has a header separator")
                    }

                    val subject = newest?.header?.subject
                        ?.trim()
                        ?.takeIf { it.isNotEmpty() }
                        ?.let { text ->
                            if (text.codePointCount(0, text.length) > 256) {
                                text.substring(0, text.offsetByCodePoints(0, 256))
                            } else {
                                text
                            }
                        }
                    val query = subject?.let { SearchQuery(subject = it) } ?: SearchQuery(afterMs = 0L)
                    val searchPage: SearchPage = client.search(restored, query, folder = inbox.id, limit = 5)
                    assertTrue(searchPage.messages.size <= 5, "search returns at most 5 matches")

                    assertEquals(page.labels, client.listLabels(restored))

                    val ready = withTimeout(60_000) { client.watch(restored).first() }
                    assertEquals(TutaWatchEvent.Ready, ready)
                } finally {
                    client.revoke(session)
                }
                val revoked = runCatching { client.sync(session, limit = 1) }.exceptionOrNull()
                assertEquals(TutaErrorCode.SESSION_REVOKED, (revoked as? TutaException)?.code)
            }
        }
    }
}
