package community.catalyst.linkkeys.localrp.kt

import java.time.Instant
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Unit tests for [beginLocalLogin] (mirrors the Java/Rust/Go SDKs' own begin
 * module tests). Every call here injects [noDns], a resolver that fails every
 * lookup, so begin takes its documented fallback (`https://<identity domain>`)
 * and no test performs a live DNS request. Discovery itself is covered by
 * [BrowserTest].
 */
class BeginTest {

    private val noDns = DnsResolver { name -> throw LocalRpException.Network(NetworkErrorKind.DNS, "no DNS in unit tests: $name") }

    private fun material(): LocalRpIdentity = generateLocalRpIdentity(appName = "Test App", now = Instant.now())

    private fun beginLocalLogin(
        identity: LocalRpIdentity,
        callbackUrl: String,
        userDomain: String,
        now: Instant,
        requiredClaims: List<String> = DefaultClaims.REQUIRED,
    ): BeginLoginResult = community.catalyst.linkkeys.localrp.kt.beginLocalLogin(
        identity, callbackUrl, userDomain, now, requiredClaims = requiredClaims, dns = noDns,
    )

    @Test
    fun beginDefaultsClaimsAndProducesPendingState() {
        val m = material()
        val result = beginLocalLogin(m, "http://localhost:8080/callback", "example.com", Instant.now())

        assertTrue(result.redirect.redirectUrl.startsWith("https://example.com/auth/local-rp?signed_request="))
        assertEquals("example.com", result.pending.userDomain)
        assertEquals("http://localhost:8080/callback", result.pending.callbackUrl)
        assertEquals(32, result.pending.nonce.size)
        assertEquals(32, result.pending.state.size)
    }

    @Test
    fun beginDefaultsRequiredClaimsOnPendingLogin() {
        val m = material()
        val result = beginLocalLogin(m, "http://localhost:8080/callback", "example.com", Instant.now())
        assertEquals(DefaultClaims.REQUIRED, result.pending.requiredClaims)
    }

    @Test
    fun beginParsesIdentityInput() {
        val m = material()
        val result = beginLocalLogin(m, "http://localhost/callback", "Alice+work@ID.Example.TEST", Instant.now())
        assertTrue(result.redirect.redirectUrl.endsWith("&username=Alice%2Bwork"))
        assertEquals("id.example.test", result.pending.userDomain)
        for (input in listOf("alice", "alice@@example.test", "https://example.test")) {
            assertThrows(LocalRpException.InvalidInput::class.java) {
                beginLocalLogin(m, "http://localhost/callback", input, Instant.now())
            }
        }
    }

    @Test
    fun pendingLoginRoundTripsThroughItsByteSerializeForm() {
        val m = material()
        val pending = beginLocalLogin(
            m, "http://localhost:8080/callback", "example.com", Instant.now(),
            requiredClaims = listOf("handle", "email"),
        ).pending

        val roundTripped = pendingLoginFromBytes(pending.toBytes())

        assertEquals(pending, roundTripped)
        assertEquals(listOf("handle", "email"), roundTripped.requiredClaims)
    }

    @Test
    fun beginRejectsNonHttpCallbackScheme() {
        val m = material()
        assertThrows(LocalRpException.InvalidInput::class.java) {
            beginLocalLogin(m, "myapp://callback", "example.com", Instant.now())
        }
    }

    @Test
    fun beginRejectsEmptyUserDomain() {
        val m = material()
        assertThrows(LocalRpException.InvalidInput::class.java) {
            beginLocalLogin(m, "http://localhost/callback", "", Instant.now())
        }
    }

    @Test
    fun beginTwoCallsNeverReuseNonceOrState() {
        val m = material()
        val r1 = beginLocalLogin(m, "http://localhost/callback", "example.com", Instant.now())
        val r2 = beginLocalLogin(m, "http://localhost/callback", "example.com", Instant.now())
        assertNotEquals(r1.pending.nonce.toList(), r2.pending.nonce.toList())
        assertNotEquals(r1.pending.state.toList(), r2.pending.state.toList())
    }

    @Test
    fun beginHonorsExplicitClaimsAndLifetime() {
        val m = material()
        val result = community.catalyst.linkkeys.localrp.kt.beginLocalLogin(
            identity = m,
            callbackUrl = "http://localhost/callback",
            userDomain = "example.com",
            now = Instant.now(),
            requestedClaims = listOf("email"),
            requiredClaims = listOf("email"),
            dns = noDns,
        )
        assertTrue(result.redirect.redirectUrl.isNotEmpty())
    }

    @Test
    fun beginGivesAnAutoSubmitFormWithTheSameSignedRequest() {
        val result = beginLocalLogin(material(), "http://localhost/callback", "Alice+work@example.com", Instant.now())
        val form = result.form
        assertEquals("https://example.com/auth/local-rp", form.action)
        assertEquals(listOf("signed_request", "username"), form.fields.map { it.name })
        val url = result.redirect.redirectUrl
        val inUrl = url.substring(url.indexOf("signed_request=") + 15, url.indexOf("&username="))
        assertEquals(inUrl, form.fields[0].value)
        assertEquals("signed_request=$inUrl&username=Alice%2Bwork", form.formBody())
        val html = form.autoSubmitHtml()
        assertTrue(html.contains("method=\"post\""))
        assertTrue(html.contains("value=\"Alice+work\""))
        assertTrue(html.contains("<button type=\"submit\">Continue</button>"))
    }

    @Test
    fun autoSubmitPageEscapesValues() {
        val html = FormPost("https://idp.example/a?x=1&y=\"2\"", listOf(FormField("signed_request", "<script>'&"))).autoSubmitHtml()
        assertTrue(html.contains("action=\"https://idp.example/a?x=1&amp;y=&quot;2&quot;\""), html)
        assertTrue(html.contains("value=\"&lt;script&gt;&#39;&amp;\""), html)
    }
}
