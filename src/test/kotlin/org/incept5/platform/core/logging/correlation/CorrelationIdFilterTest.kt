package org.incept5.platform.core.logging.correlation

import jakarta.annotation.Priority
import jakarta.ws.rs.Priorities
import jakarta.ws.rs.container.ContainerRequestContext
import jakarta.ws.rs.container.ContainerResponseContext
import jakarta.ws.rs.core.MultivaluedHashMap
import jakarta.ws.rs.core.MultivaluedMap
import org.assertj.core.api.Assertions.assertThat
import org.incept5.correlation.CorrelationId
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.doAnswer
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.mock
import org.slf4j.MDC

/**
 * FF-4449: a request without X-Correlation-ID must not pick up the ID of an earlier request that
 * ran on the same thread. Every test here runs its requests on the one JUnit thread, which is the
 * same situation as a reused Quarkus worker thread.
 */
class CorrelationIdFilterTest {

    private val filter = CorrelationIdFilter()

    @AfterEach
    fun cleanUp() = CorrelationId.clear()

    /** Runs one request through both filter methods and returns the response header value. */
    private fun send(correlationIdHeader: String? = null, inRequest: () -> Unit = {}): String? {
        val requestHeaders = MultivaluedHashMap<String, String>()
        correlationIdHeader?.let { requestHeaders.putSingle(CorrelationIdFilter.CORRELATION_ID_HEADER, it) }
        val properties = mutableMapOf<String, Any?>()
        val request = mock<ContainerRequestContext> {
            on { headers } doReturn requestHeaders
            on { setProperty(any(), anyOrNull()) } doAnswer { properties[it.getArgument(0)] = it.getArgument(1) }
            on { getProperty(any()) } doAnswer { properties[it.getArgument<String>(0)] }
        }
        val responseHeaders: MultivaluedMap<String, Any> = MultivaluedHashMap()
        val response = mock<ContainerResponseContext> { on { headers } doReturn responseHeaders }

        filter.filter(request)
        inRequest()
        filter.filter(request, response)
        return responseHeaders.getFirst(CorrelationIdFilter.CORRELATION_ID_HEADER) as String?
    }

    @Test
    fun `requests without the header never reuse an ID sent by an earlier request`() {
        send("planted-1")
        send("planted-2")

        val ids = (1..5).map { send() }

        assertThat(ids).doesNotContainNull().doesNotContain("planted-1", "planted-2")
        assertThat(ids.toSet()).hasSize(5)
    }

    @Test
    fun `an ID left on the thread by other code is not reused`() {
        CorrelationId.setId("left-over")

        assertThat(send()).isNotEqualTo("left-over")
    }

    @Test
    fun `a request with the header keeps that ID in the response and on the thread`() {
        var idDuringRequest: String? = null

        val responseId = send("caller-id") { idDuringRequest = CorrelationId.getId() }

        assertThat(responseId).isEqualTo("caller-id")
        assertThat(idDuringRequest).isEqualTo("caller-id")
    }

    @Test
    fun `a request without the header uses its new ID on the thread and in the response`() {
        var idDuringRequest: String? = null

        val responseId = send { idDuringRequest = CorrelationId.getId() }

        assertThat(responseId).isEqualTo(idDuringRequest)
    }

    @Test
    fun `a blank header is treated as missing`() {
        val responseId = send("  ")

        assertThat(responseId).isNotBlank()
    }

    @Test
    fun `the thread and the MDC have no ID after the response`() {
        send("caller-id")

        // Checked through the MDC because CorrelationId.getId() creates a new ID when there is none.
        assertThat(MDC.get(MDC_KEY)).isNull()
    }

    @Test
    fun `the ID is in the MDC while the request runs`() {
        var mdcDuringRequest: String? = null

        send("caller-id") { mdcDuringRequest = MDC.get(MDC_KEY) }

        assertThat(mdcDuringRequest).isEqualTo("caller-id")
    }

    @Test
    fun `the filter runs before the auth filters and after other response filters`() {
        val priority = CorrelationIdFilter::class.java.getAnnotation(Priority::class.java).value

        // Request filters run lowest first: an ID must exist before auth filters can reject the request.
        assertThat(priority).isLessThan(Priorities.AUTHENTICATION)
        // Response filters run highest first: priority 0 keeps the ID in place for filters at 1 and up,
        // such as an access log that reads it from the MDC.
        assertThat(priority).isLessThanOrEqualTo(0)
    }

    private companion object {
        const val MDC_KEY = "correlationId"
    }
}
