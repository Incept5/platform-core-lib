package org.incept5.platform.core.logging.correlation

import org.incept5.correlation.CorrelationId
import jakarta.annotation.Priority
import jakarta.ws.rs.container.ContainerRequestContext
import jakarta.ws.rs.container.ContainerRequestFilter
import jakarta.ws.rs.container.ContainerResponseContext
import jakarta.ws.rs.container.ContainerResponseFilter
import jakarta.ws.rs.ext.Provider
import jakarta.ws.rs.Priorities
import java.util.UUID

/**
 * Gives every REST request a correlation ID and returns it in the X-Correlation-ID response header.
 *
 * The ID comes from the X-Correlation-ID request header. When the header is missing or blank, the
 * filter creates a new UUID. It never reuses the ID already stored on the thread: Quarkus reuses
 * worker threads, so that ID belongs to an earlier request (FF-4449).
 *
 * The response filter removes the ID from the thread once the response headers are set, so the
 * next piece of work on the same thread does not inherit it.
 */
@Provider
@Priority(Priorities.HEADER_DECORATOR)
class CorrelationIdFilter : ContainerRequestFilter, ContainerResponseFilter {

    companion object {
        const val CORRELATION_ID_HEADER = "X-Correlation-ID"
        private const val CORRELATION_ID_PROPERTY = "correlationId"
    }

    override fun filter(requestContext: ContainerRequestContext) {
        val correlationId = requestContext.headers.getFirst(CORRELATION_ID_HEADER)
            ?.takeIf { it.isNotBlank() }
            ?: UUID.randomUUID().toString()

        // Overwrites whatever an earlier request left on this thread.
        CorrelationId.setId(correlationId)

        // Kept on the request so the response filter does not depend on the thread.
        requestContext.setProperty(CORRELATION_ID_PROPERTY, correlationId)

        requestContext.headers.putSingle(CORRELATION_ID_HEADER, correlationId)
    }

    override fun filter(requestContext: ContainerRequestContext, responseContext: ContainerResponseContext) {
        val correlationId = requestContext.getProperty(CORRELATION_ID_PROPERTY) as? String

        if (correlationId != null) {
            responseContext.headers.putSingle(CORRELATION_ID_HEADER, correlationId)
        }

        CorrelationId.clear()
    }
}
