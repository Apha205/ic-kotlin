package dev.ic.kotlin.agent

/**
 * Base exception class for errors occurring in the IC agent.
 */
public open class AgentException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * Exception thrown when an HTTP transport operation fails.
 */
public class TransportException(message: String, cause: Throwable? = null) : AgentException(message, cause)

/**
 * Exception thrown when polling for a request status times out.
 */
public class PollTimeoutException(message: String) : AgentException(message)

/**
 * Exception thrown when the IC rejects a request.
 */
public class RejectedException(
    public val rejectCode: Long,
    public val rejectMessage: String,
    public val errorCode: String?
) : AgentException("Request rejected (code=$rejectCode): $rejectMessage${errorCode?.let { " [$it]" } ?: ""}")

/**
 * Exception thrown when an unexpected response status is received.
 */
public class UnexpectedResponseException(message: String) : AgentException(message)
