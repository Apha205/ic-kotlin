package dev.ic.kotlin.candid

/**
 * Thrown when a Candid message references a type that this library cannot
 * decode, e.g. opaque references or "future" type opcodes.
 */
public class UnsupportedCandidTypeException(message: String) : RuntimeException(message)

/**
 * Thrown when Candid bytes are malformed: bad magic, truncated input,
 * invalid type table, or values that do not match their declared type.
 */
public class CandidDecodeException(message: String, cause: Throwable? = null) :
    RuntimeException(message, cause)
