package dev.ic.kotlin.cbor

/**
 * Thrown when CBOR encoding or decoding fails, e.g. on malformed input,
 * unsupported constructs, or values outside the supported ranges.
 */
public class CborException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)
