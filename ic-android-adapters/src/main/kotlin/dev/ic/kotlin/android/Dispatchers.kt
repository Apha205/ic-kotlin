/**
 * Coroutine dispatcher wrappers for IC operations.
 *
 * Provides named dispatchers for HTTP I/O and CPU-bound crypto work,
 * allowing consumers to override them for testing or custom thread pools.
 */
package dev.ic.kotlin.android

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers

/**
 * Named coroutine dispatchers for IC-Kotlin operations.
 *
 * These wrap the standard [Dispatchers] with semantic names and allow
 * dependency injection for testing.
 */
public object IcDispatchers {

    /**
     * Dispatcher for HTTP transport calls (OkHttp I/O).
     * Defaults to [Dispatchers.IO].
     */
    @Volatile
    public var io: CoroutineDispatcher = Dispatchers.IO

    /**
     * Dispatcher for CPU-bound crypto operations (BLS pairing, hashing).
     * Defaults to [Dispatchers.Default].
     */
    @Volatile
    public var crypto: CoroutineDispatcher = Dispatchers.Default

    /**
     * Resets dispatchers to their default values. Useful after tests
     * that override them.
     */
    public fun resetToDefaults() {
        io = Dispatchers.IO
        crypto = Dispatchers.Default
    }
}
