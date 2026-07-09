package dev.ic.kotlin.agent

import java.math.BigInteger
import java.security.MessageDigest

/**
 * Pure-Java Ed25519 implementation per RFC 8032 Section 5.1.
 *
 * Uses BigInteger arithmetic on the Ed25519 twisted Edwards curve:
 *   -x^2 + y^2 = 1 + d*x^2*y^2 over GF(2^255 - 19)
 *
 * This implementation uses affine coordinates for simplicity and correctness,
 * compatible with JVM 1.8 bytecode targets.
 */
internal object Ed25519 {

    // Field prime p = 2^255 - 19
    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))

    // Curve parameter d = -121665/121666 mod p
    private val D: BigInteger = P.subtract(BigInteger.valueOf(121665))
        .multiply(BigInteger.valueOf(121666).modInverse(P)).mod(P)

    // Group order L = 2^252 + 27742317777372353535851937790883648493
    private val L: BigInteger = BigInteger("7237005577332262213973186563042994240857116359379907606001950938285454250989")

    // Base point y-coordinate: 4/5 mod p
    // Since p mod 5 = 4, we have 5^(-1) mod p = (p+1)/5
    private val BY: BigInteger = BigInteger.valueOf(4)
        .multiply(P.add(BigInteger.ONE).divide(BigInteger.valueOf(5))).mod(P)

    // Base point x-coordinate: the even root satisfying the curve equation
    private val BX: BigInteger = recoverX(BY, isOdd = false)

    // Affine point representation
    private data class AffinePoint(val x: BigInteger, val y: BigInteger)

    private val BASE_POINT = AffinePoint(BX, BY)
    private val NEUTRAL = AffinePoint(BigInteger.ZERO, BigInteger.ONE)

    /**
     * Derives the 32-byte public key from the expanded key (SHA-512 of seed).
     */
    fun derivePublicKey(expandedKey: ByteArray): ByteArray {
        val scalar = clampScalar(expandedKey.copyOfRange(0, 32))
        val scalarInt = decodeLittleEndian(scalar)
        val point = scalarMult(BASE_POINT, scalarInt)
        return encodePoint(point)
    }

    /**
     * Signs a message using the Ed25519 algorithm per RFC 8032 Section 5.1.6.
     */
    fun sign(expandedKey: ByteArray, publicKey: ByteArray, message: ByteArray): ByteArray {
        // a = scalar from clamped first half of expanded key
        val aBytes = clampScalar(expandedKey.copyOfRange(0, 32))
        val a = decodeLittleEndian(aBytes)

        // r = SHA-512(expandedKey[32..64] || message) mod L
        val md = MessageDigest.getInstance("SHA-512")
        md.update(expandedKey, 32, 32)
        md.update(message)
        val rHash = md.digest()
        val r = decodeLittleEndian(rHash).mod(L)

        // R = r * B
        val rPoint = scalarMult(BASE_POINT, r)
        val rEncoded = encodePoint(rPoint)

        // k = SHA-512(R || A || message) mod L
        val md2 = MessageDigest.getInstance("SHA-512")
        md2.update(rEncoded)
        md2.update(publicKey)
        md2.update(message)
        val kHash = md2.digest()
        val k = decodeLittleEndian(kHash).mod(L)

        // S = (r + k * a) mod L
        val s = r.add(k.multiply(a)).mod(L)

        // Signature = R (32 bytes) || S (32 bytes)
        val signature = ByteArray(64)
        System.arraycopy(rEncoded, 0, signature, 0, 32)
        val sBytes = encodeLittleEndian32(s)
        System.arraycopy(sBytes, 0, signature, 32, 32)
        return signature
    }

    /**
     * Affine point addition on the twisted Edwards curve.
     * Uses the formula from RFC 8032:
     *   x3 = (x1*y2 + x2*y1) / (1 + d*x1*x2*y1*y2)
     *   y3 = (y1*y2 + x1*x2) / (1 - d*x1*x2*y1*y2)
     *
     * Note: For Ed25519 with a=-1, addition is:
     *   x3 = (x1*y2 + x2*y1) / (1 + d*x1*x2*y1*y2)
     *   y3 = (y1*y2 - a*x1*x2) / (1 - d*x1*x2*y1*y2)
     *      = (y1*y2 + x1*x2) / (1 - d*x1*x2*y1*y2)   [since a=-1]
     */
    private fun pointAdd(p1: AffinePoint, p2: AffinePoint): AffinePoint {
        val x1y2 = p1.x.multiply(p2.y).mod(P)
        val x2y1 = p2.x.multiply(p1.y).mod(P)
        val x1x2 = p1.x.multiply(p2.x).mod(P)
        val y1y2 = p1.y.multiply(p2.y).mod(P)
        val dProduct = D.multiply(x1x2).mod(P).multiply(y1y2).mod(P) // d*x1*x2*y1*y2

        val xNum = x1y2.add(x2y1).mod(P)
        val xDen = BigInteger.ONE.add(dProduct).mod(P)
        val yNum = y1y2.add(x1x2).mod(P)
        val yDen = BigInteger.ONE.subtract(dProduct).mod(P).add(P).mod(P)

        val x3 = xNum.multiply(xDen.modInverse(P)).mod(P)
        val y3 = yNum.multiply(yDen.modInverse(P)).mod(P)
        return AffinePoint(x3, y3)
    }

    /**
     * Scalar multiplication using double-and-add (right-to-left).
     */
    private fun scalarMult(base: AffinePoint, scalar: BigInteger): AffinePoint {
        if (scalar == BigInteger.ZERO) return NEUTRAL

        var result = NEUTRAL
        var current = base
        var s = scalar
        while (s.signum() > 0) {
            if (s.testBit(0)) {
                result = pointAdd(result, current)
            }
            current = pointAdd(current, current)
            s = s.shiftRight(1)
        }
        return result
    }

    /**
     * Recover x from y for the Ed25519 curve.
     * From -x^2 + y^2 = 1 + d*x^2*y^2:
     *   x^2 = (y^2 - 1) / (d*y^2 + 1)
     */
    private fun recoverX(y: BigInteger, isOdd: Boolean): BigInteger {
        val y2 = y.multiply(y).mod(P)
        val numerator = y2.subtract(BigInteger.ONE).mod(P).add(P).mod(P)
        val denominator = D.multiply(y2).add(BigInteger.ONE).mod(P)
        val x2 = numerator.multiply(denominator.modInverse(P)).mod(P)

        if (x2 == BigInteger.ZERO) {
            require(!isOdd) { "x is zero but parity bit says odd" }
            return BigInteger.ZERO
        }

        val x = modSqrt(x2)
        return if (x.testBit(0) != isOdd) P.subtract(x) else x
    }

    /**
     * Computes square root mod p where p mod 8 = 5.
     * candidate = a^((p+3)/8) mod p
     * If candidate^2 != a, multiply by sqrt(-1) = 2^((p-1)/4) mod p
     */
    private fun modSqrt(a: BigInteger): BigInteger {
        val exp = P.add(BigInteger.valueOf(3)).shiftRight(3)
        val candidate = a.modPow(exp, P)

        if (candidate.multiply(candidate).mod(P) == a.mod(P)) {
            return candidate
        }

        // sqrt(-1) mod p
        val sqrtM1 = BigInteger.valueOf(2).modPow(
            P.subtract(BigInteger.ONE).shiftRight(2), P
        )
        val x = candidate.multiply(sqrtM1).mod(P)

        require(x.multiply(x).mod(P) == a.mod(P)) { "No valid square root found" }
        return x
    }

    private fun clampScalar(bytes: ByteArray): ByteArray {
        val clamped = bytes.copyOf()
        clamped[0] = (clamped[0].toInt() and 248).toByte()
        clamped[31] = (clamped[31].toInt() and 127).toByte()
        clamped[31] = (clamped[31].toInt() or 64).toByte()
        return clamped
    }

    /**
     * Decodes a little-endian byte array to a non-negative BigInteger.
     */
    private fun decodeLittleEndian(bytes: ByteArray): BigInteger {
        // Reverse to big-endian and prepend 0 for positive sign
        val bigEndian = ByteArray(bytes.size + 1)
        for (i in bytes.indices) {
            bigEndian[bytes.size - i] = bytes[i]
        }
        bigEndian[0] = 0 // sign byte
        return BigInteger(bigEndian)
    }

    /**
     * Encodes a BigInteger as exactly 32 bytes in little-endian.
     */
    private fun encodeLittleEndian32(value: BigInteger): ByteArray {
        val result = ByteArray(32)
        val bigEndian = value.toByteArray()
        val startIdx = if (bigEndian.size > 1 && bigEndian[0] == 0.toByte()) 1 else 0
        val len = bigEndian.size - startIdx
        for (i in 0 until minOf(len, 32)) {
            result[i] = bigEndian[bigEndian.size - 1 - i]
        }
        return result
    }

    /**
     * Encodes a point as 32 bytes: y in little-endian, with high bit of byte[31]
     * set to the parity (LSB) of x.
     */
    private fun encodePoint(point: AffinePoint): ByteArray {
        val encoded = encodeLittleEndian32(point.y)
        if (point.x.testBit(0)) {
            encoded[31] = (encoded[31].toInt() or 0x80).toByte()
        }
        return encoded
    }
}
