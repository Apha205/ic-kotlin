/*
 * Hash-to-curve implementation for BLS12-381 G1 per RFC 9380 section 6.6.3
 * (Simplified SWU for AB != 0 on an isogenous curve, with 11-isogeny map).
 *
 * Suite: BLS12381G1_XMD:SHA-256_SSWU_RO_
 *
 * Ported in behavior from RFC 9380 and the zkcrypto bls12_381 crate's
 * hash_to_curve/map_g1.rs.
 */
package dev.ic.kotlin.crypto.bls12381

import java.math.BigInteger
import java.security.MessageDigest

/**
 * Hash-to-curve for BLS12-381 G1 using the BLS12381G1_XMD:SHA-256_SSWU_RO_
 * suite defined in RFC 9380.
 *
 * SECURITY NOTE: does not attempt constant-time field operations; see [Fp].
 */
public object HashToCurve {

    // --- Isogenous curve E': y^2 = x^3 + A'*x + B' ---
    private val SSWU_A: Fp = Fp.ofHex(
        "144698a3b8e9433d693a02c96d4982b0ea985383ee66a8d8e8981aefd881ac98936f8da0e0f97f5cf428082d584c1d",
    )
    private val SSWU_B: Fp = Fp.ofHex(
        "12e2908d11688030018b12e8753eee3b2016c1f0f24f4070a0b9c14fcef35ef55a23215a316ceaa5d1cc48e98e172be0",
    )
    /** Z = 11 for the BLS12-381 G1 SSWU map. */
    private val SSWU_Z: Fp = Fp.of(BigInteger.valueOf(11))

    /**
     * sqrt(-Z^3) = sqrt(-11^3) in Fp, used for the alternate-y branch.
     * Computed as (-Z^3)^((p+1)/4).
     */
    private val SQRT_NEG_Z_CUBED: Fp = run {
        val zCubed = SSWU_Z * SSWU_Z * SSWU_Z
        val negZCubed = -zCubed
        negZCubed.pow(Fp.P.add(BigInteger.ONE).shiftRight(2))
    }

    // --- 11-Isogeny map coefficients from RFC 9380 Appendix E.2 ---
    private val ISO11_XNUM: Array<Fp> = arrayOf(
        Fp.ofHex("11a05f2b1e833340b809101dd99815856b303e88a2d7005ff2627b56cdb4e2c85610c2d5f2e62d6eaeac1662734649b7"),
        Fp.ofHex("17294ed3e943ab2f0588bab22147a81c7c17e75b2f6a8417f565e33c70d1e86b4838f2a6f318c356e834eef1b3cb83bb"),
        Fp.ofHex("d54005db97678ec1d1048c5d10a9a1bce032473295983e56878e501ec68e25c958c3e3d2a09729fe0179f9dac9edcb0"),
        Fp.ofHex("1778e7166fcc6db74e0609d307e55412d7f5e4656a8dbf25f1b33289f1b330835336e25ce3107193c5b388641d9b6861"),
        Fp.ofHex("e99726a3199f4436642b4b3e4118e5499db995a1257fb3f086eeb65982fac18985a286f301e77c451154ce9ac8895d9"),
        Fp.ofHex("1630c3250d7313ff01d1201bf7a74ab5db3cb17dd952799b9ed3ab9097e68f90a0870d2dcae73d19cd13c1c66f652983"),
        Fp.ofHex("d6ed6553fe44d296a3726c38ae652bfb11586264f0f8ce19008e218f9c86b2a8da25128c1052ecaddd7f225a139ed84"),
        Fp.ofHex("17b81e7701abdbe2e8743884d1117e53356de5ab275b4db1a682c62ef0f2753339b7c8f8c8f475af9ccb5618e3f0c88e"),
        Fp.ofHex("80d3cf1f9a78fc47b90b33563be990dc43b756ce79f5574a2c596c928c5d1de4fa295f296b74e956d71986a8497e317"),
        Fp.ofHex("169b1f8e1bcfa7c42e0c37515d138f22dd2ecb803a0c5c99676314baf4bb1b7fa3190b2edc0327797f241067be390c9e"),
        Fp.ofHex("10321da079ce07e272d8ec09d2565b0dfa7dccdde6787f96d50af36003b14866f69b771f8c285decca67df3f1605fb7b"),
        Fp.ofHex("6e08c248e260e70bd1e962381edee3d31d79d7e22c837bc23c0bf1bc24c6b68c24b1b80b64d391fa9c8ba2e8ba2d229"),
    )

    private val ISO11_XDEN: Array<Fp> = arrayOf(
        Fp.ofHex("8ca8d548cff19ae18b2e62f4bd3fa6f01d5ef4ba35b48ba9c9588617fc8ac62b558d681be343df8993cf9fa40d21b1c"),
        Fp.ofHex("12561a5deb559c4348b4711298e536367041e8ca0cf0800c0126c2588c48bf5713daa8846cb026e9e5c8276ec82b3bff"),
        Fp.ofHex("b2962fe57a3225e8137e629bff2991f6f89416f5a718cd1fca64e00b11aceacd6a3d0967c94fedcfcc239ba5cb83e19"),
        Fp.ofHex("3425581a58ae2fec83aafef7c40eb545b08243f16b1655154cca8abc28d6fd04976d5243eecf5c4130de8938dc62cd8"),
        Fp.ofHex("13a8e162022914a80a6f1d5f43e7a07dffdfc759a12062bb8d6b44e833b306da9bd29ba81f35781d539d395b3532a21e"),
        Fp.ofHex("e7355f8e4e667b955390f7f0506c6e9395735e9ce9cad4d0a43bcef24b8982f7400d24bc4228f11c02df9a29f6304a5"),
        Fp.ofHex("772caacf16936190f3e0c63e0596721570f5799af53a1894e2e073062aede9cea73b3538f0de06cec2574496ee84a3a"),
        Fp.ofHex("14a7ac2a9d64a8b230b3f5b074cf01996e7f63c21bca68a81996e1cdf9822c580fa5b9489d11e2d311f7d99bbdcc5a5e"),
        Fp.ofHex("a10ecf6ada54f825e920b3dafc7a3cce07f8d1d7161366b74100da67f39883503826692abba43704776ec3a79a1d641"),
        Fp.ofHex("95fc13ab9e92ad4476d6e3eb3a56680f682b4ee96f7d03776df533978f31c1593174e4b4b7865002d6384d168ecdd0a"),
        Fp.ONE, // monic leading coefficient (x'^10 term)
    )

    private val ISO11_YNUM: Array<Fp> = arrayOf(
        Fp.ofHex("90d97c81ba24ee0259d1f094980dcfa11ad138e48a869522b52af6c956543d3cd0c7aee9b3ba3c2be9845719707bb33"),
        Fp.ofHex("134996a104ee5811d51036d776fb46831223e96c254f383d0f906343eb67ad34d6c56711962fa8bfe097e75a2e41c696"),
        Fp.ofHex("cc786baa966e66f4a384c86a3b49942552e2d658a31ce2c344be4b91400da7d26d521628b00523b8dfe240c72de1f6"),
        Fp.ofHex("1f86376e8981c217898751ad8746757d42aa7b90eeb791c09e4a3ec03251cf9de405aba9ec61deca6355c77b0e5f4cb"),
        Fp.ofHex("8cc03fdefe0ff135caf4fe2a21529c4195536fbe3ce50b879833fd221351adc2ee7f8dc099040a841b6daecf2e8fedb"),
        Fp.ofHex("16603fca40634b6a2211e11db8f0a6a074a7d0d4afadb7bd76505c3d3ad5544e203f6326c95a807299b23ab13633a5f0"),
        Fp.ofHex("4ab0b9bcfac1bbcb2c977d027796b3ce75bb8ca2be184cb5231413c4d634f3747a87ac2460f415ec961f8855fe9d6f2"),
        Fp.ofHex("987c8d5333ab86fde9926bd2ca6c674170a05bfe3bdd81ffd038da6c26c842642f64550fedfe935a15e4ca31870fb29"),
        Fp.ofHex("9fc4018bd96684be88c9e221e4da1bb8f3abd16679dc26c1e8b6e6a1f20cabe69d65201c78607a360370e577bdba587"),
        Fp.ofHex("e1bba7a1186bdb5223abde7ada14a23c42a0ca7915af6fe06985e7ed1e4d43b9b3f7055dd4eba6f2bafaaebca731c30"),
        Fp.ofHex("19713e47937cd1be0dfd0b8f1d43fb93cd2fcbcb6caf493fd1183e416389e61031bf3a5cce3fbafce813711ad011c132"),
        Fp.ofHex("18b46a908f36f6deb918c143fed2edcc523559b8aaf0c2462e6bfe7f911f643249d9cdf41b44d606ce07c8a4d0074d8e"),
        Fp.ofHex("b182cac101b9399d155096004f53f447aa7b12a3426b08ec02710e807b4633f06c851c1919211f20d4c04f00b971ef8"),
        Fp.ofHex("245a394ad1eca9b72fc00ae7be315dc757b3b080d4c158013e6632d3c40659cc6cf90ad1c232a6442d9d3f5db980133"),
        Fp.ofHex("5c129645e44cf1102a159f748c4a3fc5e673d81d7e86568d9ab0f5d396a7ce46ba1049b6579afb7866b1e715475224b"),
        Fp.ofHex("15e6be4e990f03ce4ea50b3b42df2eb5cb181d8f84965a3957add4fa95af01b2b665027efec01c7704b456be69c8b604"),
    )

    private val ISO11_YDEN: Array<Fp> = arrayOf(
        Fp.ofHex("16112c4c3a9c98b252181140fad0eae9601a6de578980be6eec3232b5be72e7a07f3688ef60c206d01479253b03663c1"),
        Fp.ofHex("1962d75c2381201e1a0cbd6c43c348b885c84ff731c4d59ca4a10356f453e01f78a4260763529e3532f6102c2e49a03d"),
        Fp.ofHex("58df3306640da276faaae7d6e8eb15778c4855551ae7f310c35a5dd279cd2eca6757cd636f96f891e2538b53dbf67f2"),
        Fp.ofHex("16b7d288798e5395f20d23bf89edb4d1d115c5dbddbcd30e123da489e726af41727364f2c28297ada8d26d98445f5416"),
        Fp.ofHex("be0e079545f43e4b00cc912f8228ddcc6d19c9f0f69bbb0542eda0fc9dec916a20b15dc0fd2ededda39142311a5001d"),
        Fp.ofHex("8d9e5297186db2d9fb266eaac783182b70152c65550d881c5ecd87b6f0f5a6449f38db9dfa9cce202c6477faaf9b7ac"),
        Fp.ofHex("166007c08a99db2fc3ba8734ace9824b5eecfdfa8d0cf8ef5dd365bc400a0051d5fa9c01a58b1fb93d1a1399126a775c"),
        Fp.ofHex("16a3ef08be3ea7ea03bcddfabba6ff6ee5a4375efa1f4fd7feb34fd206357132b920f5b00801dee460ee415a15812ed9"),
        Fp.ofHex("1866c8ed336c61231a1be54fd1d74cc4f9fb0ce4c6af5920abc5750c4bf39b4852cfe2f7bb9248836b233d9d55535d4a"),
        Fp.ofHex("167a55cda70a6e1cea820597d94a84903216f763e13d87bb5308592e7ea7d4fbc7385ea3d529b35e346ef48bb8913f55"),
        Fp.ofHex("4d2f259eea405bd48f010a01ad2911d9c6dd039bb61a6290e591b36e636a5c871a5c29f4f83060400f8b49cba8f6aa8"),
        Fp.ofHex("accbb67481d033ff5852c1e48c50c477f94ff8aefce42d28c0f9a88cea7913516f968986f7ebbea9684b529e2561092"),
        Fp.ofHex("ad6b9514c767fe3c3613144b45f1496543346d98adf02267d5ceef9a00d9b8693000763e3b90ac11e99b138573345cc"),
        Fp.ofHex("2660400eb2e4f3b628bdd0d53cd76f2bf565b94e72927c1cb748df27942480e420517bd8714cc80d1fadc1326ed06f7"),
        Fp.ofHex("e0fa1d816ddc03e6b24255e0d7819c171c40f65e273b853324efcd6356caa205ca2f570f13497804415473a1d634b8f"),
        Fp.ONE, // monic leading coefficient (x'^15 term)
    )

    // -----------------------------------------------------------------
    // expand_message_xmd (RFC 9380 section 5.3.1)
    // -----------------------------------------------------------------

    /**
     * RFC 9380 expand_message_xmd using SHA-256. Handles DST > 255 bytes
     * via the H("H2C-OVERSIZE-DST-" || DST) reduction.
     */
    public fun expandMessageXmd(
        msg: ByteArray,
        dst: ByteArray,
        lenInBytes: Int,
    ): ByteArray {
        val effectiveDst = if (dst.size > 255) {
            val md = MessageDigest.getInstance("SHA-256")
            md.update("H2C-OVERSIZE-DST-".toByteArray(Charsets.US_ASCII))
            md.digest(dst)
        } else {
            dst
        }
        val bInBytes = 32 // SHA-256 output size
        val sInBytes = 64 // SHA-256 input block size
        val ell = (lenInBytes + bInBytes - 1) / bInBytes
        require(ell <= 255)

        val dstPrime = effectiveDst + byteArrayOf(effectiveDst.size.toByte())
        val zPad = ByteArray(sInBytes)
        val lIBStr = byteArrayOf((lenInBytes shr 8).toByte(), (lenInBytes and 0xFF).toByte())

        // b_0 = H(Z_pad || msg || l_i_b_str || 0x00 || DST_prime)
        val md = MessageDigest.getInstance("SHA-256")
        md.update(zPad)
        md.update(msg)
        md.update(lIBStr)
        md.update(0x00.toByte())
        md.update(dstPrime)
        val b0 = md.digest()

        // b_1 = H(b_0 || 0x01 || DST_prime)
        md.reset()
        md.update(b0)
        md.update(0x01.toByte())
        md.update(dstPrime)
        var bPrev = md.digest()

        val uniformBytes = ByteArray(lenInBytes)
        System.arraycopy(bPrev, 0, uniformBytes, 0, minOf(bInBytes, lenInBytes))

        for (i in 2..ell) {
            md.reset()
            // b_i = H(strxor(b_0, b_(i-1)) || i || DST_prime)
            val xored = ByteArray(bInBytes) { j -> (b0[j].toInt() xor bPrev[j].toInt()).toByte() }
            md.update(xored)
            md.update(i.toByte())
            md.update(dstPrime)
            bPrev = md.digest()
            val offset = (i - 1) * bInBytes
            val toCopy = minOf(bInBytes, lenInBytes - offset)
            System.arraycopy(bPrev, 0, uniformBytes, offset, toCopy)
        }
        return uniformBytes
    }

    // -----------------------------------------------------------------
    // hash_to_field (RFC 9380 section 5.2)
    // -----------------------------------------------------------------

    /**
     * Hashes a message to two Fp elements for the RO hash-to-curve (count=2, m=1, L=64).
     */
    private fun hashToField(msg: ByteArray, dst: ByteArray): Pair<Fp, Fp> {
        val lenInBytes = 2 * 64 // count=2, m=1, L=64
        val uniform = expandMessageXmd(msg, dst, lenInBytes)
        val u0 = Fp.of(BigInteger(1, uniform.sliceArray(0 until 64)))
        val u1 = Fp.of(BigInteger(1, uniform.sliceArray(64 until 128)))
        return Pair(u0, u1)
    }

    // -----------------------------------------------------------------
    // Simplified SWU map to isogenous curve E' (RFC 9380 section 6.6.2)
    // -----------------------------------------------------------------

    /**
     * Maps a field element u to a projective point on E': y^2 = x^3 + A'x + B'
     * using the Simplified SWU map with Z = 11.
     */
    private fun mapToCurveSswu(u: Fp): Triple<Fp, Fp, Fp> {
        val usq = u.square()
        val xiUsq = SSWU_Z * usq
        val xiSqU4 = xiUsq.square()
        val ndCommon = xiSqU4 + xiUsq // Z^2*u^4 + Z*u^2

        // x_den = A * -(Z^2*u^4 + Z*u^2) if nd != 0 else A * Z
        val xDen = if (ndCommon.isZero()) SSWU_A * SSWU_Z else SSWU_A * (-ndCommon)

        // x_num = B * (1 + nd_common)
        val xNum = SSWU_B * (Fp.ONE + ndCommon)

        // g(x0) = x_num^3 + A * x_num * x_den^2 + B * x_den^3
        val xDenSq = xDen.square()
        val gxDen = xDenSq * xDen
        val gx0Num = (xNum.square() + SSWU_A * xDenSq) * xNum + SSWU_B * gxDen

        // sqrt candidate via (u*v * (u*v^3)^((p-3)/4))
        val uv = gx0Num * gxDen
        val vsq = gxDen.square()
        val uvVsq = uv * vsq
        val exp = Fp.P.subtract(BigInteger.valueOf(3)).shiftRight(2)
        val sqrtCandidate = uv * uvVsq.pow(exp)

        // Check if g(x0) is square
        val check = sqrtCandidate.square() * gxDen
        val gx0IsSquare = check == gx0Num

        val outX: Fp
        var outY: Fp
        if (gx0IsSquare) {
            outX = xNum
            outY = sqrtCandidate
        } else {
            outX = xNum * xiUsq
            outY = SQRT_NEG_Z_CUBED * usq * u * sqrtCandidate
        }

        // Fix sign of y to match sign of u.
        if (outY.sgn0() != u.sgn0()) {
            outY = -outY
        }

        // Return in projective form (X : Y : Z) where affine = (X/Z, Y/Z)
        // = (outX / xDen, outY)
        return Triple(outX, outY * xDen, xDen)
    }

    // -----------------------------------------------------------------
    // 11-isogeny map E' -> E (RFC 9380 Appendix E.2)
    // -----------------------------------------------------------------

    /**
     * Applies the 11-isogeny from E' to E, operating on a projective point
     * (X : Y : Z) where affine x' = X/Z, y' = Y/Z.
     */
    private fun isoMap(px: Fp, py: Fp, pz: Fp): Triple<Fp, Fp, Fp> {
        val x = px
        val y = py
        val z = pz

        // Precompute powers of z: z^1 .. z^15
        val zpows = Array(15) { Fp.ZERO }
        zpows[0] = z
        for (i in 1 until 15) {
            zpows[i] = zpows[i - 1] * z
        }

        // Evaluate via Horner's rule
        val coeffArrays = arrayOf(ISO11_XNUM, ISO11_XDEN, ISO11_YNUM, ISO11_YDEN)
        val mapvals = Array(4) { Fp.ZERO }
        for (idx in 0 until 4) {
            val coeff = coeffArrays[idx]
            val clast = coeff.size - 1
            var acc = coeff[clast]
            for (j in 0 until clast) {
                acc = acc * x + zpows[j] * coeff[clast - 1 - j]
            }
            mapvals[idx] = acc
        }

        // x denominator is order 1 less than x numerator
        mapvals[1] = mapvals[1] * z

        // Multiply y result by original y / z
        mapvals[2] = mapvals[2] * y
        mapvals[3] = mapvals[3] * z

        // Result: (xnum * yden, ynum * xden, xden * yden) in projective
        return Triple(mapvals[0] * mapvals[3], mapvals[2] * mapvals[1], mapvals[1] * mapvals[3])
    }

    // -----------------------------------------------------------------
    // Public API
    // -----------------------------------------------------------------

    /**
     * Hashes an arbitrary-length message to a point in G1 using the
     * BLS12381G1_XMD:SHA-256_SSWU_RO_ suite.
     *
     * @param message the message to hash
     * @param domainSeparator the DST (domain separation tag) byte string
     * @return a point in the r-order subgroup G1
     */
    public fun hashToG1(message: ByteArray, domainSeparator: ByteArray): G1Point {
        val (u0, u1) = hashToField(message, domainSeparator)

        // Map each field element to a point on E'
        val (q0x, q0y, q0z) = mapToCurveSswu(u0)
        val (q1x, q1y, q1z) = mapToCurveSswu(u1)

        // Apply 11-isogeny to map to E
        val (r0x, r0y, r0z) = isoMap(q0x, q0y, q0z)
        val (r1x, r1y, r1z) = isoMap(q1x, q1y, q1z)

        // Sum the two points and clear cofactor
        val p0 = g1FromProjective(r0x, r0y, r0z)
        val p1 = g1FromProjective(r1x, r1y, r1z)
        val sum = p0 + p1

        // Clear cofactor by multiplying by h_eff
        return sum.scalarMul(G1Point.COFACTOR)
    }

    /**
     * Constructs a [G1Point] from projective coordinates in the (X : Y : Z) form
     * used by the iso map (affine = X/Z, Y/Z).
     */
    private fun g1FromProjective(x: Fp, y: Fp, z: Fp): G1Point {
        if (z.isZero()) return G1Point.IDENTITY
        val zInv = z.invert()!!
        val ax = x * zInv
        val ay = y * zInv
        return g1AffineUnchecked(ax, ay)
    }

    /**
     * Constructs a [G1Point] from affine coordinates without performing on-curve
     * or subgroup checks. Used internally after hash-to-curve where we know the
     * point is valid by construction.
     */
    private fun g1AffineUnchecked(x: Fp, y: Fp): G1Point {
        // We use reflection-free approach: compress and decompress would be wasteful.
        // Instead, just build the point directly using the internal constructor via
        // a companion factory that trusts the caller.
        return G1Point.fromAffineUnchecked(x, y)
    }
}
