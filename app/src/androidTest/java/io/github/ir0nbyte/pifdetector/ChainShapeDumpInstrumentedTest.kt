package io.github.ir0nbyte.pifdetector

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.X509Certificate

/**
 * Opt-in diagnostic. Prints the shape of an attested EC and RSA chain, and the
 * mount table as this process sees it, so a false positive on a bench device can
 * be explained without a debugger.
 *
 * Skipped unless the instrumentation argument pifdDump is true, so the normal
 * suite never runs it. It asserts nothing about the device.
 *
 * Privacy: only the top certificate's subject is printed. No other subject or
 * issuer, no serial, no certificate or key bytes, and no challenge. The boot key
 * and boot hash are reported by length only.
 */
@RunWith(AndroidJUnit4::class)
class ChainShapeDumpInstrumentedTest {

    @Test
    fun dumpChainShapeAndMounts() {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue("pass -e pifdDump true to run", args.getString("pifdDump") == "true")

        dumpChain("EC", KeyProperties.KEY_ALGORITHM_EC)
        dumpChain("RSA", KeyProperties.KEY_ALGORITHM_RSA)
        dumpMounts()
    }

    private fun chainLog(msg: String) {
        Log.i(CHAIN_TAG, msg)
    }

    private fun dumpChain(label: String, algorithm: String) {
        val alias = "pifd_chainshape_${label.lowercase()}"
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        try {
            if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
            val chain = try {
                // Same spec as KeyAttestationProbe (EC) and CompanionAlgorithmProbe (RSA).
                val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
                val spec = KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
                )
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge(challenge)
                    .apply {
                        if (algorithm == KeyProperties.KEY_ALGORITHM_RSA) {
                            setKeySize(2048)
                            setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
                        }
                    }
                    .build()
                KeyPairGenerator.getInstance(algorithm, ANDROID_KEYSTORE).apply {
                    initialize(spec)
                    generateKeyPair()
                }
                keyStore.getCertificateChain(alias)?.mapNotNull { it as? X509Certificate }
                    ?: emptyList()
            } catch (e: Throwable) {
                chainLog("alg=$label generationFailed=${e.javaClass.name}: ${e.message}")
                return
            }

            chainLog("alg=$label chainLen=${chain.size}")
            if (chain.isEmpty()) return

            chain.forEachIndexed { i, cert ->
                val selfSigned = isSelfSigned(cert)
                val isCa = cert.basicConstraints >= 0
                val underNext = if (i + 1 < chain.size) {
                    runCatching { cert.verify(chain[i + 1].publicKey); true }.getOrDefault(false)
                        .toString()
                } else {
                    "n/a(top)"
                }
                chainLog(
                    "alg=$label cert[$i] keyAlg=${cert.publicKey.algorithm} " +
                        "sigAlg=${cert.sigAlgName} selfSigned=$selfSigned isCa=$isCa " +
                        "basicConstraints=${cert.basicConstraints} verifiesUnderNext=$underNext"
                )
            }

            val top = chain.last()
            chainLog("alg=$label topSubject=${top.subjectX500Principal.name}")

            val googleKeys = AttestationAnalysis.anchorKeyEncodings(AttestationRoots.pinnedRoots)
            val softwareKeys = AttestationAnalysis.anchorKeyEncodings(SoftwareAttestationRoots.roots)
            chainLog(
                "alg=$label classifyRoot=" +
                    CompanionAlgorithmCheck.classifyRoot(top, googleKeys, softwareKeys)
            )
            chainLog(
                "alg=$label chainAnchorsToPinnedRoot=" +
                    AttestationAnalysis.chainAnchorsToPinnedRoot(chain, AttestationRoots.pinnedRoots)
            )
            chainLog(
                "alg=$label unanchoredChainIsReportOnly=" +
                    KeyAttestationProbe.unanchoredChainIsReportOnly(chain, googleKeys, softwareKeys)
            )
            chainLog(
                "alg=$label chainSignaturesBroken=${AttestationAnalysis.chainSignaturesBroken(chain)} " +
                    "chainHasNonCaIssuer=${AttestationAnalysis.chainHasNonCaIssuer(chain)}"
            )

            val ext = chain[0].getExtensionValue(AttestationAnalysis.ATTESTATION_OID)
            if (ext == null) {
                chainLog("alg=$label leafAttestationExtension=null")
                return
            }
            dumpRecord(label, ext)
        } catch (e: Throwable) {
            chainLog("alg=$label dumpFailed=${e.javaClass.name}: ${e.message}")
        } finally {
            runCatching { if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias) }
        }
    }

    private fun dumpRecord(label: String, ext: ByteArray) {
        // The app's own parsers.
        chainLog(
            "alg=$label app.attestationVersion=${AttestationAnalysis.parseAttestationVersion(ext)} " +
                "app.attestationSecurityLevel=${AttestationAnalysis.parseAttestationSecurityLevel(ext)} " +
                "app.keymasterVersion=${AttestationAnalysis.parseKeymasterVersion(ext)} " +
                "app.keymasterSecurityLevel=${AttestationAnalysis.parseKeyMintSecurityLevel(ext)}"
        )
        chainLog(
            "alg=$label app.hw.osVersion=${AttestationAnalysis.parseHardwareEnforcedInteger(ext, TAG_OS_VERSION)} " +
                "app.hw.osPatchLevel=${AttestationAnalysis.parseHardwareEnforcedInteger(ext, AttestationAnalysis.TAG_OS_PATCH_LEVEL)} " +
                "app.hw.vendorPatchLevel=${AttestationAnalysis.parseHardwareEnforcedInteger(ext, AttestationAnalysis.TAG_VENDOR_PATCH_LEVEL)} " +
                "app.hw.bootPatchLevel=${AttestationAnalysis.parseHardwareEnforcedInteger(ext, AttestationAnalysis.TAG_BOOT_PATCH_LEVEL)}"
        )
        val rot = AttestationAnalysis.parseRootOfTrust(ext)
        chainLog(
            "alg=$label app.hw.rootOfTrust=${if (rot == null) "null" else "present"} " +
                "app.hw.deviceLocked=${rot?.deviceLocked} " +
                "app.hw.verifiedBootState=${rot?.verifiedBootState} " +
                "app.hw.bootHashLen=${AttestationAnalysis.parseVerifiedBootHash(ext)?.size}"
        )
        chainLog(
            "alg=$label app.hwTags=${AttestationAnalysis.hardwareEnforcedTags(ext)} " +
                "app.swTags=${AttestationAnalysis.softwareEnforcedTags(ext)}"
        )

        // Test-side DER walk, for what the app has no parser for: integers and
        // the root of trust in the software-enforced list, and the boot key
        // length in either list.
        val lists = runCatching { authorizationLists(ext) }.getOrNull()
        if (lists == null) {
            chainLog("alg=$label test.authorizationLists=null")
            return
        }
        for ((name, list) in listOf("sw" to lists.first, "hw" to lists.second)) {
            val ints = listOf(
                "osVersion" to TAG_OS_VERSION,
                "osPatchLevel" to AttestationAnalysis.TAG_OS_PATCH_LEVEL,
                "vendorPatchLevel" to AttestationAnalysis.TAG_VENDOR_PATCH_LEVEL,
                "bootPatchLevel" to AttestationAnalysis.TAG_BOOT_PATCH_LEVEL,
            ).joinToString(" ") { (n, t) -> "test.$name.$n=${runCatching { intIn(list, t) }.getOrNull()}" }
            chainLog("alg=$label $ints")
            val rotDesc = runCatching { rootOfTrustIn(list) }.getOrElse { "parseError:${it.javaClass.simpleName}" }
            chainLog("alg=$label test.$name.rootOfTrust=$rotDesc")
        }
    }

    private fun dumpMounts() {
        val lines = try {
            File("/proc/self/mountinfo").readLines()
        } catch (e: Throwable) {
            Log.i(MOUNTS_TAG, "readFailed=${e.javaClass.name}: ${e.message}")
            return
        }
        Log.i(MOUNTS_TAG, "BEGIN lines=${lines.size}")
        for (line in lines) {
            if (line.length <= MAX_LOG) {
                Log.i(MOUNTS_TAG, line)
            } else {
                var start = 0
                while (start < line.length) {
                    val end = minOf(line.length, start + MAX_LOG)
                    val more = end < line.length
                    Log.i(MOUNTS_TAG, line.substring(start, end) + if (more) CONT else "")
                    start = end
                }
            }
        }
        Log.i(MOUNTS_TAG, "END")
    }

    // --- minimal DER walker, test-side only ---

    private class Tlv(val tagClass: Int, val constructed: Boolean, val tagNo: Int, val content: ByteArray)

    private fun readAll(buf: ByteArray): List<Tlv> {
        val out = ArrayList<Tlv>()
        var p = 0
        while (p < buf.size) {
            val first = buf[p++].toInt() and 0xFF
            var tagNo = first and 0x1F
            if (tagNo == 0x1F) {
                tagNo = 0
                while (true) {
                    val b = buf[p++].toInt() and 0xFF
                    tagNo = (tagNo shl 7) or (b and 0x7F)
                    if (b and 0x80 == 0) break
                }
            }
            var len = buf[p++].toInt() and 0xFF
            if (len and 0x80 != 0) {
                val n = len and 0x7F
                len = 0
                repeat(n) { len = (len shl 8) or (buf[p++].toInt() and 0xFF) }
            }
            out.add(Tlv(first shr 6, first and 0x20 != 0, tagNo, buf.copyOfRange(p, p + len)))
            p += len
        }
        return out
    }

    /** (softwareEnforced, hardwareEnforced) contents. */
    private fun authorizationLists(ext: ByteArray): Pair<List<Tlv>, List<Tlv>> {
        val octet = readAll(ext).single()
        val keyDescription = readAll(octet.content).single()
        val children = readAll(keyDescription.content)
        return readAll(children[6].content) to readAll(children[7].content)
    }

    private fun intIn(list: List<Tlv>, tagNo: Int): Long? {
        val entry = list.firstOrNull { it.tagClass == 2 && it.tagNo == tagNo } ?: return null
        val inner = readAll(entry.content).single()
        if (inner.tagNo != 2) return null
        var v = 0L
        for (b in inner.content) v = (v shl 8) or (b.toLong() and 0xFF)
        return v
    }

    private fun rootOfTrustIn(list: List<Tlv>): String {
        val entry = list.firstOrNull { it.tagClass == 2 && it.tagNo == TAG_ROOT_OF_TRUST }
            ?: return "absent"
        val seq = readAll(entry.content).single()
        val f = readAll(seq.content)
        val bootKeyLen = f.getOrNull(0)?.content?.size
        val locked = f.getOrNull(1)?.content?.firstOrNull()?.let { (it.toInt() and 0xFF) != 0 }
        val state = f.getOrNull(2)?.content?.firstOrNull()?.let { it.toInt() and 0xFF }
        val hashLen = f.getOrNull(3)?.content?.size
        return "present fields=${f.size} bootKeyLen=$bootKeyLen deviceLocked=$locked " +
            "verifiedBootState=$state bootHashLen=$hashLen"
    }

    private fun isSelfSigned(cert: X509Certificate): Boolean = runCatching {
        if (cert.issuerX500Principal != cert.subjectX500Principal) return false
        cert.verify(cert.publicKey)
        true
    }.getOrDefault(false)

    private companion object {
        const val CHAIN_TAG = "PIFD_CHAIN"
        const val MOUNTS_TAG = "PIFD_MOUNTS"
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val TAG_OS_VERSION = 705
        const val TAG_ROOT_OF_TRUST = 704
        const val MAX_LOG = 3500
        const val CONT = " <<CONT>>"
    }
}
