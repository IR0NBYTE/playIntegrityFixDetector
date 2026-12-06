package io.github.ir0nbyte.pifdetector

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.X509Certificate

class KeyAttestationProbe {
    private val statusClient = AttestationStatusClient()

    private class AttestedKey(val chain: List<X509Certificate>, val challenge: ByteArray)

    data class ProbeOutcome(
        val mask: Int,
        val revocation: RevocationStatus,
        val crossSource: AttestationAnalysis.CrossSourceVerdict =
            AttestationAnalysis.CrossSourceVerdict.NOT_EVALUATED,
        val validity: ValidityStatus = ValidityStatus.NOT_EVALUATED,
        val versions: VersionBounds.Verdict = VersionBounds.Verdict.NOT_EVALUATED,
        val shape: RecordShape.Verdict = RecordShape.Verdict.NOT_EVALUATED,
        val moduleHash: ModuleHash.Status = ModuleHash.Status.NOT_APPLICABLE,
        /**
         * Which arm set [DetectionResult.DETECTION_ATTEST_ANOMALY]. Every other
         * bit this probe can set already names itself through the verdict
         * objects above, which the row renders in full; the anomaly bit had
         * nothing, so it lit the Key Attestation row with no line under it.
         * Measured on an SM-A065F whose bootloader properties are spoofed
         * green: the probe set the bit and the report could not say why.
         */
        val reasons: List<Int> = emptyList(),
        /**
         * The chain verifies end to end but ends in a self-signed root this
         * build does not recognise, so nothing in the record was judged.
         * Reported, never a finding: see [unanchoredChainIsReportOnly].
         */
        val rootUnrecognised: Boolean = false,
        /**
         * The chain verifies end to end and ends in the AOSP software
         * attestation root, while the record claims a secure environment.
         * Reported, never a finding: a stock handset whose secure environment
         * was never given a Google key reads exactly this way. See
         * [unanchoredChainEndsInSoftwareRoot].
         */
        val softwareRootUnderHardwareClaim: Boolean = false,
    )

    /**
     * The probe runs in two parts.
     *
     * The trust gates come first and return immediately, because nothing below
     * them may read fields out of a chain whose crypto or anchoring did not
     * hold. Everything after them accumulates into one mask instead of
     * returning, so a device that trips one finding still gets every other check
     * evaluated. The previous version returned on the first finding, which meant
     * revocation, sitting last, never ran on any device that tripped an earlier
     * check.
     */
    /**
     * @param nativeReasons the engine's reason codes for this run. Reason 1205
     *   is driven only by the structural root-hider codes among them.
     * @param nativeReported whether the engine returned anything at all. A
     *   null or empty engine array is absence of evidence, and must not be
     *   read as boot properties claiming a locked device.
     */
    fun probe(
        nativeBitmask: Int,
        nativeReasons: List<Int>,
        nativeReported: Boolean,
        onlineRefreshEnabled: Boolean,
        context: Context,
        facts: AttestationAnalysis.DeviceFacts,
        presentation: DeviceIdentity.Presentation,
    ): ProbeOutcome {
        return try {
            val attested = generateAttestedChain() ?: return clean()
            val chain = attested.chain
            if (chain.isEmpty()) return clean()

            // Trust gates. These stay hard early returns.
            if (AttestationAnalysis.chainSignaturesBroken(chain))
                return anomaly(REASON_CHAIN_SIGNATURE_BROKEN)
            if (AttestationAnalysis.chainHasNonCaIssuer(chain))
                return anomaly(REASON_CHAIN_NON_CA_ISSUER)

            val extValue = chain[0].getExtensionValue(AttestationAnalysis.ATTESTATION_OID)
                ?: return clean()

            val securityLevel = AttestationAnalysis.parseAttestationSecurityLevel(extValue)
            val softwareBacked = securityLevel == AttestationAnalysis.SECURITY_LEVEL_SOFTWARE
            val hardwareBacked =
                securityLevel == AttestationAnalysis.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
                    securityLevel == AttestationAnalysis.SECURITY_LEVEL_STRONGBOX

            val googleAnchored =
                AttestationAnalysis.chainAnchorsToPinnedRoot(chain, AttestationRoots.pinnedRoots)
            if (!softwareBacked && !googleAnchored) {
                // A chain that holds together and ends in a self-signed root
                // this build has never seen is reported, not convicted. The
                // pinned set is only as complete as the day it was assembled:
                // a root Google adds with a new key, or an OEM that attests to
                // its own root, must not read as a forgery.
                //
                // The AOSP software root under a record that does not say
                // software is reported too. It was convicted until a stock,
                // locked Huawei EVE-LX9 produced it: no Google services, a
                // Keymaster 3 secure environment that was never given a Google
                // key and signs with the AOSP one while writing
                // TRUSTED_ENVIRONMENT in the record. A simulator running on the
                // AOSP keybox it ships with reads the same way, and nothing in
                // the chain tells the two apart.
                //
                // What stays 1203 is a chain that does not end in a root at
                // all: a top that is not self-signed, or a lone certificate. A
                // keystore that does not echo the challenge it was given is a
                // finding under any root, so both report-only shapes still
                // answer for 1204.
                val googleKeys =
                    AttestationAnalysis.anchorKeyEncodings(AttestationRoots.pinnedRoots)
                val softwareKeys =
                    AttestationAnalysis.anchorKeyEncodings(SoftwareAttestationRoots.roots)
                val unrecognised = unanchoredChainIsReportOnly(chain, googleKeys, softwareKeys)
                val softwareRooted = !unrecognised &&
                    unanchoredChainEndsInSoftwareRoot(chain, googleKeys, softwareKeys)
                val reportOnly = unrecognised || softwareRooted
                val mismatched = reportOnly && AttestationAnalysis.challengeMismatch(
                    AttestationAnalysis.parseAttestationChallenge(extValue), attested.challenge
                )
                val reason = unanchoredChainReason(reportOnly, mismatched)
                    ?: return ProbeOutcome(
                        0, RevocationStatus.NOT_EVALUATED,
                        rootUnrecognised = unrecognised,
                        softwareRootUnderHardwareClaim = softwareRooted,
                    )
                return anomaly(reason)
            }

            val challenge = AttestationAnalysis.parseAttestationChallenge(extValue)
            if (AttestationAnalysis.challengeMismatch(challenge, attested.challenge)) {
                return anomaly(REASON_CHALLENGE_MISMATCH)
            }

            val rot = AttestationAnalysis.parseRootOfTrust(extValue)

            // Accumulate phase. Every check below runs regardless of the others.
            var mask = 0
            val anomalyReasons = mutableListOf<Int>()

            // A software-level chain is legitimate on an emulator, a GSI or an
            // AOSP build. It is not legitimate on something presenting as
            // production hardware with a hardware-backed keystore.
            // Anchoring is deliberately NOT part of this condition. A
            // Google-anchored chain that also claims software level is
            // self-contradictory on genuine hardware, and requiring
            // !googleAnchored left exactly that combination in a dead zone where
            // no check ran at all.
            if (softwareBacked && DeviceIdentity.presentsAsPhysicalHardware(presentation)) {
                mask = mask or DetectionResult.DETECTION_ATTEST_SOFTWARE
            }

            // A KeyMint simulator keeps its own record consistent but does not
            // also control the device's properties.
            //
            // strictPatchEquality turns on the arms where ANY disagreement is a
            // finding rather than only an attested level that is newer. The
            // locked-and-Verified terms are what exclude the GSI class: CTS
            // relaxes os-patch-level equality on a GSI image (b/168663786,
            // KeyAttestationTest.checkSystemPatchLevel) because a newer system
            // image over an older OEM vbmeta legitimately reads as older, and a
            // GSI requires an unlocked bootloader.
            val strictPatchEquality = rot != null &&
                rot.deviceLocked &&
                rot.verifiedBootState == AttestationAnalysis.VERIFIED_BOOT_STATE_VERIFIED &&
                DeviceIdentity.presentsAsPhysicalHardware(presentation)

            // A closed gate is reported as not evaluated, never as a pass: there
            // was no hardware-backed, Google-anchored chain to compare against.
            var crossSource = AttestationAnalysis.CrossSourceVerdict.NOT_EVALUATED
            if (hardwareBacked && googleAnchored) {
                val verdict =
                    AttestationAnalysis.crossSourceMismatch(extValue, facts, strictPatchEquality)
                crossSource = verdict
                if (verdict.anyMismatch) {
                    mask = mask or DetectionResult.DETECTION_ATTEST_CROSS_SOURCE
                }
            }

            // Revocation deliberately sets no detection bit.
            //
            // The published list revokes attestation batch keys, and a batch key
            // is shared by every handset in the production run it was
            // provisioned into. A leaked keybox therefore carries the same
            // serial on a spoofer's chain and on a stock, never-rooted phone
            // from that batch, and 26 of the current entries are SOFTWARE_FLAW,
            // which says the implementation is defective rather than that
            // anyone is spoofing. Flagging on the serial alone would mark those
            // genuine devices permanently. The outcome is reported on its own
            // row instead, where the user can weigh it.
            val revocation = evaluateRevocation(chain, googleAnchored, onlineRefreshEnabled, context)

            // Judged without trusting the device clock. Only an inverted window
            // sets a bit; an expired issuer is reported with the shared-batch
            // caveat, on the same reasoning that keeps revocation off the
            // verdict.
            val validity = ChainValidity.evaluate(
                chain = chain,
                pinnedRoots = AttestationRoots.pinnedRoots,
                anchored = googleAnchored,
                hardwareBacked = hardwareBacked,
                attestedPatchYearMonths = listOf(
                    AttestationAnalysis.normalizeAttestedPatchToYearMonth(
                        AttestationAnalysis.parseHardwareEnforcedInteger(
                            extValue, AttestationAnalysis.TAG_OS_PATCH_LEVEL
                        )
                    ),
                    AttestationAnalysis.normalizeAttestedPatchToYearMonth(
                        AttestationAnalysis.parseHardwareEnforcedInteger(
                            extValue, AttestationAnalysis.TAG_BOOT_PATCH_LEVEL
                        )
                    ),
                ),
                systemPatchYearMonth = AttestationAnalysis.normalizePropertyPatchToYearMonth(
                    facts.systemSecurityPatch
                ),
                nowMillis = System.currentTimeMillis(),
            )
            if (validity.isFinding) {
                mask = mask or DetectionResult.DETECTION_ATTEST_VALIDITY
            }

            // A reimplementation has to choose a version number. The platform
            // arm catches a choice the running release cannot produce; the
            // declared-HAL arm is reported only, because a vendor feature file
            // left behind by a mid-life TA upgrade reads the same way.
            val versions = VersionBounds.evaluate(
                attestationVersion = AttestationAnalysis.parseAttestationVersion(extValue),
                keymasterVersion = AttestationAnalysis.parseKeymasterVersion(extValue),
                securityLevel = securityLevel,
                declaredKeystoreFeatureVersion = presentation.keystoreFeatureVersion,
                sdkInt = presentation.sdkInt,
                releaseBuild = presentation.releaseBuild,
                presentsAsPhysicalHardware =
                    DeviceIdentity.presentsAsPhysicalHardware(presentation),
            )
            if (versions.isFinding) {
                mask = mask or DetectionResult.DETECTION_ATTEST_VERSION
            }

            // Shapes a one-field-per-tag encoder cannot produce. Tag order is
            // carried for the readout but never flagged: measured retail
            // devices emit descending lists.
            val shape = RecordShape.evaluate(
                hardwareTags = AttestationAnalysis.hardwareEnforcedTags(extValue),
                softwareTags = AttestationAnalysis.softwareEnforcedTags(extValue),
                attestationVersion = AttestationAnalysis.parseAttestationVersion(extValue),
                hardwareBacked = hardwareBacked,
                anchored = googleAnchored,
                haveTrustAnchors = AttestationRoots.pinnedRoots.isNotEmpty(),
            )
            if (shape.isFinding) {
                mask = mask or DetectionResult.DETECTION_ATTEST_SHAPE
            }

            // Corroboration only, never a finding: a staged mainline update
            // produces the same mismatch a wrong derivation does.
            val moduleHash = ModuleHash.evaluate(
                attestedModuleHash = AttestationAnalysis.parseAttestedModuleHash(extValue),
                platformModuleInfo = PlatformModuleInfo.read(context),
                keyMintVersion = AttestationAnalysis.parseKeymasterVersion(extValue),
                hardwareBacked = hardwareBacked,
                anchored = googleAnchored,
            )

            if (AttestationAnalysis.isBootContradiction(rot, deviceTampered(nativeReasons))) {
                mask = mask or DetectionResult.DETECTION_ATTEST_ANOMALY
                anomalyReasons.add(REASON_ROT_CONTRADICTS_TAMPERING)
            }

            val propertiesClaimLocked = propertiesClaimLocked(nativeBitmask, nativeReported)
            if (hardwareBacked && googleAnchored &&
                AttestationAnalysis.bootPropertiesContradictAttestation(rot, propertiesClaimLocked)
            ) {
                mask = mask or DetectionResult.DETECTION_ATTEST_ANOMALY
                anomalyReasons.add(REASON_BOOT_PROPERTIES_CONTRADICT_ROT)
            }

            ProbeOutcome(
                mask, revocation, crossSource, validity, versions, shape, moduleHash,
                reasons = anomalyReasons,
            )
        } catch (e: Throwable) {
            Log.w(TAG, "attestation probe failed; failing safe", e)
            clean()
        } finally {
            deleteKeyQuietly()
        }
    }

    private fun evaluateRevocation(
        chain: List<X509Certificate>,
        googleAnchored: Boolean,
        onlineRefreshEnabled: Boolean,
        context: Context,
    ): RevocationStatus {
        if (!googleAnchored) return RevocationStatus.NOT_APPLICABLE

        val serials = RevocationChecker.serialKeysForChain(chain, AttestationRoots.pinnedRoots)
        if (serials.isEmpty()) return RevocationStatus.NOT_APPLICABLE

        // The offline snapshot is loaded first so that a slow or hostile network
        // can never downgrade a snapshot-backed answer to UNVERIFIABLE.
        val snapshot = RevocationSnapshotLoader.load(context)
        val live = if (onlineRefreshEnabled) statusClient.fetchRevokedSerials() else null

        return RevocationChecker.evaluate(serials, snapshot, live)
    }

    private fun clean() = ProbeOutcome(0, RevocationStatus.NOT_EVALUATED)

    /**
     * A trust gate failed. Revocation was not looked at, which is not the same
     * as knowing the chain had no Google anchor, so the row must not claim it.
     */
    private fun anomaly(reason: Int) = ProbeOutcome(
        DetectionResult.DETECTION_ATTEST_ANOMALY,
        RevocationStatus.NOT_EVALUATED,
        reasons = listOf(reason),
    )

    private fun generateAttestedChain(): AttestedKey? {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

        if (keyStore.containsAlias(KEY_ALIAS)) keyStore.deleteEntry(KEY_ALIAS)

        val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge)
            .build()

        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        generator.initialize(spec)
        generator.generateKeyPair()

        val raw = keyStore.getCertificateChain(KEY_ALIAS) ?: return null
        return AttestedKey(raw.mapNotNull { it as? X509Certificate }, challenge)
    }

    private fun deleteKeyQuietly() {
        try {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(KEY_ALIAS)) keyStore.deleteEntry(KEY_ALIAS)
        } catch (_: Exception) {
        }
    }

    companion object {
        /**
         * Root-hider arms that observe a structure in the mount table: a tmpfs
         * over a read-only system partition (901), a bind mount rooted under
         * /adb (902), an overlay over /system with a writable layer (903), a
         * tmpfs named after a root solution (905), and one of 901, 902 or 905
         * seen only from this app's own isolated helper process (906). These
         * alone drive reason 1205.
         */
        val STRUCTURAL_ROOT_HIDER_REASONS: Set<Int> = setOf(901, 902, 903, 905, 906)

        /**
         * Root-hider arms that are counts or thresholds rather than structures.
         * 904 counts read-write-execute anonymous mappings against what ART
         * explains. A misfire there would otherwise become a second red row
         * that reads like hardware-backed proof while adding no evidence, so
         * these never drive 1205. Every ROOT_HIDER code has to sit in exactly
         * one of the two sets, and KeyAttestationGateTest fails the build when
         * a new one sits in neither, so a future 9xx code forces a decision.
         */
        val HEURISTIC_ROOT_HIDER_REASONS: Set<Int> = setOf(904)

        /** Whether the engine saw structural evidence of root hiding. */
        internal fun deviceTampered(nativeReasons: List<Int>): Boolean =
            nativeReasons.any { it in STRUCTURAL_ROOT_HIDER_REASONS }

        /**
         * The boot properties claim a locked device only when the engine
         * actually reported and its bootloader arm stayed silent. An engine
         * that returned nothing is not a claim about anything.
         */
        internal fun propertiesClaimLocked(nativeBitmask: Int, nativeReported: Boolean): Boolean =
            nativeReported && (nativeBitmask and DetectionResult.DETECTION_BOOTLOADER) == 0

        /**
         * Gate 3's split, pure so it is testable without AndroidKeyStore. Called
         * only for a chain whose signatures already verified link by link, whose
         * record does not say software, and which did not anchor to a pinned
         * Google root.
         *
         * True only when the top certificate is UNRECOGNISED by
         * [CompanionAlgorithmCheck.classifyRoot] AND is self-signed: its subject
         * equals its issuer and it verifies under its own key. A one-element
         * chain never qualifies, because its only certificate is the attested
         * key itself, which is not a root.
         */
        internal fun unanchoredChainIsReportOnly(
            chain: List<X509Certificate>,
            googleAnchorKeys: Set<List<Byte>>,
            softwareAnchorKeys: Set<List<Byte>>,
        ): Boolean {
            if (chain.size < 2) return false
            val top = chain.last()
            val origin = CompanionAlgorithmCheck.classifyRoot(
                top, googleAnchorKeys, softwareAnchorKeys
            )
            if (origin != CompanionAlgorithmCheck.RootOrigin.UNRECOGNISED) return false
            return isSelfSigned(top)
        }

        /**
         * Gate 3's second report-only shape, called under the same conditions.
         *
         * True only when the top certificate IS an AOSP software attestation
         * root, by [CompanionAlgorithmCheck.classifyRoot], and is self-signed.
         * The record under it does not say software, or the gate would not
         * have been reached. A one-element chain never qualifies.
         *
         * Measured on a stock Huawei EVE-LX9 on 2026-12-06, for an EC and an
         * RSA key alike: a three certificate chain ending in the AOSP root,
         * attestation version 2, both security levels TRUSTED_ENVIRONMENT, and
         * a root of trust in the hardware-enforced list saying locked and
         * verified. The AOSP attestation keys are public, so a simulator can
         * produce the same chain and this function cannot tell which it has.
         */
        internal fun unanchoredChainEndsInSoftwareRoot(
            chain: List<X509Certificate>,
            googleAnchorKeys: Set<List<Byte>>,
            softwareAnchorKeys: Set<List<Byte>>,
        ): Boolean {
            if (chain.size < 2) return false
            val top = chain.last()
            val origin = CompanionAlgorithmCheck.classifyRoot(
                top, googleAnchorKeys, softwareAnchorKeys
            )
            if (origin != CompanionAlgorithmCheck.RootOrigin.AOSP_SOFTWARE) return false
            return isSelfSigned(top)
        }

        /**
         * Gate 3's outcome once the two report-only shapes have been decided.
         * Null means report only. A chain that is not report-only stays 1203. A
         * report-only chain whose record does not echo the challenge it was
         * given is 1204: that needs no trusted root to be a finding.
         */
        internal fun unanchoredChainReason(reportOnly: Boolean, challengeMismatched: Boolean): Int? =
            when {
                !reportOnly -> REASON_NEITHER_SOFTWARE_NOR_ANCHORED
                challengeMismatched -> REASON_CHALLENGE_MISMATCH
                else -> null
            }

        private fun isSelfSigned(cert: X509Certificate): Boolean = runCatching {
            if (cert.issuerX500Principal != cert.subjectX500Principal) return false
            cert.verify(cert.publicKey)
            true
        }.getOrDefault(false)

        private const val TAG = "KeyAttestationProbe"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "pifd_attest_probe"

        /**
         * The six arms that set DETECTION_ATTEST_ANOMALY. Four are trust gates
         * that return before anything else is read, and two are contradictions
         * found during the accumulate phase. Append-only.
         */
        const val REASON_CHAIN_SIGNATURE_BROKEN = 1201
        const val REASON_CHAIN_NON_CA_ISSUER = 1202
        const val REASON_NEITHER_SOFTWARE_NOR_ANCHORED = 1203
        const val REASON_CHALLENGE_MISMATCH = 1204
        const val REASON_ROT_CONTRADICTS_TAMPERING = 1205
        const val REASON_BOOT_PROPERTIES_CONTRADICT_ROT = 1206

        val REASON_CODES: Set<Int> = setOf(
            REASON_CHAIN_SIGNATURE_BROKEN,
            REASON_CHAIN_NON_CA_ISSUER,
            REASON_NEITHER_SOFTWARE_NOR_ANCHORED,
            REASON_CHALLENGE_MISMATCH,
            REASON_ROT_CONTRADICTS_TAMPERING,
            REASON_BOOT_PROPERTIES_CONTRADICT_ROT,
        )
    }
}
