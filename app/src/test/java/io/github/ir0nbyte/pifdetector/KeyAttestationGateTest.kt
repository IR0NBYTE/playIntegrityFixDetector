package io.github.ir0nbyte.pifdetector

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.cert.X509Certificate

/**
 * Gate 3, the chain that is neither software nor anchored to a pinned Google
 * root. Two shapes are reported rather than convicted. One is a chain whose
 * top is a self-signed root this build does not recognise: a root Google adds
 * with a new key, or an OEM attesting to its own root, looks exactly like
 * that, and the project rule is that an unrecognised root must not read as a
 * forgery. The other is a chain that ends in the AOSP software root under a
 * record claiming a secure environment, which a stock Huawei EVE-LX9 produced
 * on 2026-12-06.
 */
class KeyAttestationGateTest {

    private val year2024 = 1_704_067_200_000L
    private val year2030 = 1_893_456_000_000L

    private val googleKey = ChainValidityTest.StubKey("google-root")
    private val softwareKey = ChainValidityTest.StubKey("aosp-software-root")
    private val googleKeys = AttestationAnalysis.anchorKeyEncodings(
        listOf(cert("CN=google", googleKey, selfSigned = true))
    )
    private val softwareKeys = AttestationAnalysis.anchorKeyEncodings(
        listOf(cert("CN=aosp", softwareKey, selfSigned = true))
    )

    private val leaf = cert("CN=leaf", ChainValidityTest.StubKey("leaf"))

    private fun cert(
        subject: String,
        key: java.security.PublicKey = ChainValidityTest.StubKey(subject),
        selfSigned: Boolean = false,
        verifies: Boolean = true,
    ): X509Certificate =
        ChainValidityTest.StubCert(subject, year2024, year2030, key, selfSigned, verifies)

    private fun reportOnly(chain: List<X509Certificate>) =
        KeyAttestationProbe.unanchoredChainIsReportOnly(chain, googleKeys, softwareKeys)

    @Test
    fun anUnrecognisedSelfSignedRootIsReportedNotConvicted() {
        val oemRoot = cert("CN=some OEM root", selfSigned = true)
        assertTrue(reportOnly(listOf(leaf, oemRoot)))
        assertTrue(reportOnly(listOf(leaf, cert("CN=batch"), oemRoot)))
    }

    private fun softwareRooted(chain: List<X509Certificate>) =
        KeyAttestationProbe.unanchoredChainEndsInSoftwareRoot(chain, googleKeys, softwareKeys)

    /**
     * The AOSP software root under a record that does not say software is the
     * second report-only shape. It is not the unrecognised one, so the two
     * questions never both answer yes for one chain.
     */
    @Test
    fun anAospSoftwareRootUnderAHardwareClaimIsReportedNotConvicted() {
        val aosp = cert("CN=aosp instance", softwareKey, selfSigned = true)
        assertFalse(reportOnly(listOf(leaf, aosp)))
        assertTrue(softwareRooted(listOf(leaf, aosp)))
        // The shape the handset produced: leaf, intermediate, root.
        assertTrue(softwareRooted(listOf(leaf, cert("CN=intermediate"), aosp)))
    }

    @Test
    fun onlyTheAospRootItselfIsTheSecondShape() {
        val oemRoot = cert("CN=some OEM root", selfSigned = true)
        assertFalse("an unrecognised root is the other shape", softwareRooted(listOf(leaf, oemRoot)))
        assertFalse(
            "carrying the AOSP key without being its root",
            softwareRooted(listOf(leaf, cert("CN=borrowed key", softwareKey))),
        )
        assertFalse(
            "naming itself without verifying under its own key",
            softwareRooted(
                listOf(leaf, cert("CN=fake", softwareKey, selfSigned = true, verifies = false))
            ),
        )
        assertFalse(
            "a pinned Google root",
            softwareRooted(listOf(leaf, cert("CN=google instance", googleKey, selfSigned = true))),
        )
        assertFalse(
            "a lone certificate is the attested key, never a root",
            softwareRooted(listOf(cert("CN=aosp instance", softwareKey, selfSigned = true))),
        )
        assertFalse(softwareRooted(emptyList()))
    }

    /** What is left for 1203: a chain that does not end in a root at all. */
    @Test
    fun aChainWithNoRootIsNeitherShape() {
        val dangling = listOf(leaf, cert("CN=dangling intermediate"))
        assertFalse(reportOnly(dangling))
        assertFalse(softwareRooted(dangling))
    }

    @Test
    fun aTopThatIsNotSelfSignedStaysAnAnomaly() {
        assertFalse(reportOnly(listOf(leaf, cert("CN=dangling intermediate"))))
    }

    @Test
    fun aTopThatNamesItselfButDoesNotVerifyUnderItsOwnKeyStaysAnAnomaly() {
        val fake = cert("CN=fake root", selfSigned = true, verifies = false)
        assertFalse(reportOnly(listOf(leaf, fake)))
    }

    /** A lone certificate is the attested key itself, never a root. */
    @Test
    fun aSingleCertificateChainStaysAnAnomaly() {
        assertFalse(reportOnly(listOf(cert("CN=lone", selfSigned = true))))
        assertFalse(reportOnly(emptyList()))
    }

    /** A keystore that does not echo its challenge is a finding under any root. */
    @Test
    fun aReportOnlyChainStillAnswersForTheChallenge() {
        assertEquals(
            KeyAttestationProbe.REASON_CHALLENGE_MISMATCH,
            KeyAttestationProbe.unanchoredChainReason(reportOnly = true, challengeMismatched = true),
        )
        assertEquals(null, KeyAttestationProbe.unanchoredChainReason(true, false))
        assertEquals(
            KeyAttestationProbe.REASON_NEITHER_SOFTWARE_NOR_ANCHORED,
            KeyAttestationProbe.unanchoredChainReason(false, false),
        )
        assertEquals(
            KeyAttestationProbe.REASON_NEITHER_SOFTWARE_NOR_ANCHORED,
            KeyAttestationProbe.unanchoredChainReason(false, true),
        )
    }

    @Test
    fun aRecognisedGoogleRootIsNotThisCase() {
        val google = cert("CN=google instance", googleKey, selfSigned = true)
        assertFalse(reportOnly(listOf(leaf, google)))
    }

    // ---- the row -----------------------------------------------------------

    private fun anomalyRow(bitmask: Int, rootUnrecognised: Boolean) =
        DetectionResult.fromBitmask(bitmask, rootUnrecognised = rootUnrecognised)
            .single { it.flag == DetectionResult.DETECTION_ATTEST_ANOMALY }

    @Test
    fun anUnrecognisedRootRendersAsUnverifiable() {
        val row = anomalyRow(0, rootUnrecognised = true)
        assertEquals(CheckState.UNVERIFIABLE, row.state)
        assertFalse(row.detected)
        assertTrue(row.detail!!.contains("does not recognise"))
        assertTrue(row.detail!!.contains("nothing in the record was judged"))
    }

    @Test
    fun anUnrecognisedRootNeverSoftensADetectedRow() {
        val row = anomalyRow(DetectionResult.DETECTION_ATTEST_ANOMALY, rootUnrecognised = true)
        assertEquals(CheckState.DETECTED, row.state)
    }

    private fun softwareRootRow(bitmask: Int) =
        DetectionResult.fromBitmask(bitmask, softwareRootUnderHardwareClaim = true)
            .single { it.flag == DetectionResult.DETECTION_ATTEST_ANOMALY }

    @Test
    fun theSoftwareRootShapeRendersAsUnverifiableInItsOwnWords() {
        val row = softwareRootRow(0)
        assertEquals(CheckState.UNVERIFIABLE, row.state)
        assertFalse(row.detected)
        assertTrue(row.detail!!.contains("AOSP software attestation root"))
        assertTrue(row.detail!!.contains("never given a Google key"))
        assertTrue(row.detail!!.contains("nothing in the record was judged"))
        assertFalse(row.detail!!.contains("does not recognise"))
    }

    @Test
    fun theSoftwareRootShapeNeverSoftensADetectedRow() {
        assertEquals(
            CheckState.DETECTED,
            softwareRootRow(DetectionResult.DETECTION_ATTEST_ANOMALY).state,
        )
    }

    @Test
    fun theSoftwareRootShapeTouchesNoOtherRow() {
        val with = DetectionResult.fromBitmask(0, softwareRootUnderHardwareClaim = true)
        val without = DetectionResult.fromBitmask(0)
        assertEquals(
            without.filter { it.flag != DetectionResult.DETECTION_ATTEST_ANOMALY },
            with.filter { it.flag != DetectionResult.DETECTION_ATTEST_ANOMALY },
        )
    }

    /**
     * The card a stock phone of this shape shows. The probe returns from the
     * root gate with every verdict at its default, so this builds the rows
     * from exactly that outcome: nothing is a finding, and the key attestation
     * row and the revocation row are all a reader is asked to review.
     */
    @Test
    fun theSoftwareRootShapeLeavesTwoRowsToReviewAndNoFinding() {
        val outcome = KeyAttestationProbe.ProbeOutcome(
            0, RevocationStatus.NOT_EVALUATED, softwareRootUnderHardwareClaim = true,
        )
        val rows = DetectionResult.fromBitmask(
            outcome.mask, outcome.revocation, outcome.crossSource, outcome.validity,
            outcome.versions, outcome.shape, outcome.moduleHash, outcome.reasons,
            outcome.rootUnrecognised, outcome.softwareRootUnderHardwareClaim,
        )
        assertTrue(rows.none { it.state.isFinding })
        assertEquals(
            setOf(
                DetectionResult.DETECTION_ATTEST_ANOMALY,
                DetectionResult.DETECTION_ATTEST_REVOKED,
            ),
            rows.filter { it.state.needsReview }.map { it.flag }.toSet(),
        )
    }

    @Test
    fun withoutTheFlagTheRowIsUnchanged() {
        assertEquals(CheckState.CLEAN, anomalyRow(0, rootUnrecognised = false).state)
    }

    @Test
    fun theFlagTouchesNoOtherRow() {
        val with = DetectionResult.fromBitmask(0, rootUnrecognised = true)
        val without = DetectionResult.fromBitmask(0)
        assertEquals(
            without.filter { it.flag != DetectionResult.DETECTION_ATTEST_ANOMALY },
            with.filter { it.flag != DetectionResult.DETECTION_ATTEST_ANOMALY },
        )
    }

    // ---- what drives 1205 and 1206 ----------------------------------------

    @Test
    fun onlyStructuralRootHidingDrivesTheBootContradiction() {
        for (code in listOf(901, 902, 903, 905, 906)) {
            assertTrue("$code", KeyAttestationProbe.deviceTampered(listOf(201, code)))
        }
        assertFalse(
            "904 is a mapping-count heuristic",
            KeyAttestationProbe.deviceTampered(listOf(904))
        )
        assertFalse(KeyAttestationProbe.deviceTampered(emptyList()))
        assertFalse(KeyAttestationProbe.deviceTampered(listOf(501, 504, 1206)))
    }

    /**
     * A ROOT_HIDER code that is in neither set fails here, so adding a 9xx arm
     * forces someone to say whether it is structural evidence.
     */
    @Test
    fun everyRootHiderCodeIsClassifiedAsStructuralOrHeuristic() {
        val rootHider = ReasonCodes.knownCodes
            .filter { ReasonCodes.flagOf(it) == DetectionResult.DETECTION_ROOT_HIDER }
            .toSet()
        val structural = KeyAttestationProbe.STRUCTURAL_ROOT_HIDER_REASONS
        val heuristic = KeyAttestationProbe.HEURISTIC_ROOT_HIDER_REASONS
        assertEquals(setOf(904), heuristic)
        assertEquals("a code cannot be both", emptySet<Int>(), structural intersect heuristic)
        assertEquals(
            "ROOT_HIDER codes with no 1205 decision",
            emptySet<Int>(),
            rootHider - structural - heuristic,
        )
        assertEquals(
            "a classified code that is not a ROOT_HIDER code",
            emptySet<Int>(),
            (structural + heuristic) - rootHider,
        )
    }

    @Test
    fun propertiesClaimLockedOnlyWhenTheEngineReported() {
        assertTrue(KeyAttestationProbe.propertiesClaimLocked(0, nativeReported = true))
        assertFalse(
            "a silent engine is not a claim",
            KeyAttestationProbe.propertiesClaimLocked(0, nativeReported = false)
        )
        assertFalse(
            KeyAttestationProbe.propertiesClaimLocked(
                DetectionResult.DETECTION_BOOTLOADER, nativeReported = true
            )
        )
    }
}
