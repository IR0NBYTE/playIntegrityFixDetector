package io.github.ir0nbyte.pifdetector

import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Log
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

data class DetectionReport(
    val bitmask: Int,
    val revocation: RevocationStatus,
    val crossSource: AttestationAnalysis.CrossSourceVerdict? = null,
    val validity: ValidityStatus? = null,
    val versions: VersionBounds.Verdict? = null,
    val shape: RecordShape.Verdict? = null,
    val moduleHash: ModuleHash.Status? = null,
    val companionAlgorithm: CompanionAlgorithmCheck.Verdict? = null,

    /**
     * Reason codes naming which sub-probe set a bit, from the native engine,
     * the key attestation probe, the active attestation probe, the keystore
     * boundary probe, the attested identity probe, the StrongBox probe, the
     * companion algorithm probe and the app zygote probe. Advisory: a bit
     * with no reason is still set, so an unwired check simply reports nothing
     * extra.
     */
    val reasons: List<Int> = emptyList(),

    /**
     * The passive chain verified but ended in a self-signed root this build
     * does not recognise. Renders the Key Attestation row as unverifiable.
     */
    val rootUnrecognised: Boolean = false,

    /**
     * The passive chain verified and ended in the AOSP software attestation
     * root under a record claiming a secure environment. Also renders the Key
     * Attestation row as unverifiable, with its own wording.
     */
    val softwareRootUnderHardwareClaim: Boolean = false,

    /** What the device claimed to be during this run, for the report header. */
    val presentation: DeviceIdentity.Presentation = DeviceIdentity.UNKNOWN,
)

class DetectionRunner {
    private val executor: ExecutorService = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val cancelled = AtomicBoolean(false)
    private val attestationProbe = KeyAttestationProbe()
    private val activeAttestationProbe = ActiveAttestationProbe()
    private val boundaryProbe = KeystoreBoundaryProbe()
    private val identityProbe = AttestedIdentityProbe()
    private val strongBoxProbe = StrongBoxProbe()
    private val companionAlgorithmProbe = CompanionAlgorithmProbe()
    private val appZygoteProbe = AppZygoteProbe()

    fun runCheck(
        context: Context,
        onlineRefreshEnabled: Boolean,
        onResult: (DetectionReport) -> Unit,
    ) {
        val appContext = context.applicationContext
        executor.execute {
            // A null or empty array means the engine could not report. Treat
            // it as a clean mask with no reasons rather than guessing.
            val rawEngine = isIntegrityTampered(appContext)
            val nativeReported = rawEngine != null && rawEngine.isNotEmpty()
            val engine = rawEngine ?: IntArray(1)
            val nativeMask = engine.firstOrNull() ?: 0
            val reasons = if (engine.size > 1) engine.drop(1) else emptyList()
            // Read once per run so both probes see the same identity.
            val presentation = DeviceIdentity.fromRuntime(appContext)
            val facts = deviceFacts()
            // Before the passive probe, so its boot contradiction arm sees a
            // mount reason the hider kept from this process. When the engine
            // did not report, the main side never looked, and nothing is
            // compared.
            val appZygote = if (nativeReported) {
                appZygoteProbe.probe(appContext, reasons)
            } else {
                AppZygoteCheck.CLEAN
            }
            val passive = attestationProbe.probe(
                nativeMask or appZygote.mask, reasons + appZygote.reasons, nativeReported,
                onlineRefreshEnabled, appContext, facts, presentation,
            )

            // An unrecognised root, or the AOSP software root under a hardware
            // claim, is the same observation the active probe's own unanchored
            // arm would convict, so it counts as already explained rather than
            // as a clean passive run.
            val active = activeAttestationProbe.probe(
                passive.mask != 0 || passive.rootUnrecognised ||
                    passive.softwareRootUnderHardwareClaim,
                presentation,
            )
            val boundary = boundaryProbe.probe()
            val identity = identityProbe.probe()
            val strongBox = strongBoxProbe.probe(appContext)
            val companionAlgorithm = companionAlgorithmProbe.probe()
            val report = DetectionReport(
                bitmask = nativeMask or appZygote.mask or passive.mask or active.mask or
                    boundary.mask or identity.mask or strongBox.mask or companionAlgorithm.mask,
                revocation = passive.revocation,
                crossSource = passive.crossSource,
                validity = passive.validity,
                versions = passive.versions,
                shape = passive.shape,
                moduleHash = passive.moduleHash,
                companionAlgorithm = companionAlgorithm.verdict,
                reasons = reasons + appZygote.reasons + passive.reasons + active.reasons +
                    boundary.reasons +
                    identity.reasons + strongBox.reasons + companionAlgorithm.reasons,
                presentation = presentation,
                rootUnrecognised = passive.rootUnrecognised,
                softwareRootUnderHardwareClaim = passive.softwareRootUnderHardwareClaim,
            )
            mainHandler.post {
                if (!cancelled.get()) onResult(report)
            }
        }
    }

    fun shutdown() {
        cancelled.set(true)
        executor.shutdownNow()
    }

    /**
     * Element 0 is the bitmask; everything after it is a reason code naming the
     * sub-probe that set one of the bits. Returning both from one call keeps
     * the reasons tied to the run that produced them.
     */
    private external fun isIntegrityTampered(context: Context): IntArray?

    private external fun nativeAllFlagsMask(): Int

    private external fun nativeSelfTest(): Int

    private external fun nativeDeviceFacts(): Array<String>

    /** Falls back to EMPTY on any failure, so a missing fact never flags. */
    fun deviceFacts(): AttestationAnalysis.DeviceFacts {
        return try {
            val raw = nativeDeviceFacts()
            if (raw.size < DEVICE_FACT_COUNT) return AttestationAnalysis.DeviceFacts.EMPTY
            AttestationAnalysis.DeviceFacts(
                systemSecurityPatch = raw[0].ifBlank { null },
                vendorSecurityPatch = raw[1].ifBlank { null },
                vbmetaDigestHex = raw[2].ifBlank { null },
                vbmetaHashAlg = raw[3].ifBlank { null },
                bootTimeSecurityPatch = bootTimeSecurityPatch(),
            )
        } catch (e: Throwable) {
            Log.w(TAG, "device facts unavailable", e)
            AttestationAnalysis.DeviceFacts.EMPTY
        }
    }

    /**
     * The security patch level as the runtime read it when it started. The
     * native facts above are live property reads; this one is the Build
     * constant, which nothing writing to the property area after boot can
     * change. Null when Build holds nothing, so a missing value never flags.
     */
    private fun bootTimeSecurityPatch(): String? {
        return try {
            Build.VERSION.SECURITY_PATCH?.ifBlank { null }
        } catch (_: Throwable) {
            null
        }
    }

    fun malformedPropertyLiterals(): Int = try {
        nativeSelfTest()
    } catch (e: UnsatisfiedLinkError) {
        Log.e(TAG, "nativeSelfTest not bound", e)
        -1
    }

    fun verifyFlagsInSync(kotlinMask: Int): Boolean {
        return try {
            nativeAllFlagsMask() == kotlinMask
        } catch (e: UnsatisfiedLinkError) {
            Log.e(TAG, "nativeAllFlagsMask not bound", e)
            false
        }
    }

    companion object {
        private const val TAG = "DetectionRunner"
        private const val DEVICE_FACT_COUNT = 4

        val isAvailable: Boolean = try {
            System.loadLibrary("pifdetector")
            true
        } catch (e: UnsatisfiedLinkError) {
            Log.e(TAG, "Failed to load libpifdetector.so", e)
            false
        }
    }
}
