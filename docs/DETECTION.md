# Detection improvement plan

Companion to docs/PLAN.md, scoped to one question: what should the PIF Detector
check that it does not check today, ranked by evidence from the live bypass
ecosystem (September 2026). Every item is a defensive signal for an unprivileged
untrusted_app. Ground rules from SKILLS.md still hold: a check earns a place only
if it is deterministic, distinguishing, and cannot false-positive on genuine
hardware; restore before you delete; test on a real build before a commit.

## What the field research changed

The bypass stack converged this quarter and the detector's assumptions need to
move with it.

- The keystore half is now a KeyMint simulator by default (TEESimulator-RS, or
  TEESimulator / OhMyKeymint), orchestrated by Specter or AlwaysStrong, not
  hand-built TrickyStore certificates. Community guides posted in the last week
  name the same stack: KernelSU-Next or Magisk, ReZygisk or Zygisk Next, PIF
  Inject or Fork, a KeyMint simulator, Specter, HMA-OSS, and a SuSFS kernel.
- The detector's own package class is on the standard hide list. The community
  HMA / Hide-My-Applist template ships with the detector ecosystem's packages
  pre-listed: Duck Detector, key attestation viewers, Securify, Hunter, Holmes,
  RootBeer, and RASP SDK class names are all there. Our package is not on that
  public list yet, but it will be added the moment it gets traction, so package
  visibility manipulation is itself a signal to design for now.
- Revocation checking has a measurable lag. The orchestration modules run their
  own revocation checks against Google's public status list before serving a
  keybox, and they mark internally-known-bad keyboxes as softbanned well before
  those serials appear in Google's public list. So a keybox the community already
  treats as burned can still be absent from the public revocation feed the
  detector queries. Revocation is necessary but not sufficient: it catches the
  widely-shared and already-listed, not the freshly-rotated. Treat a clean
  revocation result as "not known-bad", never as "genuine".
- SELinux and AVC-log spoofing are routine setup steps in current guides, not
  advanced tricks. Any detector signal that reads SELinux enforce state or its
  own audit events is being actively countered and cannot be trusted alone.
- Emulators and even unmodified Android Studio AVDs are reportedly passing
  STRONG. The software-attestation anchoring exemption is a real false-negative
  surface and needs the cross-checks below so "software-backed" is not a free
  pass.

## Confirmed feasible

The cross-process approach that PLAN.md Phase E left as a spike is feasible for an
unprivileged app: the peer detector runs its TEE and keystore-grant probes from a
service declared `android:isolatedProcess="true"` in its own data module, no root
required. That removes the main risk from the highest-value new signal below.

## Ranked detection work

### D1. Revocation as a first-class, fail-closed signal (highest value)

This is the one signal that still discriminates against a KeyMint simulator today,
and in the current detector it is opt-in and fails open.

- Default the check on. Ship a bundled snapshot of the revocation list as a
  gzipped asset with its fetch date, refreshed monthly by CI. Query the network
  only to supplement the snapshot.
- More than two outcomes: verified, listed, and the several ways a run can reach
    no verdict. See docs/COVERAGE.md for the shipped set. A
  Google-anchored chain that could be checked against neither the snapshot nor the
  network is unverifiable and renders as a warning with the snapshot date, never
  as a pass. Today the null path is a silent pass.
- Query both encodings. The list mixes decimal-keyed and hex-keyed serials;
  look each serial up in both, which the existing analysis code already does for
  the manual path.
- State the limitation in the UI and in COVERAGE.md: revocation catches
  known-bad keyboxes, and there is a lag between a keybox being burned in
  practice and appearing in the public list. It is a floor, not a ceiling.

### D2. Cross-source attestation consistency (does not depend on the network)

A KeyMint simulator makes each field internally consistent, but the fields it
attests still have to agree with sources on the device it does not control
together.

- Patch level: parse osPatchLevel, vendorPatchLevel and bootPatchLevel from the
  attestation extension and compare with the system and vendor security-patch
  properties, normalized to year-month. A simulator that changes only attestation
  drifts from the properties on most installs. Gate on a hardware-backed,
  Google-anchored chain. Validate against the genuine-device corpus first: some
  OEMs legitimately report vendor lagging system, and date formats differ across
  partitions.
- Verified-boot hash: compare the attested verifiedBootHash with the runtime
  vbmeta digest when both are present and the chain is hardware-backed and
  anchored. Current simulators keep these in sync deliberately, but an unlocked
  device driving an older module does not always, and the field guides carry a
  standard fix for exactly this mismatch, which tells you it is a live tell.
- Spike, verify readability first: attested KeyMint version against the vendor
  KeyMint HAL version. Confirm an untrusted app can read the VINTF manifest
  before building the probe.

### D3. Distribution-aware timing probe (behavioural, not artifact)

The peer detector's timing oracle measures attested vs non-attested key
operations; the counter-move on the bypass side pads the forged path to the mean
of real latency. The defensive answer is to measure the distribution, not the
mean.

- Pin to one core, generate interleaved pairs of attested and non-attested keys,
  record median ratio, spread, and direction consistency across pairs, not just
  the average. Padding to a mean leaves variance and skew intact.
- Calibrate thresholds on the genuine-device corpus, publish them in
  COVERAGE.md, and report the raw numbers in the export so a borderline result is
  auditable. Start as a warning, never a hard fail, until the corpus proves zero
  false positives.

### D4. Software-attestation exemption hardening

Because emulators and stock AVDs are passing, the anchoring exemption for
software-backed chains needs guards so it is not a free pass.

- When a chain reports software security level, cross-check the other device
  signals (the native emulator and property checks the engine already computes)
  and surface "software-backed attestation on a device that presents as physical
  hardware" as its own finding, distinct from a clean emulator or GSI.
- Keep genuine emulators, GSI and AOSP builds clean: those legitimately report
  software attestation and must not flag on the exemption alone.

### D5. Package-visibility manipulation as a signal

The hide layer works by controlling which packages an app can see. That control
is observable.

- Probe for the expected baseline of visible packages (a small set that any app
  should see) and flag when the visible set is implausibly filtered for an
  ordinary app, which is what per-app package hiding produces.
- Declare the queried packages in the manifest so the probe is not itself
  defeated by the visibility rules, exactly as the root-manager probe already
  requires. Keep this a low-weight corroborating signal, not a standalone verdict.

### D6. Refresh the artifact tables and honesty labels

Low value against a configured stack, free to keep current, and it stops the
README overclaiming.

- Update the privileged-path and module-name tables for the current wave
  (KeyMint simulators, current orchestration modules, current Zygisk
  implementations), each verified against the module's own install script before
  it is added.
- Keep every privileged-only or countered check labelled not-observable in the
  UI and excluded from the coverage count, per the existing honesty rule. Move
  the mount-namespace and boot-contradiction checks that cannot fire unprivileged
  into that bucket if they are not already there.

## Outcome (implemented 2026-09-30)

What landed, and what the evidence rejected. Every row was validated on a rooted
Pixel 7a (Magisk 28.1, Shamiko, Vector, genuine Titan M2) and, where relevant, on
a stock AVD and against TrickyStoreOSS v3.1.0.

| Item | Outcome | Evidence |
|---|---|---|
| D1 revocation | Landed, informational | Found and fixed a worse defect than this plan described: the probe returned on the first finding with revocation last, so on any device tripping an earlier check it never ran at all. Restructured into trust gates plus an accumulate phase. Both rows now populate in one run, and airplane mode answers from the bundled snapshot. Review then established that the outcome must NOT set a detection bit: batch keys are shared across a production run, so a stock handset from a leaked batch carries the same serial a spoofer does, and 26 entries are SOFTWARE_FLAW rather than compromise. It is reported on its own amber row instead |
| D2 cross-source | Landed, arms (a) and (b) | Patch level and verified boot hash compare cleanly. Silent on genuine hardware where all three sources agree |
| D2 (c) VINTF spike | Not implemented | /vendor/etc/vintf/manifest.xml is labelled vendor_configs_file. Reading it under run-as proves nothing, because runas_app is a different SELinux domain from untrusted_app |
| D3 timing | Rejected, for a corrected reason | The original reason given here was wrong: it said an unpadded forgery is already caught cryptographically, which is false against an in-process KeyMint TA signing with a real keybox, since nothing cryptographic catches that. The conclusion survives on stronger grounds. Re-derived from the 240-pair corpus on this device, every candidate statistic has a genuine observation inside the region a forgery would occupy: the per-pair ratio bottoms out at 1.321 against a reported post-fix adversary ratio of 1.055, the skew of the log distribution flips sign between two runs minutes apart, and one genuine run's lag-1 autocorrelation was -0.017, indistinguishable from a synthetic draw. The adversary also moved from padding a mean to a log-normal generator, which reproduces mean, variance and skew by construction. A threshold set from one device would flag genuine hardware, which this project treats as a bug. Not shipped |
| D4 software attestation | Landed | A stock AVD declares hardware_keystore and has a fully production-looking identity, so without the virtual-device guard this check would flag every emulator. With it, the emulator probe returns 0x0 |
| D5 package visibility | Held | The planned baseline-of-visible-packages framing is not implementable: a genuine Pixel app sees 124 of 354 packages and com.android.packageinstaller does not exist on the device. Only the self-contradiction form (listed as visible, then denied on lookup) is viable, and it needs its own spec |
| D6 part 1 artifact table | Partly | Added only the two root-manager packages that could be justified. The module-path additions were rejected: they feed privileged-only flags that cannot fire unprivileged |
| D6 part 2 honesty | Landed | detectMountNS replaced by an in-process mountinfo probe that fires on this device today. Three README overclaims corrected, including a SELinux check the README described that never existed in the engine |

Measured effect of 2.8: observable checks went from 11 to 14, and the detector
reported 3 of 14 on the rooted test device, all three correct.

Measured effect of 2.9, across three vendors: the row count went from 19 to 23.
On the rooted Pixel 7a the card reads 3 of 17 observable, the same three
findings. On a stock Samsung SM-G780G it reads all 17 observable passed with 6
not observable, and on a stock emulator all 13 observable passed with 10 not
observable. None of the four rows 2.9 adds fires on any genuine device
measured, which is the result those rows were built to produce.

## Outcome (3.1, 2026-10-19)

Neither arm in 3.1 came off the D list. Both came from following the module
repositories, which is a different source: the D list asks what the detector
should check next, and the upstream commits show what the other side shipped
this week. Both are recorded here because the two arms change what the flags in
COVERAGE.md observe.

| Item | Outcome | Evidence |
|---|---|---|
| Reason 806, a property area mapped private | Landed | `KOWX712/PlayIntegrityFix#17` stopped hooking property reads and re-maps each `/dev/__properties__` area `MAP_FIXED \| MAP_PRIVATE` from the genuine fd instead, which defeats the latency arm (804) outright. It cannot defeat the sharing column: bionic passes `MAP_SHARED` in every path that maps a property file, byte identical from `android10-release` to the current tree, and `fork` carries sharing across the zygote. The upstream verifier asserts `permissions[3] == 'p'` on its own mappings, so the author knows. Silent on four devices, 111 property areas, none private. The true positive side is reasoned from the upstream source and is not observed, because no device here has the virtualizer installed |
| Reason 1113, a software-rooted companion chain | Landed | `qwq233/OhMyKeymint` `b12557c15` dropped the requirement that a keybox carry an RSA entry and falls back to a bundled template that is the AOSP software chain, so an EC-only keybox produces a Google-rooted hardware chain for one algorithm and the software fallback for the other. The detector only ever asked for EC keys. The first draft of the arm was root equality across the two algorithms and would have convicted a stock API 32 emulator; see COVERAGE.md for why. Silent on four devices across three keystore generations. The true positive side is reasoned from the module's source and its bundled template, and needs a rooted handset to observe |
| Reasons 801 to 805 | Wired | They existed and none had ever reached a report, because the property walk ended at its first finding with a bare `return true`. The walk now accumulates, so a device caught by the fingerprint is no longer silent about the mapping sitting next to it |

Measured effect of 3.1: the reason table goes from 49 codes to 51, and both new
arms are silent on every device available to this project. (The release notes
for 3.1 say 50 to 52. That was off by one at both ends, counted again on
2026-10-26 against the table and the emittable set.) 419 unit tests and 50
instrumented tests pass on an SM-A065F and on two emulator images spanning API
30 and 34.

What 3.1 does not have is a positive witness for either arm. Both would need a
rooted handset running the module in question, and the phone station was
unreachable for the whole of this work. That is stated in the release notes
rather than left for a reader to infer.

## Outcome (3.2, 2026-10-26)

Three things, and two of them are about us rather than about the other side.

| Item | Outcome | Evidence |
|---|---|---|
| Thirteen reason codes that could never reach a report | Fixed | The whole frida family (201 to 205), four zygisk arms (301 to 304) and all four mount and hider arms (901 to 904) were declared and never passed to `reason::note`. Three families could set their bit and leave the reader a red row with nothing under it. This is the same defect as the property walk before 3.1, where 801 to 805 never reached a report, and it survived because `ReasonCodesSyncTest` parses the constants and the text table and both were present and agreed. Declaring a constant is not a producer; calling `note` is, and the sync test now says so |
| Reason 807, a property area holding allocations its trie cannot reach | Landed, **witnessed both ways** | `JingMatrix/TEESimulator#270` stopped flipping `remote_provisioning.*.rkp_only` to false and deletes it instead, because a deleted property reads back as unset and is indistinguishable from one the device never shipped. True through the property API, false through the area: bionic's `prop_area` is a bump allocator with no free list and AOSP has no delete at all, so Magisk's `prop_area::remove` leaves a zeroed hole nothing points at. `AlwaysStrong` v1.0.5 does the same from a different motive, deleting pihook and pixelprops properties to keep the table clean of markers a detector could fingerprint on. 893 areas across two images account to the byte with one exception, and a controlled `resetprop` moved the number by exactly the 144 bytes the test property allocated |
| What the bench device actually is | Corrected | COVERAGE.md called the SM-A065F "stock and unrooted" from the 3.1 release commit until 2026-10-26. It is rooted: Magisk 30.6 with Shamiko and Zygisk Next, and frida-server on 27042. The claim came from reading an unprivileged shell as evidence of absence. `PLAN.md` and the CODE_INTEGRITY row had said rooted all along |

3.2 is the first release here whose new arm has a positive hardware witness as
well as a negative one. 807 fires on the SM-A065F, alone in its row with 801 to
806 silent, and Property Spoofing stays PASS on the API 30 emulator.

It is also the first release to ship a detection whose residual false positive
vector is a measured unknown rather than a reasoned one. The 15500 unreachable
bytes in `bootloader_prop` on that handset have no identified author, and
Samsung is known to patch the property area size, so the stock-bionic
assumption is not free for that vendor. COVERAGE.md states this, names what
would close it, and says what to do if a stock device ever trips the arm.

The reason table goes from 51 codes to 52.

## Outcome (3.3, 2026-11-12)

Mostly a release about being wrong less. Two independent reviews of the code
were run beside the usual pass over the module repositories, and what they
found outweighs what that pass did.

| Item | Outcome | Evidence |
|---|---|---|
| Ten ways a genuine device could set a bit | Fixed | A boot patch level of `YYYYMM00` was convicted although Keymaster 4.0 `types.hal:805` and KeyMint `Tag.aidl:817` both say "If the day is not known, 00 may be substituted." The 128 byte challenge limit behind 1103 and 1104 is stated only by KeyMint and was applied to every generation. 508 (the OEM unlocking toggle) and 306 (a busybox binary, which OEMs ship on read-only partitions) each set a bit alone. 1002 would fire on every x86_64 image because `[vsyscall]` was not allowlisted. 203 matched any socket whose remote port was 27042. Bare maps needles matched inside the random install path. 1203 convicted an unrecognised attestation root. 1205 could be driven by the mapping-count heuristic 904. 807 could mistake an allocation in flight for a deletion scar |
| Reason 810, a Build constant that no longer matches its property | Landed, **witnessed both ways** | `JingMatrix/TEESimulator#327` (`bcf144953`, open) writes the values it attests into the live properties from the service stage, which defeats the attested patch level comparison and leaves nothing in the property area. `ro.*` is write-once for init and `android.os.Build` reads each property once, so a difference means a late rewrite. Silent on six devices, fired on an API 34 emulator after `ro.build.tags` was rewritten, silent again after restore |
| Reasons 808, 809 and 905 | Landed on 2026-11-06, **retail witness now taken** | A stock SM-G780G and a stock moto g04 return `0x0` with no reasons, and every tmpfs source on both is `tmpfs`. Before this the only negative witnesses were emulators |
| Attestation rows that lit with nothing under them | Fixed | Reasons 1201 to 1206 name the six arms of the anomaly bit and 1114 to 1124 the eleven arms of the active probe, whose mask is now derived from its reason |
| The exported report carried a certificate name | Fixed | The validity row printed an issuer's subject, which on Google batch certificates is a `serialNumber` attribute rendered as hex. It prints the certificate's position in the chain |
| A property area emptied by delete-and-prune was refused | Fixed before it shipped | Introduced by the prefix read of 2026-11-06 and never in a release. The layout now comes from what the device's other areas agree on |
| The code integrity self test never ran | Fixed | `codeint::selfTestFailures` arrived on 2026-10-08 with a comment saying it runs on every device and was called by nothing. It returns zero failures on six devices now that it is |
| What the station Pixel 7a actually is | Corrected | It had been read as a genuine Pixel since 2026-10-09. It is rooted: Magisk 28.1 with Zygisk, the denylist, Shamiko and Vector. No keystore module is installed, so its KeyMint answers are still hardware answers, but it is not a stock negative |

Measured on the release tree: a stock SM-G780G and a stock moto g04 return
`0x0 []`; the rooted Pixel 7a returns `0x4104 [305, 901, 905, 1206]` with
Shamiko hiding root and the boot properties claiming a green locked device;
the rooted SM-A065F returns `0x4186 [201, 305, 308, 807, 901, 902, 905, 1206]`,
unchanged from before the fixes. 457 unit tests and 44 non-UI instrumented
tests pass on all six devices. The twelve UI tests did not run this round.

This is the second release in a row to correct what a bench device is, and
the third time a check here was found not to be running at all. Both are the
same lesson: a result nobody tried to falsify is not a result.

Three things were decided against the detector and are written down as such
in COVERAGE.md. A forged chain under a home-made root now reads as
unverifiable where it used to be convicted. A simulator that claims a
pre-KeyMint attestation version is judged by neither 1103 nor 1104. And 810
cannot tell a late resetprop from something that rewrites `Build` fields in
the Java layer inside this process.

The reason table goes from 52 codes to 74.

## Outcome (3.4, 2026-12-06)

This one came from the bench more than from upstream. It grew from three
phones to seven, and a stock Huawei with no Google services showed that two
reasons were accusing a genuine device.

| Item | Outcome | Evidence |
|---|---|---|
| Reason 811, an empty `ro.board.first_api_level` created after boot | Landed, **witnessed** | PlayIntegrityFork `a645788` (2026-11-13) creates the property empty at post-fs-data when the device lacks it. Init sets the boot defaults in sorted name order into a bump allocator, so a genuine one sits below `ro.product.first_api_level` and `ro.vendor.api_level` in their shared `build_vendor_prop` area and a created one sits above. Empty alone is not a finding, because init accepts an empty value from a prop file. Matches any tool that creates the empty property after boot. Silent when the device already has the property, under the module's `skipaddprop`, below API 29, and wherever the anchors are not in the same area (API 30 measured). Measured 2026-11-18: silent on a retail SM-G780G and a retail moto g04 (`0x0 []`, the property holds a number), on a rooted Pixel 7a and two emulators that lack it, and `0x180 [811, 905]` on an API 34 emulator once the property was created empty from a root shell. That positive was made by init's `setprop`. On 2026-12-06 it was repeated with PlayIntegrityFork's own CI build #680 (`ae1aa8e`) on a throwaway API 34 emulator: `0x100 [905]` without the module, `0x184 [305, 802, 811, 901, 905]` with it installed, and 811 gone again under `skipaddprop` |
| Reason 906, root mounts hidden from this app but visible from its own isolated helper process | Landed, **witnessed both ways** | An isolated service forked from the app's own app zygote runs the same native mount classification and reports 901, 902 or 905. Measured with the debug harness `b1f9fc6` on 2026-11-18: on a rooted Pixel 7a (Magisk 28.1, Zygisk, DenyList, Shamiko) with the app on the DenyList the main process saw 162 mount lines and no Magisk line while the child saw 1470 lines including `tmpfs magisk` on `/debug_ramdisk`, `/system/bin`, `/system/lib` and `/system/lib64`, unchanged with the child's name also on the DenyList; on a stock moto g04 the child saw the main table minus 8 lines and nothing extra. It fires only on a mount reason the child saw and the main process did not; any failure to observe the child is silence. See COVERAGE.md. Measured 2026-11-18: the child reports nothing on a retail SM-G780G, a retail moto g04 and an API 30 emulator, whose verdicts are unchanged. On a rooted Pixel 7a it reports 901 and 905 either way; with the app on the DenyList the verdict is `0x4100 [906, 1206]` three runs running, and `0x4104 [305, 901, 905, 1206]` again once the DenyList is restored. Only Magisk 28.1 with Shamiko has been run. |
| Reason 903, an overlay over `/system` | **False positive fixed** | A retail Huawei EVE-LX9 (API 29, locked, no Google services) mounts three read-only overlays under `/system/product` whose layers are a preload partition and the system image, both erofs on device-mapper, with no `upperdir`. The old rule fired on any overlay at or under `/system` and called the phone an integrity violation. The rule now convicts only an `upperdir` or `workdir`, or a lower layer whose covering mount is not a read-only image on a real block device (superblock `ro`, device major neither 0 nor 7), and is silent on anything it cannot read. It convicts strictly less than before. Measured 2026-12-06: the Huawei reads `0x0 []`, four other retail phones stay `0x0 []`, two rooted phones keep every reason they had. The convicting side has no hardware witness; the engine's self test holds it with 21 mount tables and passed on all seven phones. See COVERAGE.md |
| Reason 1203, the AOSP software root under a hardware claim | **False positive fixed**, at a stated cost | The same Huawei's secure environment was never given a Google key: its chain is three certificates ending in the self-signed AOSP software attestation root, while the record says TRUSTED_ENVIRONMENT at both levels with a locked, verified root of trust in the hardware-enforced list, for an EC and an RSA key alike. 1203 convicted that. It is now the second chain shape that is reported and not convicted: the Key Attestation row reads unverifiable in its own words, and a record that does not echo its challenge is still 1204. The cost: a simulator running on the public AOSP keybox it ships with produces the same chain and is no longer convicted by 1203 alone, and the checks that read the record, 1205 among them, do not run on a chain that stops at this gate. Measured 2026-12-06: the card on the Huawei reads "Review Needed, 2 of 14 observable checks need review", the key attestation and revocation rows, where it read "Integrity Violation" |
| Cross-source OS patch level, asked of the level the device booted with | Landed, **unit tests only** | `JingMatrix/TEESimulator#327` (merged as `83f75fc`, shipped in `canary-77` on 2026-11-30) lets a profile write the patch levels it presents into the live properties with `resetprop`, after zygote is up, so the comparison against `ro.build.version.security_patch` passes. Its own comment says the write "reaches getprop only". Both OS patch arms are now asked of the live property and of `Build.VERSION.SECURITY_PATCH`, and a record that fails either is a finding, worded to say which. On a genuine device the two are one value, so the second question can only differ where reason 810 already fires. No reason code is added. Silent on all seven phones on 2026-12-06. No hardware positive: it needs a keybox and a spoofing module on a phone. Defeated by a rewrite before zygote starts, which is what `MeowDump/Integrity-Box#30` (merged 2026-11-19) leads to |
| Reason 906 under KernelSU with NeoZygisk | Limit **documented**, read from source | NeoZygisk asks its daemon about an app zygote's isolated uid. Under Magisk that lookup finds no package and the app zygote keeps its mounts, which is the leak 906 reads (`JingMatrix/NeoZygisk#183`). Under KernelSU the kernel answers "unmount" for any uid with no profile, so the app zygote is reverted and 906 has nothing to see. Not run: read from NeoZygisk at `cc0bbba` and the KernelSU allowlist. 906 was measured again on 2026-12-06 on seven phones, including API 29 and a 32-bit process: the child reports nothing on five retail phones and 901, 905 on two rooted ones |

The reason table goes from 74 codes to 76.

## Outcome (unreleased, 2026-12-20)

| Item | Outcome | Evidence |
|---|---|---|
| Reason 310, more property context node arrays than a freshly exec'd process | Landed, **witnessed** | Magisk v27.0 to v31.1 with built-in Zygisk reads a property inside zygote through its own fork of bionic's property code (`topjohnwu/system_properties` `2bf706b`, `contexts_serialized.cpp:53`), which maps a third `[anon:System property context nodes]` array that every app inherits, DenyList and Shamiko included. Fixed upstream in `topjohnwu/Magisk@7dc1ba9` (2026-12-10), not released. The arm counts exact-name lines in its own maps and in the maps of a freshly exec'd `/system/bin/cat`, and fires only when the child was read to the end, shows the dynamic linker, holds at least one array and this process holds more. Measured by hand 2026-12-20: 2 in a fresh process on eight devices, 2 in zygote64 and five apps on a stock API 33 emulator, 3 in zygote64 and every app on a Pixel 7a (Magisk 28.1, Zygisk, Shamiko) and a Nothing A142 (Magisk 30.7, Zygisk). Witnessed by the build on the same two phones, which now report 310, and on four stock phones that stay at `0x0 []`. Blind on kernels before 5.17, where the leftover name dangles once Zygisk unloads. See COVERAGE.md |

The reason table goes from 76 codes to 77.

## Sequencing

1. D1 first. It is the smallest change with the highest live value and it closes
   a fail-open hole that exists today.
2. D2 next: patch-level and boot-hash consistency are cheap, offline, and hard to
   satisfy together with a changed-attestation-only module.
3. D4 and D5 alongside D2: small, corroborating, and they address the
   false-negative surface the emulator reports exposed.
4. D3 only if a multi-device corpus ever exists. The single-device corpus is
   now known to be insufficient, not merely incomplete: see the table above.
5. D6 continuously, one verified entry at a time.

## Verification

Every item runs against the PLAN.md matrix before its commit: the genuine-device
rows must stay clean, the configured-stack rows must be caught by the signal under
test, and each change ends in explicit commit approval after the test evidence is
shown. A detection change that flags a genuine device is a bug and does not ship.

## Explicitly not doing

- No operational keybox handling of any kind. The detector reads a serial from a
  chain and checks it against Google's published revocation list. It never
  fetches, stores, validates-for-use, or catalogs keyboxes.
- No new module-name needles for privileged-only flags. They cannot fire on a
  real install and the names churn faster than a release.
- No SELinux enforce-state or audit-log signal as a primary check, since both are
  routinely spoofed in the current stack.
