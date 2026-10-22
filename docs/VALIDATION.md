# Android qualification — 22 October 2026

This report separates source/build, controlled-host and physical-device evidence. Private raw receipts, screenshots and captured files are retained outside Git; this document publishes owned-fixture hashes and redacted results only.

## Qualified platform and artifact

The physical device is a Redmi/chopin running Android 13/API 33, an ARM64 app process, LSPosed 1.9.2-it (7345, API 100) and an explicitly approved root grant to Haku. Other Android versions, OEMs, work profiles and real ARM32 targets are not qualified by these results.

Final Haku APK SHA256: `120661fc466cddf0a5a3d365766d0bdc042530eae0dd37345665ca073d3f9da3`.

Final app source/build ID: `1e333e27c96eb620e395ae8955dcbda121a89955a4986566968d3b871b5bc1c6`.

Owned fixture APK SHA256: `1b5a3b68c55c84ff28f4d91db5122528254d71cfca2005776af7f1e6e6c2e95e`.

The installed Haku APK hash matched the candidate. APK v2/v3 signatures passed, the packaged reader was present, and no Xposed implementation classes were bundled. Development signing is local; these hashes identify this tested candidate, not a stable release signing identity.

## Controlled host checks

| Check | Result | Boundary |
| --- | --- | --- |
| Capture JVM suite | 36 assertions passed | Buffer state/mark preservation, original DEX integrity, malformed/truncated candidates, archive/path and process guard behavior. |
| Root-shell negotiation | 18 assertions passed | Capability recognition, exact argv/command preservation, bounded probe, fallback and concurrent cache. |
| Phone receipt policy | 51 assertions passed | Identity, original capture errors, missing/undeclared objects, contradictory declarations in both orders, and failure/partial/empty states. |
| Python collector | 17 tests passed | Valid/empty/corrupt/error-only results, SHA/size contradictions, unsafe paths, latest-session isolation, archive byte identity and no success ZIP on failure. |
| Native reader ASan/UBSan | 69 assertions passed | Path grammar, UID checks, symlink/hardlink/FIFO/oversize rejection and bounded reads. |

These checks do not replace the physical runs below.

## Physical Java-loader regression

The same owned fixture ran with the module disabled and enabled. Both main and worker processes passed all seven cases. After the root-shell and receipt-policy fixes, the scoped main and worker runs were repeated and all 14 cases passed again with the final build ID in their capture manifests.

1. Direct buffer with nonzero position/limit, overwritten after reflection.
2. Heap buffer with nonzero position/limit.
3. Direct read-only buffer with nonzero position/limit.
4. Sliced buffer with nonzero position/limit.
5. A two-buffer array containing distinct genuine DEX files.
6. An extensionless raw DEX deleted immediately after loader return.
7. An intentionally invalid load rejected without changing target behavior.

Position, limit and mark remained intact. The fixture reflectively executed its markers and 160 probe methods per applicable loader. Payload class descriptors were absent from the base APK DEX; encoded asset inputs were independently matched to the generated original DEX.

| Owned payload | Original length | Original SHA256 |
| --- | ---: | --- |
| Main | 21,360 bytes | `fb1216bb2a1a1692b6fbd63bb3140e2f462b339eee1feb30dd6003bf2dfbf088` |
| Secondary | 756 bytes | `bf719c1854c0994fc5c64957f5867079b3f3395f1f328294d80048d4c0bedbb1` |

Both processes recovered both payloads exactly. Memory provenance was observed for both payloads; disk provenance was observed for the main payload despite immediate deletion. Independent Python validation and Android SDK `dexdump` accepted the originals. A 4,096-byte truncation of the larger DEX failed validation.

Final independent session reports were `PARTIAL`: main had eight validated runtime observations and one rejected observation; worker had three validated and one rejected observation. Each recorded one expected failed-load error. Counts include repeated origins and OEM/shared-loader observations; they are not counts of unique hidden application payloads. The intentionally invalid case prevents a false all-success session claim.

An earlier fixture used a heap read-only buffer. Android 13 calls `array()` for a non-direct input, and that input failed before ART load. This initial failure was retained. The successful read-only case uses a direct read-only buffer and was validated in both module-off and module-on runs.

## Phone UI, root and sharing

Haku's root access was approved specifically in the phone's root allowlist manager. The running app initially retained the old hidden `su` view until restarted. After restart, `su` ran, but its inherited app-data mount namespace could not see the fixture data directory. Entering that same namespace from Shell reproduced `ENOENT`; Shell's normal root namespace could see the directory. This was a namespace issue, not an empty successful capture.

The fix negotiates the root shell's advertised option. This Alpha/MagiskSU explicitly supports `--target 0`; the shared helper now uses it for both status and binary reads. Neither root policy nor SELinux policy was rewritten.

On the final APK, capture refresh displayed the per-process manifests. Export completed and the native Android share sheet presented the ZIP. No external recipient was chosen. The completed ZIP was 6,871,973 bytes and SHA256 `aef16b575a632e9271fccb8ad7f10d264c66e1d1e1533f88f796a9c8d751a6c0`. Its CRC passed; it included the original fixture APK and both expected runtime payload hashes. Their extracted bytes again passed independent validation and SDK `dexdump`.

Review also found that the earlier phone exporter omitted manifest-only capture errors and missing declared objects, and could accept contradictory declarations. Those defects were fixed before the final candidate. The final phone report preserves the original error arrays, validates receipt identity, requires every declaration to be collected, and prevents a contradictory duplicate from promoting an object. Both latest process receipts were independently `PARTIAL`, each retaining its one expected failed-load error. The phone counts unique verified runtime objects (seven main, two worker); the host counts individual observations (eight main, three worker).

The phone retained historical sessions separately in `export-status.json`; its aggregate count must not be mistaken for the latest process run. The host independently selected the final main/worker runs and confirmed their current build ID. A Shell read of the provider without a URI grant was rejected with `SecurityException`. Read-URI grants are added only to the Android chooser intent for a completed ZIP.

## Android haku-server

The source-built Android ARM64 daemon is based on Haku server commit `069dc76eb6c0f666ba4db844596807592fc530b7`, protocol version 17.24.3, with the recorded patch removing the upstream Android startup SELinux-policy mutation call.

Binary SHA256: `4ac8c83e5baf7df9406f572ca24dbb7f533786c69bc1a0b442c55ea83df91bf4`.

The physical daemon successfully enumerated processes, attached to the owned fixture, and returned a harmless architecture/PID probe on default port 57042 and custom port 58000. Inputs 0, 65536, 27042, 27043, nonnumeric text and a negative number were rejected. The device was returned to default port 57042. SELinux remained Enforcing and the before/start/attach policy hashes matched. Temporary USB forwards were removed.

The executable contains source-built ARM64 and ARM32 agents and its ARM32 helper. Real ARM32 attach, spawning, arbitrary target behavior, boot startup and Android Mac GUI integration are not covered by these probes. See [server instructions](SERVER.md).

## BlackDex fork and remaining gates

The maintained fork preserves upstream history and Apache-2.0 notices. Its API33 native route and independent harness have separate qualification in [ANDROID13.md](https://github.com/JackLee992/haku-blackdex/blob/main/ANDROID13.md). The Android Haku APK does not yet use that backend.

The standalone owned API33 ARM64 probe passed on the same physical device. It retained real `DexFile` owners, skipped the OatFile cookie slot, read both DEX objects through `process_vm_readv`, matched every original byte, published without overwriting and independently reread the outputs in Java. Root then extracted both outputs and checked them against the encoded originals inside the exact installed probe APK; independent validation and SDK `dexdump` passed.

The two distinct payloads were each 23,836 bytes, with SHA256 `4e950159e2e1df230470d7c191687affba85e84aa7c9e430559d2ea98de7e867` and `58c5847a33cec6eabc2c75dd2ecbfb0faa7ec38ed6fc1efeb6cfe765f839cd40`. Probe APK SHA256: `71f4d6392e3aaa370a1bbd9b4c35af31bf97b3f0605feed1d3758b4c1a7da1ca`; the installed hash matched.

The initial native run failed at publication despite correct ART bytes. Device audit evidence showed SELinux denying a hard link in app-private storage. The corrected writer uses atomic `renameat2(RENAME_NOREPLACE)` on Android and preserves existing-file readback checks. Original failed receipts were retained; no device policy was changed. SELinux remained Enforcing and its policy hash matched the pre-server baseline after the successful probe.

Remaining coverage includes full BlackBox container startup on Android 13, production VMCore calibration integration, an opt-in ART LoadMethod hook, native-only loaders, per-method restoration, full-process coverage and reconstructed application equivalence. No current result establishes these capabilities.
