# BlackDex on Android 13: feasibility and integration decision

Research date: 2026-10-22. Device target: Xiaomi M2104K10AC / chopin, Android 13 / API 33, arm64 with 32-bit support, rooted, LSPosed 1.9.2-it. Device details were supplied by the coordinator; this research did not operate the device or run BlackDex. No compatibility claim below substitutes for a test on that phone.

## Decision

**Yes: BlackDex is a useful basis for an optional native DEX extraction engine on Android 13. It is not a ready-made Android 13 replacement for Haku, and raising targetSdk does not fix it.** Keep Haku's existing LSPosed injection, capture lifecycle, private export transport and validation. Add a small version-qualified native engine only after an owned-fixture spike proves it. Porting the complete BlackBox virtual container is a separate, substantially larger product choice.

Basic whole-DEX capture is technically plausible with high confidence. Recovering arbitrary missing method bodies has much lower confidence and is not established by upstream or the examined forks. Never expose an unverified deep-recovery switch as a working feature.

## Exact source snapshots and claims

| Source | Inspected revision / observed state | What it establishes |
| --- | --- | --- |
| [CodingGay/BlackDex](https://github.com/CodingGay/BlackDex/tree/5580fa8f5d658afae4eb667f8c8d6632be5b9aaf) | `5580fa8f5d658afae4eb667f8c8d6632be5b9aaf`, 2022-08-09. Latest release tag `v3.2`, title v3.2.0; source app version 3.2.0. | README states Android 5–12. [Issue 109](https://github.com/CodingGay/BlackDex/issues/109) reports an Android 13 unpack crash. That is a report, not a diagnosed failure on our Xiaomi. Top-level Apache-2.0. |
| [ZiTanIOI/newBlackDex](https://github.com/ZiTanIOI/newBlackDex/tree/f01c13399f80b191c6eefeef2daa8eda9442bddb) | `f01c13399f80b191c6eefeef2daa8eda9442bddb`, 2026-08-22; source app version 3.3.1. | README explicitly targets Android 14+, describes Android 16/HyperOS 3 testing, and disclaims lower versions. It admits Android 13+ deep fixCodeItem remains broken. This is not Android 13 validation. |
| [riyadmondol2006/BlackDex-RE](https://github.com/riyadmondol2006/BlackDex-RE/tree/f979fc2c1cd588d4f269da63a4fed09254073141) | `f979fc2c1cd588d4f269da63a4fed09254073141`; source version 4.0.0-RE. | README claims Android 13–17 and author-tested Pixel 6/API 37. We inspected source, not its claimed test artifacts or a Xiaomi run. The remaining old native/deep paths contradict interpreting this as complete modern-Android recovery. Top-level LICENSE matches Apache-2.0 upstream. |

The original and newBlackDex were cloned into the local research directory; selected BlackDex-RE files were retrieved at the exact commit. GitHub's unauthenticated API subsequently hit a rate limit; Git remote refs and raw pinned files supplied the latter comparison. No release binary was trusted or installed. A broader fork search did not establish another independently tested Android 13 implementation.

## What specifically changes on Android 13

### 1. Cookie enumeration needs a typed contract

`DexFileCompat.getCookies(DexFile)` in upstream returns **all** elements of `mCookie`. Android 13 AOSP's `ConvertJavaArrayToDexFiles` reserves array slot 0 for `OatFile*`; DEX pointers begin at the next slot. Therefore a nonzero cookie is not sufficient proof that it is a `DexFile*`. This problem can already occur on earlier ART versions; it is not uniquely introduced by Android 13.

Use a version-qualified cookie reader, skip the OAT slot, retain strong Java references to the owning DexFile/classloader during capture, reject null/closed/stale entries, and record each failed observation. Do not treat a raw native address as a durable ID or send it to another process for dereference. Track each observed loader and parent chain; a one-time scan of the application's initial loader misses later and isolated loaders.

Evidence: [upstream DexFileCompat.java, lines 66–84](https://github.com/CodingGay/BlackDex/blob/5580fa8f5d658afae4eb667f8c8d6632be5b9aaf/Bcore/src/main/java/top/niunaijun/blackbox/utils/compat/DexFileCompat.java#L66); [AOSP Android 13 native DexFile conversion, lines 82–109](https://android.googlesource.com/platform/art/+/refs/tags/android-13.0.0_r1/runtime/native/dalvik_system_DexFile.cc#82).

### 2. Whole-file layout and method layout are different problems

In the AOSP Android 13 reference, `DexFile` remains polymorphic and its leading data members are `begin_`, `size_`, `data_begin_`, `data_size_`. Under the ordinary Android C++ ABI, this implies the following **reference-layout expectations**, not verified Xiaomi offsets:

| Field | arm64 expected offset | arm32 expected offset |
| --- | ---: | ---: |
| `DexFile.begin_` | 0x08 | 0x04 |
| `DexFile.size_` | 0x10 | 0x08 |
| `DexFile.data_begin_` | 0x18 | 0x0c |
| `DexFile.data_size_` | 0x20 | 0x10 |

This does **not** establish that the leading DexFile layout itself changed at Android 13. Upstream's bundled class is still an unsafe cross-version type assumption; qualify against the actual ART build and validate a known fixture instead of claiming a universal ABI. Source: [AOSP DexFile declaration](https://android.googlesource.com/platform/art/+/refs/tags/android-13.0.0_r1/libdexfile/dex/dex_file.h#74), [member order](https://android.googlesource.com/platform/art/+/refs/tags/android-13.0.0_r1/libdexfile/dex/dex_file.h#841).

Standard DEX header `file_size` is a **32-bit** value at +0x20, independently of process pointer size. Upstream reads it with `size_t*` and narrows to int. Replace this with bounded uint32 decoding; cross-check header length against the full readable mapping and qualified object allocation size. Valid start/end pointers do not prove all intervening pages are readable. A mapping check alone also does not remove the lifetime race. Snapshot while the owner is live, enforce length caps, handle partial reads and fail closed.

### 3. The Android 13 native hook signature is missing upstream

AOSP Android 13 declares:

```text
ClassLinker::LoadMethod(const DexFile&, const ClassAccessor::Method&,
                        ObjPtr<mirror::Class>, ArtMethod*)
```

The corresponding Itanium symbol candidate is:

```text
_ZN3art11ClassLinker10LoadMethodERKNS_7DexFileERKNS_13ClassAccessor6MethodENS_6ObjPtrINS_6mirror5ClassEEEPNS_9ArtMethodE
```

Upstream `DexDump::hookDumpDex` only searches older `Handle<mirror::Class>` variants. newBlackDex adds the `ObjPtr` candidate but labels it “V14”; AOSP shows it already applies to Android 13. Resolve the exact device ELF and verify the matched signature before enabling a hook. A source declaration does not establish export visibility, inlining, or OEM binary identity. Never choose a callback ABI solely from `SDK_INT` after resolving an arbitrary candidate.

`ClassLinker::LoadClass(Thread*, const DexFile&, const dex::ClassDef&, Handle<mirror::Class>)` also exists in the Android 13 source, but its availability is a separate device probe. Do not infer the fork's Android 16 fallback is required or validated on Android 13. Hook return values and registration failures must be explicit; no null-address memory-permission changes.

Evidence: [AOSP class_linker.h:976](https://android.googlesource.com/platform/art/+/refs/tags/android-13.0.0_r1/runtime/class_linker.h#976), [LoadClass:534](https://android.googlesource.com/platform/art/+/refs/tags/android-13.0.0_r1/runtime/class_linker.h#534), [upstream hook selection](https://github.com/CodingGay/BlackDex/blob/5580fa8f5d658afae4eb667f8c8d6632be5b9aaf/Bcore/src/main/cpp/DexDump.cpp#L273), [fork hook selection](https://github.com/ZiTanIOI/newBlackDex/blob/f01c13399f80b191c6eefeef2daa8eda9442bddb/Bcore/src/main/cpp/DexDump.cpp#L420).

### 4. Deep method restoration is genuinely broken

Upstream `ArtM::InitArtMethod` sets the code-item offset field to the word immediately after access flags. Android 13 instead stores `dex_method_index_` there. The source no longer has `dex_code_item_offset_`. Upstream `fixCodeItem` consequently interprets a method index as a byte offset from DEX begin.

AOSP Android 13's `ArtMethod::GetCodeItem()` uses the method's pointer-sized `data_` at runtime, subject to `HasCodeItem`, pointer-size, runtime/AOT and tag semantics. In the reference layout, access flags are at 0x04, dex method index at 0x08 and `data_` at 0x10 for both arm64 and arm32; data pointers are respectively 8 and 4 bytes. These are reference expectations requiring actual-build validation, not a drop-in patch.

Replacing the old offset read alone is insufficient. A recovery engine must distinguish native/abstract/proxy methods, correlate method identity with its defining DEX, validate original and observed code-item ranges, account for changed sizes, tries/handlers and relocation, serialize a derived DEX, and revalidate it. Preserve original captures and distinguish naturally observed method code from reconstructed output. Never blanket-invoke application methods as a substitute for correctness.

Evidence: [upstream ArtM.cpp:149–155](https://github.com/CodingGay/BlackDex/blob/5580fa8f5d658afae4eb667f8c8d6632be5b9aaf/Bcore/src/main/cpp/jnihook/ArtM.cpp#L149), [upstream fixCodeItem](https://github.com/CodingGay/BlackDex/blob/5580fa8f5d658afae4eb667f8c8d6632be5b9aaf/Bcore/src/main/cpp/DexDump.cpp#L173), [AOSP ArtMethod fields](https://android.googlesource.com/platform/art/+/refs/tags/android-13.0.0_r1/runtime/art_method.h#807), [GetCodeItem semantics](https://android.googlesource.com/platform/art/+/refs/tags/android-13.0.0_r1/runtime/art_method-inl.h#242).

## Fork patches: useful fixes and remaining gaps

**newBlackDex:** commit [f559be17c84a307acc030c4c713894580106ad00](https://github.com/ZiTanIOI/newBlackDex/commit/f559be17c84a307acc030c4c713894580106ad00) adds candidate magic checking to calibration, uint32 file-length decoding, caps, hook variants, JNI exception cleanup and VMCore/classloader fixes. [c75a08f06061e948324d48bd0e1871e08de992ec](https://github.com/ZiTanIOI/newBlackDex/commit/c75a08f06061e948324d48bd0e1871e08de992ec) adds a separate 32-bit helper. [e573011c4f394d30972a7b17a59e4074c2c44d21](https://github.com/ZiTanIOI/newBlackDex/commit/e573011c4f394d30972a7b17a59e4074c2c44d21) updates repeat-run/UI handling and preserves CompactDex magic. These are real source changes; no Android 13 acceptance evidence was found.

Its `autoCallAllMethod` actually iterates class names and calls `ClassLoader.loadClass`; it does not invoke each method, and loadClass does not guarantee class initialization. Thus the name and README cannot substantiate recovery of execution-triggered method bodies. `fixCodeItem` and the invalid ArtMethod field calculation remain callable. Preserve CDEX magic is helpful, but does not establish a self-contained standard DEX: CompactDex may have a separate data range. The implementation still uses size-based output identity, weak pointer probes and permissive output/repair behavior. References: [VMCore.java](https://github.com/ZiTanIOI/newBlackDex/blob/f01c13399f80b191c6eefeef2daa8eda9442bddb/Bcore/src/main/java/top/niunaijun/blackbox/core/VMCore.java#L113), [DexDump.cpp](https://github.com/ZiTanIOI/newBlackDex/blob/f01c13399f80b191c6eefeef2daa8eda9442bddb/Bcore/src/main/cpp/DexDump.cpp#L269).

**BlackDex-RE:** its native cookie path searches the first 24 pointer slots for DEX/CDEX magic instead of a fixed 1872-byte calibration input, uses runtime page size and bounds total length. Its Application creation has a `makeApplicationInner` fallback and explicitly drives `onCreate`, followed by two delayed snapshots. These are relevant modernization ideas, but fixed delays and one loader cannot establish complete dynamic coverage. Exact files: [DexDump.cpp](https://github.com/riyadmondol2006/BlackDex-RE/blob/f979fc2c1cd588d4f269da63a4fed09254073141/Bcore/src/main/cpp/DexDump.cpp#L387), [BActivityThread.java](https://github.com/riyadmondol2006/BlackDex-RE/blob/f979fc2c1cd588d4f269da63a4fed09254073141/Bcore/src/main/java/top/niunaijun/blackbox/app/BActivityThread.java#L195).

Its `ArtM.cpp` is byte-identical to inspected upstream, the hook path still searches old Handle variants, and native cookie output is written even if parsing fails. It unconditionally replaces magic with DEX 035, including candidates initially recognized as CDEX. Such a file cannot be labeled a verified original. The separate hook path still casts into the bundled DexFile layout. Its universal APK also does not let an arm64 process execute arm32 native libraries; README acknowledges that limitation. These facts constrain its broad Android 13–17 claim.

**Shared export defects to avoid:** upstream/forks key filenames or deduplication by byte count, potentially merging distinct equal-size DEX files; positive partial writes can count as success. `VMCore.cookieDumpDex` calls `DexUtils.fixDex`, which rewrites file size/signature/checksum and replaces the original. `BActivityThread` can report success because a directory is nonempty. Haku must instead retain original bytes, identify by SHA-256, require full writes, validate structures/checksums independently, and separate original/derived/rejected artifacts. [DexUtils](https://github.com/CodingGay/BlackDex/blob/5580fa8f5d658afae4eb667f8c8d6632be5b9aaf/Bcore/src/main/java/top/niunaijun/blackbox/utils/DexUtils.java#L21), [success condition](https://github.com/CodingGay/BlackDex/blob/5580fa8f5d658afae4eb667f8c8d6632be5b9aaf/Bcore/src/main/java/top/niunaijun/blackbox/app/BActivityThread.java#L216).

## Virtual container, SDK and startup work

The original is an app virtualization product, not an Xposed module. `BlackDexCore.dumpDex` installs into BlackBox, starts a proxy process and constructs a target Application through framework internals. Supporting that path on Android 13 requires separately checking package parsing, hidden members, Binder signatures, app component factories, provider startup, UID/package attribution, classloaders, IO redirection, process lifecycle and OEM behavior. Native DEX fixes cannot repair failures that happen before the target Application loads. Split-APK and native-library extraction need explicit tests; the original package-manager path is oriented around `baseCodePath`, not proof of a complete split install.

The original app has minSdk 21 / compileSdk 30 / targetSdk 30; newBlackDex raises compileSdk to 34 but deliberately retains targetSdk 30, with Bcore still compile/target 28. This can be installable on Android 13 without solving ART compatibility. BlackDex-RE's root Gradle declares minSdk 21, compile/targetSdk 36 and NDK 27.0.12077973, but its runtime claims still need device evidence. Increasing targetSdk activates additional component, PendingIntent, storage and background-execution requirements. For targetSdk 31+ explicitly declare exported status on intent-filter components. Do not attribute Android 14's target-34 read-only dynamic-loading requirement to every Android 13 app. References: [original app Gradle](https://github.com/CodingGay/BlackDex/blob/5580fa8f5d658afae4eb667f8c8d6632be5b9aaf/app/build.gradle#L6), [newBlackDex Gradle](https://github.com/ZiTanIOI/newBlackDex/blob/f01c13399f80b191c6eefeef2daa8eda9442bddb/app/build.gradle#L7), [RE root Gradle](https://github.com/riyadmondol2006/BlackDex-RE/blob/f979fc2c1cd588d4f269da63a4fed09254073141/build.gradle#L7), [Android 12 target changes](https://developer.android.com/about/versions/12/behavior-changes-12), [Android 13 all-app changes](https://developer.android.com/about/versions/13/behavior-changes-all), [Android 14 target changes](https://developer.android.com/about/versions/14/behavior-changes-14#safer-dynamic-code-loading).

Haku's LSPosed deployment already gives the process its normal installed package lifecycle and actual ABI. A native backend must provide both ABI libraries before claiming both. There is no need to import BlackBox's virtual installer, fake framework or 32-bit helper design. Keep root collection and the existing haku-server service independent of the extraction engine.

## License and scope boundary

Original BlackDex and examined BlackDex-RE top-level licenses are Apache-2.0; preserve applicable copyright/license/NOTICE material and review bundled components independently. newBlackDex retains Apache-2.0 in `BlackDex-LICENSE` but its `LICENSE` is **GNU AGPL version 3**; README's “AGPL2” wording is inconsistent with that file. Do not copy its modifications while representing the resulting module as entirely MIT/Apache. The simplest route is an independently implemented backend from AOSP contracts and our own fixtures, with explicitly attributed Apache material only where deliberately reused. Sources: [original LICENSE](https://github.com/CodingGay/BlackDex/blob/5580fa8f5d658afae4eb667f8c8d6632be5b9aaf/LICENSE), [fork LICENSE](https://github.com/ZiTanIOI/newBlackDex/blob/f01c13399f80b191c6eefeef2daa8eda9442bddb/LICENSE), [fork retained Apache license](https://github.com/ZiTanIOI/newBlackDex/blob/f01c13399f80b191c6eefeef2daa8eda9442bddb/BlackDex-LICENSE).

Both upstream and forks contain behavior-changing hooks unrelated to passive capture; the newer RE fork adds more security-sensitive process interventions. None belong in this Haku scope. Do not import anti-detection, signal suppression, arbitrary method invocation, global security-setting changes or whole virtual identity substitution as a prerequisite to extraction. An app or native engine that cannot operate under existing conditions reports an explicit unsupported result.

## Proposed Android 13 spike and acceptance

1. **Read-only device qualification by coordinator:** record ROM fingerprint and ART/APEX version, actual `libart.so` build ID, process ABI and symbol inventory. Reference offsets above remain hypotheses until validated. Do not change device policy. Start with arm64 and a purpose-built owned app.
2. **Basic native snapshot engine:** obtain valid DexFile ownership through the already observed loader; qualify the cookie layout with two different known DEX lengths/hashes, not one magic number. Validate complete mapped range and object lifetime, capture original standard DEX bytes, and submit them to Haku's existing validator/export contract. Disable deep restoration. Reject CDEX initially with an explicit format reason.
3. **Fixtures that expose existing BlackDex bugs:** two different DEX files of exactly equal length; multidex; nonzero OAT cookie slot; delayed and isolated loader; file deletion after load; direct/read-only/sliced in-memory inputs; repeated runs; a 32-bit fixture only after the arm64 gate. Payload-only classes must be absent from base APK classes, execute known methods successfully, and export exact known SHA-256 values.
4. **Fault tests:** malformed/truncated/4096-byte-prefix DEX, inaccessible page, oversized header, stale/closed owner, absent symbol, failed hook registration, partial output, and empty session. No crash or false success; zero-file and placeholder outputs fail. Retain failure reasons. Repeat at least 10 cold starts for the basic fixture and a batch of late loads, measuring target behavior and capture losses.
5. **Native-hook extension, if needed:** enable only a verified symbol/signature on the recorded ART build, compare captured bytes against loader-boundary results, and check duplicate/equal-size and concurrent callbacks. An unavailable symbol leaves cookie/Java capture usable with a limited-coverage report.
6. **Separate deep-recovery research gate:** use an owned, controlled fixture with known code-item variations and naturally triggered execution. Reconstruct into a distinct artifact; independently parse and execute it in a clean fixture process. Demonstrate exception handlers and changed method sizes, not merely a nonempty file. Without this evidence, report `method_recovery=unsupported`.

Acceptance is device-specific: “validated native DEX capture on this Xiaomi/ART build” after the above evidence, not “all Android 13 apps fully unpacked.” A passing own fixture does not establish third-party packing compatibility, arbitrary native loaders, Dex2C recovery or virtualized method decompilation.

## Bounded planning estimate

These are engineering estimates for one experienced engineer with a working NDK/build environment and coordinator access to the phone, not commitments or measured timings:

| Deliverable | Initial budget | Confidence / stop condition |
| --- | --- | --- |
| Native standard-DEX cookie spike integrated with current Haku on arm64 Android 13 | 2–4 working days | Medium-high feasibility; stop at explicit unsupported if ownership/layout cannot be qualified without crashes. |
| Hardened native engine, concurrency/failure coverage and arm32 fixture | Additional 4–8 working days | Medium; existing Haku export/validator reduces duplication. |
| Independent whole BlackDex virtual-container Android 13 fork | 2–4 working weeks for a defined owned-app matrix | Medium-low predictability; OEM, split and Binder lifecycle problems can expand scope. Does not promise arbitrary apps. |
| Deep method reconstruction | 1–2 week research spike, then re-estimate | Low confidence in generic success; a working basic DEX engine does not retire this risk. |

Proceed with the optional native engine only after the current Java-loader acceptance is recorded. Preserve that working baseline so native or container failures cannot regress basic package/runtime exports.
