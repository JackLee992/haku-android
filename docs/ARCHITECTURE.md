# Capture and evidence architecture

## Injection and capture

`ModuleEntry` is a compile-only Xposed API 82 module. LSPosed controls user-selected application scope. A PID-aware initialization guard creates one store/hook set per process, including processes forked from a prior initialized state.

`InMemoryDexClassLoader` constructor inputs are snapshotted before the original call. Haku copies a duplicate buffer's current position through limit, preserving the caller's position, limit and mark. It handles one buffer or a buffer array; a successful constructor return is recorded separately from byte validation. The original may mutate or release its input immediately after return. Captures run through a bounded worker; a rejected constructor is recorded without pretending its candidate loaded successfully.

`DexClassLoader`, `DexFile` constructors and `DexFile.loadDex` paths are observed after a successful return. Their original paths are snapshotted before the hook returns, including extensionless raw DEX recognized by magic. This keeps a target's immediate file deletion from losing an already observed input. Base/split APK DEX copies retain `apk_*` provenance and do not count as runtime unpacking.

Objects are named by SHA256, with per-process manifests recording process, PID, module version/build, origin, validation and errors. Same-size different objects remain distinct. Returning a loader does not prove each class was accepted or each method executed.

## Validation and bounded storage

Java capture and independent Python export validate original DEX 035/037/038/039/040 headers, declared sizes, checksums/signature and structural bounds. The host parser checks map/ID/class-data/code sections and can invoke Android SDK `dexdump` as a separate parser. Bytecode instruction semantics are not fully verified. CDEX, VDEX, OAT and DEX041 are outside this implementation; their bytes are never relabeled as DEX035.

Budgets include 32 MiB per DEX, 48 MiB pending snapshots per process, eight queued worker jobs, 128 MiB and 128 objects per run, and 256 MiB/32 retained spool runs. These are resource limits, not package restrictions. Rejection or queue/storage exhaustion creates an error receipt.

## Root reader and export

The ARM64 native reader is installed as an extracted executable library in Haku's native library directory. Its only verbs are `info`, `list PACKAGE DATA_DIR UID`, and `read PACKAGE DATA_DIR UID RUN RELATIVE_PATH`. Haku obtains package metadata from PackageManager rather than accepting an arbitrary root path from its UI.

The reader validates the package/data-directory relationship, expected UID, directory ownership and file type. It traverses with `openat`/`O_NOFOLLOW`, accepts only manifests and SHA256-named DEX objects, bounds reads, rejects hard links and checks file identity/size/metadata before and after reading. The reader never executes JSON or modifies the target spool.

Phone and host exporters recheck actual object length/hash and DEX structure. Output reports retain individual sessions and distinguish package copies from runtime observations. A temporary ZIP is published only after CRC, member and byte equality checks; a collection failure does not publish a success ZIP. The phone provider is not exported; a completed ZIP is exposed through a narrowly validated path and temporary Android read-URI grant.

Root-shell namespace selection is capability-based and affects the approved collection command only. There is no SELinux policy mutation, global grant, boot service or automatic sharing action.

## Separate native backend

`haku-blackdex` retains BlackDex history and adds an API33-only native extraction route under qualification. It is not currently linked into this module. Its owned ART layout probe, optional LoadMethod hook, old virtual container, method recovery and eventual Haku integration have separate acceptance gates. See [the research](BLACKDEX-FEASIBILITY.md) and [fork qualification notes](https://github.com/JackLee992/haku-blackdex/blob/main/ANDROID13.md).
