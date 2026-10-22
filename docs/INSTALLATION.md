# Installation, scope and collection

## Device components

The verified setup is Android 13/API 33, ARM64, root access and LSPosed 1.9.2-it. Haku uses the legacy Xposed API 82 entry point, which this LSPosed installation supports. Haku does not install a root manager, change LSPosed scope automatically or need a target package allowlist. Enable its module and choose only the applications you intend to test in LSPosed.

Build as described in the repository README. Select a specific connected device for every command:

```sh
adb devices -l
adb -s DEVICE_SERIAL install -r dist/haku-android.apk
adb -s DEVICE_SERIAL install -r dist/haku-dex-fixture.apk
```

The fixture is optional for ordinary use. Its package is `com.jacklee.haku.fixture`. If the vendor blocks USB installation, use a root install only when Shell already has an authorized root grant:

```sh
adb -s DEVICE_SERIAL push dist/haku-android.apk /data/local/tmp/haku-android.apk
adb -s DEVICE_SERIAL shell su -c 'pm install -r -t /data/local/tmp/haku-android.apk'
adb -s DEVICE_SERIAL shell pm path com.jacklee.haku.android
adb -s DEVICE_SERIAL shell su -c 'rm -f /data/local/tmp/haku-android.apk'
```

Verify the installed APK hash against `dist/build.json`. An install result alone is not a runtime acceptance check.

## Phone workflow

Enable Haku in LSPosed, select the target, force stop it and launch it again. Haku's own module-active indicator describes its own process; target injection is established by that target's per-process capture manifest. For apps with multiple processes, exercise and inspect each relevant process independently.

In Haku, select the same application. Root collection reads that application's Haku spool; the module's loader capture runs within the target process without a network server. Haku's root grant and ADB Shell's root grant are independent. If `su` is unavailable or denied for Haku, add **Haku only** to the root manager's appropriate app grant/allowlist, then restart Haku. No global root settings need to change.

Android app-data mount isolation can also hide another application's data from a root process that inherits Haku's namespace. Haku negotiates only root-shell options explicitly advertised by `su --help`: Magisk's global target namespace or the advertised mount-master option. Otherwise it uses ordinary `su -c` and reports an access failure. It does not change SELinux mode or policy.

Wait until the target's relevant code paths have executed and pending capture work has settled. Refresh, then export. The Android share sheet receives a read-only content URI for the completed ZIP; choosing an external recipient remains your action. No export is sent automatically.

## Independent host collector

The CLI uses Python's standard library, an explicitly selected ADB device, Shell's authorized root grant, and the native reader packaged in Haku. It preserves the installed base and split APKs, independently validates each captured object and checks the completed ZIP.

```sh
python3 scripts/haku-android.py \
  --serial DEVICE_SERIAL \
  --package com.example.ownedapp \
  --output /absolute/new/export-directory \
  --run latest \
  --dexdump "$ANDROID_HOME/build-tools/35.0.0/dexdump"
```

The output directory must not exist. `latest` is the default and selects one newest process session, so an older successful capture cannot mask a newer empty/failed run. For multiple processes, inspect the inventory and collect each explicit session, or use `--run all` to retain every session with separate results. `--user 0` is the physical-device qualified profile; other Android users are not qualified yet.

The reader restricts reads to the chosen package's `files/haku/capture-v1` spool. It rejects traversal, unexpected owners, symlinks, hard-linked files, unsupported paths and oversized objects. It does not provide arbitrary root file access.

## Reading results

Package export `VALIDATED` means the original APK ZIPs were copied and verified. Runtime export is separate:

| Runtime status | Meaning |
| --- | --- |
| `VALIDATED` | Observed runtime candidates passed validation, with no recorded rejection/error in the selected sessions. |
| `PARTIAL` | At least one runtime candidate passed, with recorded rejections or capture errors. |
| `NO_CAPTURE` | No qualifying runtime candidate and no recorded runtime failure. A package copy may still exist. |
| `FAILED` | No qualifying runtime candidate survived, or collection/integrity checking failed. |

These are evidence states, not claims that every class/method/process was recovered. `loaderConstructorReturned` records loader return, not class acceptance. The owned fixture deliberately attempts an invalid load, so its successful positive cases coexist with a truthful `PARTIAL` session report.

If there is no target manifest, confirm module enablement and target scope, force stop and relaunch the target, then inspect LSPosed's Haku initialization message. Empty or 4,096-byte artifacts are not accepted as successful recovery of the larger fixture payload. Haku preserves original bytes; it never repairs a header or checksum to turn a failed candidate into an apparent success.

Capture storage is bounded. A full quota is reported as an error. Preserve wanted evidence before clearing old test runs; Haku does not silently delete existing captures to make a new run appear successful.
