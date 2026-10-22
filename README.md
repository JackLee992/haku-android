# Haku for Android

<img src="app/res/drawable/haku_chestnut.png" alt="Haku chestnut" width="128" />

Haku is an Xposed/LSPosed module and Android workbench for capturing original DEX bytes from observed Java loaders, validating the evidence, and exporting it with the installed APKs. There is no target package allowlist: choose the application in LSPosed and in Haku.

This is the separate Android repository in the Haku family. [Haku for iOS](https://github.com/JackLee992/haku), [haku-server](https://github.com/JackLee992/haku-server), and the maintained [haku-blackdex fork](https://github.com/JackLee992/haku-blackdex) have independent repositories. The BlackDex native backend is under qualification and is not bundled into this module. The current Haku Mac app has no Android workflow yet.

## Status

The physical test platform is a Redmi/chopin running Android 13, ARM64 and LSPosed 1.9.2-it (API 100). The module uses the compile-only Xposed API 82. Its fixture passed seven loader cases in each of the main and worker processes, both with the module disabled and enabled. Captured payloads matched their original bytes and passed the Android SDK parser. [Validation details](docs/VALIDATION.md) distinguish host, build and physical evidence.

An APK copy, a small file, a returned constructor or a successful server connection alone does not prove complete unpacking. Haku keeps package export and runtime capture results separate. Native-only loaders, method-level recovery and a reconstructed installable application remain outside this module's verified coverage.

## Install and use

1. Build `dist/haku-android.apk` using the commands below, then install it on the authorized rooted test device.
2. Enable **Haku** in LSPosed and select your target application. Force stop and relaunch the target after a scope change.
3. Open Haku, search for that application and select it. Launch it and exercise the code paths you need to observe.
4. Grant root to **Haku** in your device's root manager when requested. Some root allowlist managers require adding Haku before its `su` command is visible. Restart Haku after changing that grant.
5. Refresh capture status, then choose **Export and share**. The ZIP contains original APKs, capture manifests, original DEX objects and a validation report.

See [installation and collection](docs/INSTALLATION.md) for exact commands, scope troubleshooting, status meanings and the independent host collector. [haku-server on Android](docs/SERVER.md) is an optional separate daemon: loopback port **57042**, with custom port support and **27042/27043** reserved for ordinary Frida. Loader capture and root ZIP export do not require the server.

## Build and checks

Requirements: Python 3.11+, JDK 17, Android SDK platform 33, build-tools 35.0.0 and NDK r29. The initial reader and distribution APK target ARM64. Minimum SDK 26 is a compile setting; only the stated physical platform is qualified.

```sh
export ANDROID_HOME=/absolute/path/to/Android/sdk
export JAVA_HOME=/absolute/path/to/jdk-17
export ANDROID_NDK_ROOT="$ANDROID_HOME/ndk/29.0.14206865"
python3 scripts/build-android.py --sdk "$ANDROID_HOME" --java-home "$JAVA_HOME"
python3 scripts/test-java.py
python3 scripts/test-python.py
```

The build downloads a commit-pinned, SHA256-checked Xposed API JAR for compilation; it packages no Xposed implementation. Outputs are `dist/haku-android.apk`, `dist/haku-dex-fixture.apk` and `dist/build.json`. A local development signing key is generated in ignored `.build/`; it is not a release signing identity. Keep that key locally for install-in-place updates, or uninstall a prior development build before installing one signed by another key.

The native reader's host security tests can be run independently:

```sh
mkdir -p .build/tests
cc -std=c11 -g -O1 -fsanitize=address,undefined \
  tests/native/reader_test.c -o .build/tests/reader-test
.build/tests/reader-test
```

[Architecture](docs/ARCHITECTURE.md) explains the loader hooks, original-byte validation, resource limits, root reader and sharing boundary. [BlackDex research](docs/BLACKDEX-FEASIBILITY.md) records source-pinned findings and the Android 13 adaptation plan.

## License and maintenance

Haku Android source is MIT licensed. The server retains its own upstream license and notices; its binary is not relicensed by this repository. BlackDex remains Apache-2.0 in its separate fork. See [third-party notices](THIRD_PARTY_NOTICES.md).

Do not put device identifiers, private target APKs, captured DEX files, root policies, signing keys or device logs in source commits or release assets. Reproducible owned fixtures and redacted validation summaries are included instead.
