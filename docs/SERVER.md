# Haku server for Android

The companion reuses the maintained [Haku server fork](https://github.com/JackLee992/haku-server), based on Frida Core 17.24.3. It builds a separate Android executable from source. It does not rename a downloaded upstream `frida-server` binary.

The Android build pins Haku commit `069dc76eb6c0f666ba4db844596807592fc530b7`, Gum commit `3f82ef6a5b2413867835a45fe341913455473303`, the server's pinned releng submodule, and a checksum-verified local patch. The reported server version is `17.24.3+haku.2`; the Frida wire protocol version is `17.24.3`. The default endpoint is `127.0.0.1:57042`. Ports `27042` and `27043` are reserved for ordinary Frida and rejected by Haku. This build and control script do not stop or replace an ordinary Frida service.

## Build

Requirements: Python 3.11+, Node.js 18+, Git, Android NDK **r29**, and the native host C/C++ toolchain (Xcode command-line tools on macOS). The build system downloads its versioned dependency SDKs. The wrapper uses an isolated source clone, dependency cache and build directory; an existing server checkout is a read-only input.

```sh
python3 scripts/build-server.py \
  --source ../haku-server \
  --ndk "$ANDROID_NDK_ROOT" \
  --work-dir ../runs/haku-android-server-build
```

Omit `--source` to clone the fork from GitHub. `--work-dir` defaults to `.server-build` in this repository. Outputs default to `dist/server/haku-server-android-arm64` and `dist/server/build.json`; `--output-dir` overrides that destination. `--jobs` limits build parallelism.

The default `--compat native` builds an Android arm64 server with embedded arm64/arm32 agents and an arm32 helper. The arm64 helper backend is linked into the daemon and runs in-process, as designed by upstream. `--compat disabled` builds arm64 payloads only. Neither configuration promises x86 app emulation. The wrapper records the selected configuration, source revisions, NDK version, patch hash and final executable SHA256. Build success confirms compilation; physical-device attach/spawn and 32-bit target support require separate runtime checks.

The build follows the official [Frida Android cross-build and out-of-tree build workflow](https://frida.re/docs/building/) (`configure --host=android-arm64`), retaining the fork's source and upstream build system. Dependency SDK downloads are build inputs; the Haku executable, arm32 compatibility helper and both agents are compiled locally. Existing upstream native bootstrap/BPF/Dex helper artifacts retained in the pinned source are embedded by the upstream build.

## SELinux boundary

Upstream Android server startup calls `frida_selinux_patch_policy()`, which can alter the device's live policy. This Android distribution applies `patches/0001-preserve-android-selinux.patch` to remove that startup call and its unused header. The wrapper checks both the base commit and patch checksum before building. It never modifies the original source checkout.

The daemon runs under the device's existing access policy. Attach, spawn or helper execution may therefore fail on a particular device even with an authorized root shell. Record the concrete error and relevant device denial evidence; do not change SELinux mode, inject broad allow rules, or silently replace this binary with an unpatched daemon. The control script requires SELinux `Enforcing` before startup and checks it again afterward. This is a startup behavior change, not a claim that all Frida code paths have been removed or independently audited.

## Manual installation and control

Use only your own device or one you are explicitly authorized to assess. Root approval belongs to the device's root manager. The companion's Xposed module and server are separate components; the server control script does not install a module, grant root, reboot, create boot services, or change persistent security settings.

Copy these files to a temporary device location using your authorized transport:

- `dist/server/haku-server-android-arm64`
- `scripts/hakuctl-android.sh`

Verify the copied executable's SHA256 against `binary_sha256` in `dist/server/build.json`. In an already authorized root shell on the device:

```sh
sh /data/local/tmp/hakuctl-android.sh install \
  /data/local/tmp/haku-server-android-arm64 <binary_sha256-from-build.json>
sh /data/local/tmp/hakuctl-android.sh info
sh /data/local/tmp/hakuctl-android.sh start
sh /data/local/tmp/hakuctl-android.sh status
```

Replace the angle-bracket placeholder with the actual 64-character hash. `install` checks that hash and the Haku version, then installs a root-only executable at `/data/adb/haku/haku-server`. Startup is a separate action. Private port/PID/log files remain under `/data/adb/haku`; the base directory is mode `0700`. This is a manually managed service, so it must be started again after reboot.

```sh
sh /data/local/tmp/hakuctl-android.sh port       # print saved port, default 57042
sh /data/local/tmp/hakuctl-android.sh port 58000 # save, then restart to apply
sh /data/local/tmp/hakuctl-android.sh restart
sh /data/local/tmp/hakuctl-android.sh log
sh /data/local/tmp/hakuctl-android.sh stop
```

Update the companion's connection port after changing the daemon port. Control uses a PID file plus `/proc/PID/exe` identity checks; it does not use a name-wide kill. Stop the Haku daemon before installing a replacement binary. The listener stays on loopback. Host testing can use an explicit trusted USB forward to `tcp:57042`; a successful local app list alone does not prove attach, spawn, or collection success.

## Connect from the host on a custom port

After saving port 58000 and restarting the device daemon, forward that same port over the explicitly selected USB connection:

```sh
adb -s DEVICE_SERIAL forward tcp:58000 tcp:58000
```

Use a client with Frida protocol version **17.24.3**. The server's `+haku.2` suffix identifies the fork; it does not change the Python wire version. For example, in a Python environment containing `frida==17.24.3`:

```python
import frida

device = frida.get_device_manager().add_remote_device("127.0.0.1:58000")
processes = device.enumerate_processes()
print(f"Connected; {len(processes)} processes visible")
```

When finished, remove only this forward:

```sh
adb -s DEVICE_SERIAL forward --remove tcp:58000
```

To return to the default endpoint, save port 57042, restart the daemon, then change both the USB forward and client endpoint to 57042. A saved port is applied on the next restart. No listener is exposed on a LAN address. The current Haku Android phone UI exports through its local root reader; it has no server-host field, and the current Haku Mac GUI does not yet implement Android connection workflows.

## Distribution and notices

Keep the matching `build.json` with every executable. The build output also carries the unchanged server and Gum `COPYING` notices plus the Android patch. Preserve the Haku server's [COPYING](https://github.com/JackLee992/haku-server/blob/haku/COPYING) terms, original copyright notices, dependency notices, source revision and Android patch alongside binary distribution. Frida Core uses the upstream wxWindows Library Licence 3.1 (GNU Library GPL terms with its stated exception); the Android wrapper does not relicense its binary. Keep server source, build scripts and patch available in the corresponding release materials. Device identifiers, target applications, captured files, credentials and device logs do not belong in public source or release assets.
