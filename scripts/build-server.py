#!/usr/bin/env python3
"""Build the pinned Haku Android daemon from source, without touching the input checkout."""
from __future__ import annotations
import argparse
import hashlib
import json
import mmap
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
BASE_COMMIT = "069dc76eb6c0f666ba4db844596807592fc530b7"
GUM_COMMIT = "3f82ef6a5b2413867835a45fe341913455473303"
PATCH = ROOT / "patches/0001-preserve-android-selinux.patch"
VERSION = "17.24.3+haku.2"
PATCH_SHA256 = "ce35616b8fd57af956835cd621e2a0f75d0cebc49689d9fe02c826b6aff1cb6e"


def run(argv, **kwargs):
    print("+ " + " ".join(map(str, argv)), flush=True)
    return subprocess.run(list(map(str, argv)), check=True, **kwargs)


def output(argv, **kwargs):
    return subprocess.check_output(list(map(str, argv)), text=True, **kwargs).strip()


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checkout(source, destination, revision):
    if not (destination / ".git").exists():
        run(["git", "clone", "--no-checkout", source, destination])
        run(["git", "-C", destination, "checkout", "--detach", revision])
    actual = output(["git", "-C", destination, "rev-parse", "HEAD"])
    if actual != revision:
        raise SystemExit(f"Existing checkout has another revision: {destination}: {actual}")


def main():
    if sys.version_info < (3, 11):
        raise SystemExit("Python 3.11+ is required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", default="https://github.com/JackLee992/haku-server.git",
                        help="Haku server Git URL or existing checkout (read only)")
    parser.add_argument("--work-dir", type=Path, default=ROOT / ".server-build")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "dist/server")
    parser.add_argument("--ndk", type=Path, default=os.environ.get("ANDROID_NDK_ROOT"), required=not bool(os.environ.get("ANDROID_NDK_ROOT")))
    parser.add_argument("--compat", choices=["native", "disabled"], default="native",
                        help="native embeds Android arm32 helper/agent; disabled is arm64 only")
    parser.add_argument("--jobs", type=int, default=min(os.cpu_count() or 4, 8))
    args = parser.parse_args()
    work = args.work_dir.resolve()
    source = Path(args.source).expanduser()
    local = source.resolve() if source.exists() else None
    ndk = args.ndk.expanduser().resolve()
    props = (ndk / "source.properties").read_text()
    if "Pkg.Revision = 29." not in props:
        raise SystemExit("This pinned releng requires Android NDK r29")
    if sha(PATCH) != PATCH_SHA256:
        raise SystemExit("Build patch checksum differs from reviewed patch")
    work.mkdir(parents=True, exist_ok=True)
    tree = work / "source"
    checkout(local or args.source, tree, BASE_COMMIT)
    # Local clones preserve exact Git objects while avoiding redundant network downloads.
    if local:
        releng_rev = output(["git", "-C", tree, "rev-parse", "HEAD:releng"])
        checkout(local / "releng", tree / "releng", releng_rev)
        for name in ("meson", "tomlkit"):
            revision = output(["git", "-C", tree / "releng", "rev-parse", f"HEAD:{name}"])
            checkout(local / "releng" / name, tree / "releng" / name, revision)
    else:
        run(["git", "-C", tree, "submodule", "update", "--init", "--recursive"])
    gum = tree / "subprojects/frida-gum"
    checkout(local / "subprojects/frida-gum" if local else "https://github.com/frida/frida-gum.git", gum, GUM_COMMIT)
    # The patch is context checked. Accept only precisely the already-applied patch on reruns.
    check = subprocess.run(["git", "-C", str(tree), "apply", "--check", str(PATCH)], capture_output=True)
    if check.returncode == 0:
        run(["git", "-C", tree, "apply", PATCH])
    else:
        run(["git", "-C", tree, "apply", "--reverse", "--check", PATCH])
    run(["git", "-C", tree, "diff", "--exit-code", "--", ".", ":(exclude)server/server-glue.c"])
    diff = output(["git", "-C", tree, "diff", "--", "server/server-glue.c"])
    if "frida_selinux_patch_policy ();" not in diff or "frida_selinux_patch_policy ();" in (tree / "server/server-glue.c").read_text():
        raise SystemExit("SELinux startup patch verification failed")
    # Cache writes are confined to work, including when the input checkout is local.
    deps = work / "deps"
    deps.mkdir(exist_ok=True)
    if local:
        host = f"{platform.system().lower().replace('darwin', 'macos')}-{platform.machine().replace('aarch64', 'arm64')}"
        for name in (f"toolchain-{host}", f"sdk-{host}"):
            cached = local / "deps" / name
            if cached.exists() and not (deps / name).exists():
                shutil.copytree(cached, deps / name, symlinks=True)
    build = work / f"android-arm64-{args.compat}"
    build.mkdir(exist_ok=True)
    env = os.environ.copy()
    env.update(PYTHON=sys.executable, ANDROID_NDK_ROOT=str(ndk), FRIDA_DEPS=str(deps))
    # Do not inherit an unrelated in-tree build path.
    env.pop("MESON_BUILD_ROOT", None)
    flags = ["--host=android-arm64", "--prefix=/usr", "--with-frida-version=17.24.3",
             "--enable-server", "--disable-gadget", "--disable-portal", "--disable-inject",
             "--disable-tests", "--disable-compiler-backend", "--disable-fruity-backend",
             "--disable-droidy-backend", "--disable-simmy-backend", "--disable-barebone-backend",
             "--with-assets=embedded", f"--with-compat={args.compat}"]
    requested_config = {"base_commit": BASE_COMMIT, "patch_sha256": PATCH_SHA256,
                        "ndk": str(ndk), "configure_flags": flags}
    config_file = build / "haku-build-config.json"
    if config_file.exists():
        if json.loads(config_file.read_text()) != requested_config:
            raise SystemExit("Existing build configuration differs; use a fresh --work-dir")
    elif (build / "build.ninja").exists():
        raise SystemExit("Existing build lacks Haku configuration provenance; use a fresh --work-dir")
    else:
        config_file.write_text(json.dumps(requested_config, indent=2) + "\n")
    if not (build / "build.ninja").exists():
        run([tree / "configure", *flags], cwd=build, env=env)
    meson = tree / "releng/meson/meson.py"
    run([sys.executable, meson, "compile", "-C", build, "-j", args.jobs, "haku-server"], env=env)
    binary = build / "server/haku-server"
    with binary.open("rb") as stream:
        header = stream.read(20)
    if header[:5] != b"\x7fELF\x02" or int.from_bytes(header[18:20], "little") != 183:
        raise SystemExit("Expected a 64-bit ELF server")
    outdir = args.output_dir.resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    artifact = outdir / "haku-server-android-arm64"
    shutil.copy2(binary, artifact)
    artifact.chmod(0o755)
    shutil.copy2(tree / "COPYING", outdir / "COPYING.haku-server")
    shutil.copy2(gum / "COPYING", outdir / "COPYING.frida-gum")
    shutil.copy2(PATCH, outdir / PATCH.name)
    payload_files = {"agent_arm64": build / "src/frida-data-agent-blob.S.p/frida-agent-64.so"}
    if args.compat == "native":
        payload_files.update(agent_arm32=build / "src/frida-data-agent-blob.S.p/frida-agent-32.so",
                             helper_arm32=build / "src/frida-data-helper-process.vapi.p/frida-helper-32")
    payloads = {}
    with artifact.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
        for name, path in payload_files.items():
            raw = path.read_bytes()
            offset = data.find(raw) if raw else -1
            if offset < 0:
                raise SystemExit(f"Expected embedded payload missing from executable: {name}")
            payloads[name] = {"size": len(raw), "sha256": sha(path), "embedded_offset": offset,
                              "format": output(["file", "-b", path])}
    metadata = {
        "name": "haku-server", "version": VERSION, "frida_protocol_version": "17.24.3",
        "base_commit": BASE_COMMIT, "gum_commit": GUM_COMMIT,
        "releng_commit": output(["git", "-C", tree / "releng", "rev-parse", "HEAD"]),
        "patch": PATCH.name, "patch_sha256": sha(PATCH),
        "build_wrapper_sha256": sha(Path(__file__)),
        "android_preserve_selinux_patch_applied": True,
        "selinux_policy_mutation_on_startup": False, "selinux_mode_change": False,
        "host": "android-arm64", "assets": "embedded", "compat": args.compat,
        "helper_arm64": "in-process backend linked into daemon", "embedded_payloads": payloads,
        "configure_flags": flags, "ndk_revision": next(x.split("=", 1)[1].strip() for x in props.splitlines() if x.startswith("Pkg.Revision")),
        "binary": artifact.name, "binary_sha256": sha(artifact), "binary_size": artifact.stat().st_size,
        "binary_format": output(["file", artifact]), "build_dir": str(build),
        "runtime_verified": False,
    }
    (outdir / "build.json").write_text(json.dumps(metadata, indent=2) + "\n")
    print(json.dumps(metadata, indent=2))


if __name__ == "__main__":
    main()
