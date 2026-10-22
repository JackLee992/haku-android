#!/usr/bin/env python3
"""Compile Haku's bounded root spool reader as an Android arm64 PIE executable."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess

ROOT = Path(__file__).resolve().parents[1]
def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()
def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ndk', type=Path, default=os.environ.get('ANDROID_NDK_ROOT', str(Path.home()/'Library/Android/sdk/ndk/29.0.14206865')))
    args = p.parse_args()
    ndk = args.ndk.expanduser().resolve()
    props = (ndk/'source.properties').read_text()
    version = next(x.split('=',1)[1].strip() for x in props.splitlines() if x.startswith('Pkg.Revision'))
    if not version.startswith('29.'): raise SystemExit('NDK r29 required')
    host = {'Darwin':'darwin-x86_64', 'Linux':'linux-x86_64'}.get(platform.system())
    if host is None: raise SystemExit('Unsupported build host')
    compiler = ndk/'toolchains/llvm/prebuilt'/host/'bin/aarch64-linux-android26-clang'
    source = ROOT/'native/haku_reader.c'
    output = ROOT/'.build/reader/arm64-v8a/libhaku_reader.so'
    output.parent.mkdir(parents=True, exist_ok=True)
    flags = ['-std=c11','-O2','-Wall','-Wextra','-Werror','-fPIE','-pie','-fstack-protector-strong','-D_FORTIFY_SOURCE=2','-Wl,-z,relro,-z,now,-z,noexecstack','-Wl,--build-id=sha1','-s']
    subprocess.run([str(compiler),*flags,str(source),'-o',str(output)],check=True)
    header = output.read_bytes()[:20]
    if header[:5] != b'\x7fELF\x02' or int.from_bytes(header[18:20],'little') != 183: raise SystemExit('Unexpected reader binary format')
    output.chmod(0o755)
    metadata = {'schema':'haku.reader.build.v1','source':str(source.relative_to(ROOT)),'sourceSha256':digest(source),'toolchain':str(compiler),'toolchainSha256':digest(compiler.resolve()),'clangBinarySha256':digest((compiler.parent/'clang').resolve()),'buildWrapperSha256':digest(Path(__file__)),'ndkRevision':version,'compilerVersion':subprocess.check_output([str(compiler),'--version'],text=True).splitlines()[0],'flags':flags,'artifact':str(output.relative_to(ROOT)),'sha256':digest(output),'bytes':output.stat().st_size,'runtimeVerified':False}
    (output.parent.parent/'build.json').write_text(json.dumps(metadata,indent=2)+'\n')
    print(json.dumps(metadata,indent=2))
if __name__ == '__main__': main()
