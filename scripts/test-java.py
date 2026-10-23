#!/usr/bin/env python3
"""Pure JVM capture tests plus APK compile-only and encrypted-fixture checks."""
import hashlib,os,pathlib,subprocess,zipfile
root=pathlib.Path(__file__).resolve().parents[1]
java=pathlib.Path(os.environ.get('JAVA_HOME','/opt/homebrew/Cellar/openjdk@17/17.0.20.1/libexec/openjdk.jdk/Contents/Home'))
out=root/'.build/tests';out.mkdir(parents=True,exist_ok=True)
sources=[root/'app/src/com/jacklee/haku/android/DexValidator.java',root/'app/src/com/jacklee/haku/android/BufferSnapshot.java',root/'app/src/com/jacklee/haku/android/ExportPaths.java',root/'app/src/com/jacklee/haku/android/ArchiveVerifier.java',root/'app/src/com/jacklee/haku/android/ProcessInitGuard.java',root/'app/src/com/jacklee/haku/android/RootShell.java',root/'tests/java/CaptureCoreTest.java',root/'tests/java/RootShellTest.java',root/'app/src/com/jacklee/haku/android/ReceiptPolicy.java',root/'tests/java/ReceiptPolicyTest.java']
subprocess.run([str(java/'bin/javac'),'--release','8','-d',str(out),*[str(s) for s in sources]],check=True)
payload=root/'.build/payload/dex/classes.dex'
subprocess.run([str(java/'bin/java'),'-cp',str(out),'CaptureCoreTest',str(payload),str(root/'.build/payload-secondary/dex/classes.dex')],check=True)
subprocess.run([str(java/'bin/java'),'-cp',str(out),'RootShellTest'],check=True)
subprocess.run([str(java/'bin/java'),'-cp',str(out),'ReceiptPolicyTest',str(payload)],check=True)
with zipfile.ZipFile(root/'dist/haku-android.apk') as z:
 dex=z.read('classes.dex');assert 'lib/arm64-v8a/libhaku_reader.so' in z.namelist();assert b'Lde/robv/android/xposed/IXposedHookLoadPackage;' in dex
 dump=subprocess.check_output([str(pathlib.Path(os.environ.get('ANDROID_HOME',str(pathlib.Path.home()/'Library/Android/sdk')))/'build-tools/35.0.0/dexdump'),str(root/'.build/app/dex/classes.dex')],text=True)
 class_descriptors=[line for line in dump.splitlines() if 'Class descriptor' in line]
 assert not any('Lde/robv/android/xposed/' in line for line in class_descriptors),'Xposed implementation shipped in APK'
 print('APK check: no Xposed class definitions bundled')
 assert z.read('assets/xposed_init').strip()==b'com.jacklee.haku.android.ModuleEntry'
with zipfile.ZipFile(root/'dist/haku-dex-fixture.apk') as z:
 decoded=bytes(b^0xA7 for b in z.read('assets/payload.xor'));assert decoded==payload.read_bytes();assert z.read('assets/payload.xor')[:4]!=b'dex\n'
 assert decoded not in z.read('classes.dex');assert bytes(b^0xA7 for b in z.read('assets/secondary.xor'))==(root/'.build/payload-secondary/dex/classes.dex').read_bytes();assert b'Lcom/jacklee/haku/payload/Secret;' not in z.read('classes.dex')
print('APK checks: Xposed init present; genuine fixture payload encoded and independently matched')
