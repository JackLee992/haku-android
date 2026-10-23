#!/usr/bin/env python3
"""Build SDK33 Java APKs without Gradle; Xposed API82 is compile-only and pinned."""
import argparse, hashlib, json, os, pathlib, shutil, subprocess, urllib.request, zipfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
API_URL='https://raw.githubusercontent.com/rovo89/XposedBridge/79f70cf567fdb42f83313f6cad97a6ffc878f3ac/de/robv/android/xposed/api/82/api-82.jar'
API_SHA='f48c635f1c7469fdec0e00ad2ea0b7a6b2f5b55065784a35b7ca3a84615e8e25'
def run(*args):subprocess.run([str(x) for x in args],check=True,env=ENV)
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def compile_java(sources,out,cp):
 out.mkdir(parents=True,exist_ok=True);run(JAVA/'bin/javac','-encoding','UTF-8','--release','8','-classpath',cp,'-d',out,*sources)
def dex(classes,out):
 out.mkdir(parents=True,exist_ok=True);jar=out/'input.jar';run(JAVA/'bin/jar','cf',jar,'-C',classes,'.');run(BT/'d8','--min-api','26','--lib',ANDROID,'--output',out,jar)
def package(name,classes,assets):
 work=BUILD/name;compiled=work/'resources.zip';run(BT/'aapt2','compile','--dir',ROOT/name/'res','-o',compiled)
 ap=work/'resources.ap_';argv=[BT/'aapt2','link','-o',ap,'--manifest',ROOT/name/'AndroidManifest.xml','-I',ANDROID,'--min-sdk-version','26','--target-sdk-version','33','--auto-add-overlay',compiled]
 if assets.exists():argv.extend(['-A',assets])
 run(*argv);d=work/'dex';dex(classes,d);unsigned=work/'unsigned.apk';shutil.copyfile(ap,unsigned)
 with zipfile.ZipFile(unsigned,'a',zipfile.ZIP_DEFLATED) as z:
  z.write(d/'classes.dex','classes.dex')
  if name=='app':
   reader=BUILD/'reader/arm64-v8a/libhaku_reader.so'
   if reader.exists():z.write(reader,'lib/arm64-v8a/libhaku_reader.so',compress_type=zipfile.ZIP_STORED)
 normalized=work/'normalized.apk'
 with zipfile.ZipFile(unsigned) as original,zipfile.ZipFile(normalized,'w') as clean:
  for name_ in sorted(original.namelist()):
   info=zipfile.ZipInfo(name_,date_time=(1980,1,1,0,0,0));info.compress_type=original.getinfo(name_).compress_type;info.external_attr=0o100644<<16;clean.writestr(info,original.read(name_))
 aligned=work/'aligned.apk';run(BT/'zipalign','-f','-p','4',normalized,aligned)
 output=DIST/('haku-android.apk' if name=='app' else 'haku-dex-fixture.apk');run(BT/'apksigner','sign','--ks',KEY,'--ks-pass','pass:android','--key-pass','pass:android','--out',output,aligned);run(BT/'apksigner','verify','--verbose',output)
 return {'path':str(output.relative_to(ROOT)),'sha256':digest(output),'bytes':output.stat().st_size}
if __name__=='__main__':
 parser=argparse.ArgumentParser();parser.add_argument('--sdk',default=os.environ.get('ANDROID_HOME',str(pathlib.Path.home()/'Library/Android/sdk')));parser.add_argument('--java-home',default=os.environ.get('JAVA_HOME','/opt/homebrew/Cellar/openjdk@17/17.0.20.1/libexec/openjdk.jdk/Contents/Home'));parser.add_argument('--build-tools',default='35.0.0');args=parser.parse_args()
 JAVA=pathlib.Path(args.java_home);SDK=pathlib.Path(args.sdk);BT=SDK/'build-tools'/args.build_tools;ANDROID=SDK/'platforms/android-33/android.jar';BUILD=ROOT/'.build';DIST=ROOT/'dist';BUILD.mkdir(exist_ok=True);DIST.mkdir(exist_ok=True);ENV={**os.environ,'JAVA_HOME':str(JAVA),'PATH':str(JAVA/'bin')+os.pathsep+os.environ['PATH']}
 api=BUILD/'xposed-api-82.jar'
 if not api.exists():
  with urllib.request.urlopen(API_URL) as response:api.write_bytes(response.read())
 if digest(api)!=API_SHA:raise SystemExit('Xposed API82 digest mismatch')
 KEY=BUILD/'development.keystore'
 if not KEY.exists():run(JAVA/'bin/keytool','-genkeypair','-keystore',KEY,'-alias','haku-development','-storepass','android','-keypass','android','-dname','CN=Haku Development','-keyalg','RSA','-keysize','2048','-validity','3650')
 reader_build=ROOT/'scripts/build-reader.py'
 if reader_build.exists():run('python3',reader_build)
 payload=BUILD/'payload/classes';compile_java(sorted((ROOT/'fixture/payload').rglob('*.java')),payload,str(ANDROID));dex(payload,BUILD/'payload/dex');raw=(BUILD/'payload/dex/classes.dex').read_bytes();assets=BUILD/'fixture/assets';assets.mkdir(parents=True,exist_ok=True);(assets/'payload.xor').write_bytes(bytes(b^0xA7 for b in raw))
 secondary_classes=BUILD/'payload-secondary/classes';compile_java(sorted((ROOT/'fixture/payload-secondary').rglob('*.java')),secondary_classes,str(ANDROID));dex(secondary_classes,BUILD/'payload-secondary/dex');secondary_raw=(BUILD/'payload-secondary/dex/classes.dex').read_bytes();(assets/'secondary.xor').write_bytes(bytes(b^0xA7 for b in secondary_raw))
 source_hash=hashlib.sha256()
 for source in sorted((ROOT/'app').rglob('*')):
  if source.is_file():source_hash.update(str(source.relative_to(ROOT)).encode());source_hash.update(source.read_bytes())
 build_id=source_hash.hexdigest();generated=BUILD/'generated/BuildInfo.java';generated.parent.mkdir(exist_ok=True);generated.write_text('package com.jacklee.haku.android; final class BuildInfo { static final String SOURCE_SHA256="'+build_id+'"; }\n')
 outputs=[]
 for name in ['app','fixture']:
  classes=BUILD/name/'classes'
  if classes.exists():shutil.rmtree(classes)
  compile_java(sorted((ROOT/name/'src').rglob('*.java'))+([generated] if name=='app' else []),classes,str(ANDROID)+os.pathsep+str(api));outputs.append(package(name,classes,ROOT/'app/assets' if name=='app' else assets))
 metadata={'schema':'haku.android.build.v1','appSourceSha256':build_id,'sdk':33,'minSdk':26,'buildTools':args.build_tools,'xposedApi':82,'xposedApiSource':API_URL,'xposedApiSha256':API_SHA,'payloadDexSha256':hashlib.sha256(raw).hexdigest(),'payloadDexBytes':len(raw),'secondaryPayloadDexSha256':hashlib.sha256(secondary_raw).hexdigest(),'secondaryPayloadDexBytes':len(secondary_raw),'artifacts':outputs,'signing':'local development key; not a release identity','readerIncluded':(BUILD/'reader/arm64-v8a/libhaku_reader.so').exists(),'readerSha256':digest(BUILD/'reader/arm64-v8a/libhaku_reader.so') if (BUILD/'reader/arm64-v8a/libhaku_reader.so').exists() else None}
 metadata['fixtureExpectations']={'processes':['main','worker'],'cases':['direct_nonzero_overwritten','heap_nonzero','readonly_nonzero','slice_nonzero','buffer_array_two_dex','disk_loader_deleted_after_capture','invalid_zero_dex'],'mainMarker':'haku_dynamic_dex_ok_v1','secondaryMarker':'haku_array_secondary_ok_v1','probeMethodsVerifiedPerLoader':160,'mainPayloadMinimumBytes':8193,'diskCaptureWaitMs':0,'readOnlyBacking':'direct','readOnlyRuntimeAssumption':'Android 13 DexFile uses isDirect()?null:array(), so heap read-only is not a supported success-case input','readOnlySource':'https://android.googlesource.com/platform/libcore/+/refs/tags/android-13.0.0_r1/dalvik/src/main/java/dalvik/system/DexFile.java#389','diskCaptureObservationRequiredForUnscopedFixturePass':False,'runtimeAcceptance':'Both process reports pass; scoped captures match both payload SHA256 values; extensionless disk payload is captured despite immediate source deletion; truncated 4096-byte main payload fails strict validation'}
 (DIST/'build.json').write_text(json.dumps(metadata,indent=2)+'\n')
 (DIST/'build-metadata.json').write_text(json.dumps(metadata,indent=2)+'\n');print(json.dumps(metadata,indent=2))
