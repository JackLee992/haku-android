#!/usr/bin/env python3
"""Collect and independently verify one explicitly selected app's Haku captures."""
from pathlib import Path
import argparse,json,os,sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"python"))
from haku_android.collect import Device,collect

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--serial',required=True);p.add_argument('--package',required=True)
    p.add_argument('--user',type=int,default=0);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--reader',help='Explicit installed Haku native-reader path; default resolves the module APK')
    p.add_argument('--run',default='latest',help='latest (default), all, or explicit capture run ID')
    p.add_argument('--dexdump',type=Path,help='Optional independent Android SDK parser')
    a=p.parse_args()
    if a.dexdump is None:
        sdk=Path(os.environ.get('ANDROID_SDK_ROOT',str(Path.home()/'Library/Android/sdk')))
        candidates=sorted((sdk/'build-tools').glob('*/dexdump'))
        if candidates:a.dexdump=candidates[-1]
    try:
        result=collect(Device(a.serial),a.package,a.output,user=a.user,reader=a.reader,run=a.run,dexdump=a.dexdump)
        print(json.dumps({'output':str(a.output),'packageExport':result['packageExport']['status'],
                          'runtimeExport':result['runtimeExport'],'sessions':len(result['sessions'])},indent=2))
    except Exception as e:
        print(type(e).__name__+': '+str(e),file=sys.stderr);return 1
    return 0
if __name__=='__main__':raise SystemExit(main())
