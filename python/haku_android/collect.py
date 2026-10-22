"""Read-only collection from an explicitly selected device and application."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import time
import zipfile
from .dex import validate_dex, MAX_DEX_BYTES

PACKAGE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+")
RUN = re.compile(r"[A-Za-z0-9_-]{1,100}")
OBJECT = re.compile(r"objects/([a-f0-9]{64})\.dex")


def unique_object(pairs):
    result = {}
    for k,v in pairs:
        if k in result: raise ValueError("duplicate JSON key")
        result[k]=v
    return result


def decode_json(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


class Device:
    def __init__(self, serial, adb="adb"):
        if not serial or not re.fullmatch(r"[A-Za-z0-9_.:-]+",serial):
            raise ValueError("an explicit ADB serial is required")
        self.base=[adb,"-s",serial]

    def run(self,args,timeout=30):
        p=subprocess.run(self.base+args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
        if p.returncode:raise RuntimeError(p.stderr.decode("utf-8","replace").strip() or "device command failed")
        return p.stdout

    def shell(self,args):
        return self.run(["shell",shlex.join(args)]).decode("utf-8","replace")

    def root_reader(self,reader,*args):
        command=shlex.join(["su","-c",shlex.join([reader,*map(str,args)])])
        return self.run(["exec-out",command])

    def package(self,package,user=0):
        if not PACKAGE.fullmatch(package):raise ValueError("invalid Android package syntax")
        if type(user) is not int or user<0:raise ValueError("invalid Android user")
        listing=self.shell(["cmd","package","list","packages","-U","--user",str(user),package])
        match=re.search(r"^package:"+re.escape(package)+r"\s+uid:(\d+)\s*$",listing,re.M)
        if not match:raise ValueError("selected package is not installed for this user")
        uid=int(match.group(1));dump=self.shell(["dumpsys","package",package])
        m=re.search(r"^\s*dataDir=(\S+)\s*$",dump,re.M)
        if not m:raise ValueError("PackageManager did not return an application data directory")
        data_dir=m.group(1)
        if user!=0:
            if not data_dir.endswith("/"+package):raise ValueError("unexpected package data directory")
            data_dir=f"/data/user/{user}/{package}"
        paths=self.shell(["cmd","package","path","--user",str(user),package])
        apks=[line[8:] for line in paths.splitlines() if line.startswith("package:")]
        if not apks or any(not p.startswith("/") or not p.endswith(".apk") for p in apks):
            raise ValueError("PackageManager returned no valid APK paths")
        return {"package":package,"userId":user,"uid":uid,"dataDir":data_dir,"apkPaths":apks}

    def reader_path(self):
        dump=self.shell(["dumpsys","package","com.jacklee.haku.android"])
        m=re.search(r"^\s*legacyNativeLibraryDir=(\S+)\s*$",dump,re.M)
        if not m:raise ValueError("install the built Haku Android APK, or pass --reader")
        # Android's PackageManager installs arm64-v8a native libraries as lib/arm64.
        return m.group(1)+"/arm64/libhaku_reader.so"


def collect(device,package,output,*,user=0,reader=None,run="latest",dexdump=None):
    output=Path(output)
    if output.exists():raise ValueError("output must be a new directory")
    meta=device.package(package,user)
    reader=reader or device.reader_path()
    reader_info=decode_json(device.root_reader(reader,"info"))
    if reader_info.get("schema")!="haku.reader.v1":raise ValueError("unsupported native reader identity")
    entries=decode_json(device.root_reader(reader,"list",package,meta["dataDir"],meta["uid"]))
    if not isinstance(entries,list) or len(entries)>32768:raise ValueError("invalid capture inventory")
    sessions=[]
    for entry in entries:
        name=entry.get("run","")
        if not RUN.fullmatch(name):raise ValueError("unsafe session identifier")
        if entry.get("path")=="manifest.json":sessions.append(name)
    sessions=sorted(set(sessions),key=lambda s:(int(s.split("-")[0]) if s.split("-")[0].isdigit() else 0,s))
    if run=="latest":chosen=sessions[-1:]  # An old success is never merged into a new session.
    elif run=="all":chosen=sessions
    elif RUN.fullmatch(run) and run in sessions:chosen=[run]
    else:raise ValueError("requested capture session was not found")
    output.mkdir(parents=True)
    (output/"package").mkdir();(output/"capture-v1").mkdir()
    report={"schema":"haku.android.export.v1","package":package,"userId":user,
            "createdAt":int(time.time()*1000),"selection":run,"reader":reader_info,
            "coverage":"observed_java_loaders","completeApplication":False,
            "transformed":False,"packageExport":{"status":"FAILED","files":[]},
            "sessions":[],"runtimeExport":{"status":"NO_CAPTURE","validated":0,"rejected":0},
            "limitations":["Loader constructor return does not prove every class or method was executed.",
                           "Native-only loaders, method-level decryption, CDEX/VDEX/OAT and DEX041 are not covered.",
                           "A package copy does not establish runtime unpacking or a reinstallable modified APK."]}
    budget=512*1024*1024
    try:
        for i,remote in enumerate(meta["apkPaths"]):
            local=output/"package"/("base.apk" if i==0 else f"split-{i}.apk")
            device.run(["pull",remote,str(local)],timeout=120)
            budget-=local.stat().st_size
            if budget<0:raise ValueError("export size limit exceeded")
            with zipfile.ZipFile(local) as z:
                if len(z.infolist())>65536 or z.testzip() is not None:raise ValueError("APK ZIP integrity failed")
            report["packageExport"]["files"].append({"path":str(local.relative_to(output)),"bytes":local.stat().st_size,
                                                       "sha256":hashlib.sha256(local.read_bytes()).hexdigest()})
        report["packageExport"]["status"]="VALIDATED"
        for name in chosen:
            raw=device.root_reader(reader,"read",package,meta["dataDir"],meta["uid"],name,"manifest.json")
            if len(raw)>4*1024*1024:raise ValueError("manifest size limit exceeded")
            manifest=decode_json(raw)
            if manifest.get("schema")!="haku.capture.v1" or manifest.get("package")!=package or manifest.get("uid")!=meta["uid"]:
                raise ValueError("capture identity mismatch")
            if not manifest.get("moduleLoaded"):raise ValueError("no module-loaded receipt")
            files=manifest.get("files",[])
            if not isinstance(files,list) or len(files)>512:raise ValueError("invalid capture file list")
            root=output/"capture-v1"/name;root.mkdir();(root/"objects").mkdir()
            (root/"manifest.json").write_bytes(raw)
            session={"run":name,"pid":manifest.get("pid"),"process":manifest.get("process"),
                     "moduleVersion":manifest.get("moduleVersion"),"buildId":manifest.get("buildId"),
                     "xposedApiVersion":manifest.get("xposedApiVersion"),"validatedRuntime":0,"rejectedRuntime":0,
                     "captureErrors":len(manifest.get("errors",[])),"files":[]}
            cache={}
            for item in files:
                path=item.get("path","");match=OBJECT.fullmatch(path)
                if not match or item.get("sha256")!=match.group(1):raise ValueError("unsafe or inconsistent capture object")
                if type(item.get("bytes")) is not int or not 0<=item["bytes"]<=MAX_DEX_BYTES:raise ValueError("invalid object size")
                if path not in cache:
                    data=device.root_reader(reader,"read",package,meta["dataDir"],meta["uid"],name,path)
                    budget-=len(data)
                    if budget<0 or len(data)!=item["bytes"] or hashlib.sha256(data).hexdigest()!=match.group(1):
                        raise ValueError("capture length or SHA256 mismatch")
                    (root/path).write_bytes(data)
                    validation=validate_dex(data)
                    if dexdump and validation["valid"]:
                        parsed=subprocess.run([str(dexdump),"-f",str(root/path)],capture_output=True,timeout=30)
                        (root/(match.group(1)+".dexdump.txt")).write_bytes(parsed.stdout+parsed.stderr)
                        validation["independentParser"]={"tool":"Android SDK dexdump","exitCode":parsed.returncode,"passed":parsed.returncode==0}
                        if parsed.returncode:validation["valid"]=False;validation["detail"]="independent_parser_rejected"
                    cache[path]={"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),"validation":validation}
                cached=cache[path]
                # Each manifest observation is independently bound to the cached original.
                # A repeated path must not bypass contradictory length/hash declarations.
                if cached["bytes"]!=item["bytes"] or cached["sha256"]!=item["sha256"]:
                    raise ValueError("capture length or SHA256 mismatch")
                validation=cached["validation"]
                origin=item.get("origin");runtime=origin in ("in_memory","dex_path")
                returned=item.get("loaderConstructorReturned",item.get("loadSucceeded",False)) is True
                if runtime:
                    key="validatedRuntime" if validation["valid"] and returned else "rejectedRuntime"
                    session[key]+=1
                session["files"].append({"path":path,"origin":origin,"loaderConstructorReturned":returned,
                                         "classAcceptance":"not_observed","validation":validation})
            has_failures=bool(session["rejectedRuntime"] or session["captureErrors"])
            session["status"]=("PARTIAL" if has_failures else "VALIDATED") if session["validatedRuntime"] else ("FAILED" if has_failures else "NO_CAPTURE")
            report["sessions"].append(session)
        validated=sum(s["validatedRuntime"] for s in report["sessions"])
        rejected=sum(s["rejectedRuntime"] for s in report["sessions"])
        errors=sum(s["captureErrors"] for s in report["sessions"])
        report["runtimeExport"]={"status":("PARTIAL" if rejected or errors else "VALIDATED") if validated else ("FAILED" if rejected or errors else "NO_CAPTURE"),
                                  "validated":validated,"rejected":rejected,"captureErrors":errors}
        report["status"]="evidence_exported"
        (output/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
        archive=output/"export.zip";partial=output/"export.zip.partial"
        members=[p for p in output.rglob("*") if p.is_file() and p not in (archive,partial)]
        with zipfile.ZipFile(partial,"x",zipfile.ZIP_DEFLATED,compresslevel=6) as z:
            for p in sorted(members):z.write(p,p.relative_to(output).as_posix())
        with zipfile.ZipFile(partial) as z:
            if z.testzip() is not None or set(z.namelist())!={p.relative_to(output).as_posix() for p in members}:
                raise ValueError("final export ZIP verification failed")
            for p in members:
                if z.read(p.relative_to(output).as_posix())!=p.read_bytes():raise ValueError("archive member changed")
        partial.rename(archive)
        return report
    except BaseException as exc:
        report["runtimeExport"]["status"]="FAILED"
        report["status"]="FAILED";report["error"]=type(exc).__name__+": "+str(exc)
        (output/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
        raise

