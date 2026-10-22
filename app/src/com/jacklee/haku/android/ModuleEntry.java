package com.jacklee.haku.android;

import de.robv.android.xposed.*;
import de.robv.android.xposed.callbacks.XC_LoadPackage;
import java.nio.ByteBuffer;
import java.util.*;

/** LSPosed owns explicit user scope. There is deliberately no package allowlist. */
public final class ModuleEntry implements IXposedHookLoadPackage {
  static final ProcessInitGuard initialization = new ProcessInitGuard();

  static final java.util.concurrent.atomic.AtomicLong pendingBytes =
      new java.util.concurrent.atomic.AtomicLong();

  static void reserve(long bytes) {
    for (; ; ) {
      long now = pendingBytes.get();
      if (bytes > 48L * 1024 * 1024 - now)
        throw new IllegalArgumentException("pending_memory_limit");
      if (pendingBytes.compareAndSet(now, now + bytes)) return;
    }
  }

  public void handleLoadPackage(XC_LoadPackage.LoadPackageParam p) {
    String stage = "package_callback";
    try {
      if (p.packageName.equals("com.jacklee.haku.android")) {
        XposedHelpers.findAndHookMethod(
            MainActivity.class.getName(),
            p.classLoader,
            "moduleActive",
            XC_MethodReplacement.returnConstant(true));
        return;
      }
      if (p.appInfo == null || p.appInfo.dataDir == null) return;
      if (!initialization.claim(android.os.Process.myPid())) return;
      stage = "capture_store";
      final CaptureStore store = new CaptureStore(p.appInfo.dataDir, p.packageName, p.processName);
      store.metadata("xposedApiVersion", XposedBridge.getXposedVersion());
      stage = "hook_installation";
      int hooks = 0;
      try {
        Class<?> c = XposedHelpers.findClass("dalvik.system.InMemoryDexClassLoader", null);
        XposedBridge.hookAllConstructors(
            c,
            new XC_MethodHook() {
              protected void beforeHookedMethod(MethodHookParam param) {
                long reserved = 0;
                try {
                  ArrayList<byte[]> snapshots = new ArrayList<>();
                  for (Object arg : param.args) {
                    ByteBuffer[] buffers =
                        arg instanceof ByteBuffer
                            ? new ByteBuffer[] {(ByteBuffer) arg}
                            : arg instanceof ByteBuffer[] ? (ByteBuffer[]) arg : null;
                    if (buffers == null) continue;
                    for (ByteBuffer original : buffers) {
                      if (original == null) continue;
                      int length = original.remaining();
                      if (length > CaptureStore.MAX_DEX || snapshots.size() >= 4)
                        throw new IllegalArgumentException("memory_snapshot_limit");
                      reserve(length);
                      reserved += length;
                      byte[] bytes = BufferSnapshot.copy(original, CaptureStore.MAX_DEX);
                      snapshots.add(bytes);
                    }
                  }
                  param.setObjectExtra("haku_candidates", snapshots);
                  param.setObjectExtra("haku_reserved", reserved);
                } catch (Throwable e) {
                  pendingBytes.addAndGet(-reserved);
                  store.error("memory_snapshot", e);
                }
              }

              @SuppressWarnings("unchecked")
              protected void afterHookedMethod(MethodHookParam param) {
                Object value = param.getObjectExtra("haku_reserved");
                final long reserved = value instanceof Long ? (Long) value : 0;
                boolean submitted = false;
                try {
                  if (param.hasThrowable()) {
                    store.error("memory_load_failed", param.getThrowable());
                    return;
                  }
                  Object v = param.getObjectExtra("haku_candidates");
                  if (v != null) {
                    final ArrayList<byte[]> snapshots = (ArrayList<byte[]>) v;
                    submitted =
                        store.submit(
                            () -> {
                              try {
                                for (byte[] bytes : snapshots)
                                  store.write(bytes, "in_memory", "InMemoryDexClassLoader");
                              } finally {
                                pendingBytes.addAndGet(-reserved);
                              }
                            });
                  }
                } catch (Throwable e) {
                  store.error("memory_after", e);
                } finally {
                  if (!submitted) pendingBytes.addAndGet(-reserved);
                }
              }
            });
        hooks++;
      } catch (Throwable e) {
        store.error("install_memory_hook", e);
      }
      try {
        XposedBridge.hookAllConstructors(
            XposedHelpers.findClass("dalvik.system.DexClassLoader", null),
            new XC_MethodHook() {
              protected void afterHookedMethod(MethodHookParam p) {
                try {
                  if (p.hasThrowable()) store.error("disk_load_failed", p.getThrowable());
                  else if (p.args.length > 0 && p.args[0] instanceof String)
                    store.path((String) p.args[0], "dex_path");
                } catch (Throwable e) {
                  store.error("disk_after", e);
                }
              }
            });
        hooks++;
      } catch (Throwable e) {
        store.error("install_disk_hook", e);
      }
      try {
        XposedBridge.hookAllMethods(
            XposedHelpers.findClass("dalvik.system.DexFile", null),
            "loadDex",
            new XC_MethodHook() {
              protected void afterHookedMethod(MethodHookParam p) {
                try {
                  if (p.hasThrowable()) store.error("dexfile_load_failed", p.getThrowable());
                  else if (p.args.length > 0 && p.args[0] instanceof String)
                    store.path((String) p.args[0], "dex_path");
                } catch (Throwable e) {
                  store.error("dexfile_after", e);
                }
              }
            });
      } catch (Throwable e) {
        store.error("install_dexfile_hook", e);
      }
      try {
        XposedBridge.hookAllConstructors(
            XposedHelpers.findClass("dalvik.system.DexFile", null),
            new XC_MethodHook() {
              protected void afterHookedMethod(MethodHookParam p) {
                try {
                  if (p.hasThrowable()) store.error("dexfile_constructor_failed", p.getThrowable());
                  else if (p.args.length > 0) {
                    Object source = p.args[0];
                    if (source instanceof String) store.path((String) source, "dex_path");
                    else if (source instanceof java.io.File)
                      store.path(((java.io.File) source).getAbsolutePath(), "dex_path");
                  }
                } catch (Throwable e) {
                  store.error("dexfile_constructor_after", e);
                }
              }
            });
      } catch (Throwable e) {
        store.error("install_dexfile_constructor_hook", e);
      }
      store.metadata("primaryHookGroupsInstalled", hooks);
      if (hooks == 0) store.metadata("status", "package_only");
      stage = "package_queue";
      store.packagePath(p.appInfo.sourceDir, "apk_base");
      if (p.appInfo.splitSourceDirs != null)
        for (String split : p.appInfo.splitSourceDirs) store.packagePath(split, "apk_split");
    } catch (Throwable e) {
      String detail = "";
      if (e instanceof java.io.IOException) {
        String message = e.getMessage();
        if (message != null
            && java.util.Arrays.asList(
                    "spool_run_limit_clear_old_captures", "spool_mkdir", "manifest_rename")
                .contains(message)) detail = " code=" + message;
        else detail = " code=filesystem_io_error";
      }
      XposedBridge.log(
          "Haku capture initialization failed: stage="
              + stage
              + " pid="
              + android.os.Process.myPid()
              + " type="
              + e.getClass().getName()
              + detail);
    }
  }
}
