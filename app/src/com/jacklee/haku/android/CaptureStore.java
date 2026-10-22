package com.jacklee.haku.android;

import android.os.Process;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.zip.*;
import org.json.*;

final class CaptureStore {
  static final int MAX_DEX = 32 * 1024 * 1024, MAX_OBJECTS = 128;
  static final long MAX_TOTAL = 128L * 1024 * 1024;
  final File run;
  final File spool;
  final JSONObject manifest = new JSONObject();
  final JSONArray files = new JSONArray(), errors = new JSONArray();
  final ThreadPoolExecutor worker =
      new ThreadPoolExecutor(
          1,
          1,
          0,
          TimeUnit.SECONDS,
          new ArrayBlockingQueue<Runnable>(8),
          r -> {
            Thread t = new Thread(r, "haku-capture");
            captureThread = t;
            t.setDaemon(true);
            return t;
          },
          new ThreadPoolExecutor.AbortPolicy());
  volatile Thread captureThread;
  long total = 0;
  int objects = 0;
  final Set<String> seen = new HashSet<>();

  CaptureStore(String dataDir, String pkg, String process) throws Exception {
    long start = System.currentTimeMillis();
    spool = new File(dataDir, "files/haku/capture-v1").getCanonicalFile();
    spool.mkdirs();
    String[] runs = spool.list((dir, name) -> name.matches("[0-9]+-[0-9]+"));
    if (runs != null && runs.length >= 32)
      throw new IOException("spool_run_limit_clear_old_captures");
    run = new File(spool, start + "-" + Process.myPid());
    if (!run.mkdirs() && !run.isDirectory()) throw new IOException("spool_mkdir");
    manifest
        .put("schema", "haku.capture.v1")
        .put("package", pkg)
        .put("process", process)
        .put("pid", Process.myPid())
        .put("uid", Process.myUid())
        .put("userId", Process.myUid() / 100000)
        .put("startedAt", start)
        .put("moduleVersion", "0.1.0")
        .put("buildId", BuildInfo.SOURCE_SHA256)
        .put("moduleLoaded", true)
        .put("status", "runtime_capture_available")
        .put("files", files)
        .put("errors", errors)
        .put("repairPolicy", "original_bytes_only_no_repair");
    save();
  }

  boolean submit(Runnable r) {
    try {
      worker.execute(
          () -> {
            try {
              r.run();
            } catch (Throwable e) {
              error("capture", e);
            }
          });
      return true;
    } catch (Throwable e) {
      error("queue_full", e);
      return false;
    }
  }

  static String bounded(String value, int limit) {
    return value == null ? "" : value.length() <= limit ? value : value.substring(0, limit);
  }

  synchronized void error(String stage, Throwable e) {
    try {
      if (errors.length() < 100)
        errors.put(
            new JSONObject()
                .put("stage", bounded(stage, 1024))
                .put("type", e.getClass().getName())
                .put("message", bounded(String.valueOf(e.getMessage()), 1024))
                .put("time", System.currentTimeMillis()));
      save();
    } catch (Throwable ignored) {
    }
  }

  synchronized void metadata(String key, Object value) {
    try {
      manifest.put(key, value);
      save();
    } catch (Throwable e) {
      error("metadata", e);
    }
  }

  synchronized void event(String stage, String detail) {
    error(stage, new IOException(detail));
  }

  void bytes(byte[] b, String origin, String source) {
    submit(() -> write(b, origin, source));
  }

  synchronized void write(byte[] b, String origin, String source) {
    try {
      DexValidator.Result v = DexValidator.validate(b);
      String sha = DexValidator.sha256(b);
      source = bounded(source, 4096);
      String key = origin + ":" + sha + ":" + source;
      if (seen.contains(key)) return;
      if (files.length() >= 512) throw new IOException("entry_limit");
      if (b.length > MAX_DEX || objects >= MAX_OBJECTS || total + b.length > MAX_TOTAL)
        throw new IOException("run_limit");
      File dir = new File(run, "objects");
      dir.mkdirs();
      File out = new File(dir, sha + ".dex");
      if (!out.exists()) {
        try (RandomAccessFile quota = new RandomAccessFile(new File(spool, ".quota.lock"), "rw");
            java.nio.channels.FileLock lock = quota.getChannel().lock()) {
          long diskBytes = 0;
          int diskObjects = 0;
          File[] runs = spool.listFiles();
          if (runs != null)
            for (File r : runs) {
              if (!r.getName().matches("[0-9]+-[0-9]+")
                  || !r.getCanonicalFile().equals(r.getAbsoluteFile())) continue;
              File objectDir = new File(r, "objects");
              if (!objectDir.getCanonicalFile().equals(objectDir.getAbsoluteFile())) continue;
              File[] objects = objectDir.listFiles();
              if (objects != null)
                for (File object : objects) {
                  if (++diskObjects > 4096) throw new IOException("spool_object_limit");
                  diskBytes += object.length();
                }
            }
          if (diskBytes + b.length > 256L * 1024 * 1024)
            throw new IOException("spool_byte_limit_clear_old_captures");
          File tmp = new File(dir, sha + ".tmp");
          try (FileOutputStream stream = new FileOutputStream(tmp)) {
            stream.write(b);
            stream.getFD().sync();
          }
          if (!tmp.renameTo(out)) throw new IOException("object_rename");
          total += b.length;
          objects++;
        }
      }
      files.put(
          new JSONObject()
              .put("path", "objects/" + out.getName())
              .put("sha256", sha)
              .put("bytes", b.length)
              .put("origin", origin)
              .put("source", bounded(source, 4096))
              .put("loadSucceeded", true)
              .put(
                  "loadSucceededMeaning", "loader_constructor_or_loadDex_returned_without_throwing")
              .put("loaderConstructorReturned", !origin.startsWith("apk_"))
              .put("classAcceptance", "not_observed")
              .put(
                  "byteObservation",
                  origin.equals("in_memory")
                      ? "constructor_input_before_load"
                      : origin.startsWith("apk_")
                          ? "installed_package_entry"
                          : "file_after_constructor_before_return")
              .put("repairStatus", "original_unmodified")
              .put("validation", new JSONObject().put("valid", v.valid).put("detail", v.detail))
              .put("capturedAt", System.currentTimeMillis()));
      seen.add(key);
      manifest.put("storedBytes", total).put("objectCount", objects);
      save();
    } catch (Throwable e) {
      error("write", e);
    }
  }

  void snapshot(InputStream stream, long expected, String origin, String source) throws Exception {
    if (expected < 0 || expected > MAX_DEX) {
      stream.close();
      throw new IOException("source_size_limit");
    }
    try {
      ModuleEntry.reserve(expected);
    } catch (RuntimeException error) {
      stream.close();
      throw error;
    }
    boolean submitted = false;
    try {
      byte[] bytes = read(stream);
      if (bytes.length != expected) throw new IOException("source_changed_during_snapshot");
      if (Thread.currentThread() == captureThread) {
        write(bytes, origin, source);
        return;
      }
      submitted =
          submit(
              () -> {
                try {
                  write(bytes, origin, source);
                } finally {
                  ModuleEntry.pendingBytes.addAndGet(-expected);
                }
              });
    } finally {
      if (!submitted) ModuleEntry.pendingBytes.addAndGet(-expected);
    }
  }

  /** Reads before the successful constructor hook returns, so callers may delete immediately. */
  void path(String path, String origin) {
    if (path == null) return;
    for (String p : path.split(java.io.File.pathSeparator)) {
      File file = new File(p);
      try {
        if (!file.isFile()) {
          event("path_missing", p);
          continue;
        }
        byte[] magic = new byte[4];
        try (InputStream input = new FileInputStream(file)) {
          if (input.read(magic) != 4) throw new IOException("source_header_short");
        }
        if (magic[0] == 'd' && magic[1] == 'e' && magic[2] == 'x' && magic[3] == '\n') {
          snapshot(new FileInputStream(file), file.length(), origin, p);
        } else if (magic[0] == 'P' && magic[1] == 'K') {
          try (ZipFile zip = new ZipFile(file)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            int count = 0;
            while (entries.hasMoreElements()) {
              ZipEntry entry = entries.nextElement();
              if (entry.getName().matches("classes[0-9]*\\.dex")) {
                if (++count > MAX_OBJECTS) throw new IOException("zip_dex_limit");
                snapshot(
                    zip.getInputStream(entry), entry.getSize(), origin, p + "!" + entry.getName());
              }
            }
          }
        } else event("path_unsupported_magic", p);
      } catch (Throwable error) {
        error("path:" + p, error);
      }
    }
  }

  void packagePath(String path, String origin) {
    submit(() -> path(path, origin));
  }

  static byte[] read(InputStream in) throws IOException {
    try (InputStream s = in;
        ByteArrayOutputStream out = new ByteArrayOutputStream()) {
      byte[] b = new byte[8192];
      int n;
      while ((n = s.read(b)) != -1) {
        if (out.size() + n > MAX_DEX) throw new IOException("dex_size_limit");
        out.write(b, 0, n);
      }
      return out.toByteArray();
    }
  }

  synchronized void save() throws Exception {
    manifest.put("updatedAt", System.currentTimeMillis());
    File temp = new File(run, "manifest.json.tmp"), dest = new File(run, "manifest.json");
    try (FileOutputStream s = new FileOutputStream(temp)) {
      s.write(manifest.toString(2).getBytes("UTF-8"));
      s.getFD().sync();
    }
    if (!temp.renameTo(dest)) throw new IOException("manifest_rename");
  }
}
