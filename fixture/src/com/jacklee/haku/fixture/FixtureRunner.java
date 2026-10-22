package com.jacklee.haku.fixture;

import android.content.Context;
import dalvik.system.*;
import java.io.*;
import java.nio.*;
import java.security.*;
import java.util.*;
import org.json.*;

final class FixtureRunner {
  static final String MARKER = "haku_dynamic_dex_ok_v1";

  static byte[] asset(Context c, String name) throws Exception {
    try (InputStream in = c.getAssets().open(name);
        ByteArrayOutputStream out = new ByteArrayOutputStream()) {
      byte[] chunk = new byte[8192];
      int n;
      while ((n = in.read(chunk)) != -1) out.write(chunk, 0, n);
      byte[] b = out.toByteArray();
      for (int i = 0; i < b.length; i++) b[i] ^= (byte) 0xA7;
      return b;
    }
  }

  static String sha(byte[] b) throws Exception {
    StringBuilder s = new StringBuilder();
    for (byte x : MessageDigest.getInstance("SHA-256").digest(b))
      s.append(String.format(Locale.ROOT, "%02x", x & 255));
    return s.toString();
  }

  static String invoke(ClassLoader loader) throws Exception {
    Class<?> secret = loader.loadClass("com.jacklee.haku.payload.Secret");
    String marker = (String) secret.getMethod("value").invoke(null);
    if (!MARKER.equals(marker)) throw new AssertionError("marker");
    for (int i = 0; i < 160; i++) {
      String method = String.format(Locale.ROOT, "probe%03d", i),
          expected =
              String.format(
                  Locale.ROOT,
                  "haku_probe_%03d_copper_chestnut_loader_contract_original_bytecode_%03d",
                  i,
                  i);
      if (!expected.equals(secret.getMethod(method).invoke(null))) throw new AssertionError(method);
    }
    return marker;
  }

  static ByteBuffer buffer(byte[] b, boolean direct, int prefix) {
    ByteBuffer v =
        direct
            ? ByteBuffer.allocateDirect(b.length + prefix + 23)
            : ByteBuffer.allocate(b.length + prefix + 23);
    v.position(prefix);
    v.put(b);
    v.position(prefix);
    v.limit(prefix + b.length);
    return v;
  }

  static JSONObject memoryCase(Context c, String name, ByteBuffer buffer, boolean overwrite)
      throws Exception {
    int pos = buffer.position(), limit = buffer.limit();
    buffer.mark();
    String marker = invoke(new InMemoryDexClassLoader(buffer, c.getClassLoader()));
    boolean preserved = pos == buffer.position() && limit == buffer.limit();
    buffer.reset();
    boolean marked = buffer.position() == pos;
    if (overwrite) {
      ByteBuffer view = buffer.duplicate();
      while (view.hasRemaining()) view.put((byte) 0);
    }
    return new JSONObject()
        .put("case", name)
        .put("marker", marker)
        .put("position", pos)
        .put("limit", limit)
        .put("bufferPositionPreserved", preserved)
        .put("bufferMarkPreserved", marked)
        .put("isDirect", buffer.isDirect())
        .put("isReadOnly", buffer.isReadOnly())
        .put("sourceOverwrittenAfterReflection", overwrite)
        .put("passed", preserved && marked);
  }

  static void run(Context context, String process) {
    JSONObject report = new JSONObject();
    JSONArray cases = new JSONArray();
    try {
      byte[] main = asset(context, "payload.xor"), secondary = asset(context, "secondary.xor");
      report
          .put("payloadSha256", sha(main))
          .put("secondaryPayloadSha256", sha(secondary))
          .put("payloadBytes", main.length)
          .put("secondaryPayloadBytes", secondary.length)
          .put("process", process)
          .put(
              "readOnlyRuntimeAssumption",
              "Success case uses direct read-only ByteBuffer. Android 13 DexFile calls array() for"
                  + " non-direct buffers; heap read-only array() throws before ART load.");
      if (main.length <= 8192)
        throw new AssertionError("payload must contain >8KiB of genuine code and constants");
      cases.put(memoryCase(context, "direct_nonzero_overwritten", buffer(main, true, 17), true));
      cases.put(memoryCase(context, "heap_nonzero", buffer(main, false, 11), false));
      cases.put(
          memoryCase(context, "readonly_nonzero", buffer(main, true, 7).asReadOnlyBuffer(), false));
      ByteBuffer parent = buffer(main, true, 41);
      parent.position(32);
      ByteBuffer slice = parent.slice();
      slice.position(9);
      cases.put(memoryCase(context, "slice_nonzero", slice, false));
      ByteBuffer first = buffer(main, false, 5), second = buffer(secondary, true, 13);
      int p1 = first.position(), p2 = second.position(), l1 = first.limit(), l2 = second.limit();
      ClassLoader array =
          new InMemoryDexClassLoader(new ByteBuffer[] {first, second}, context.getClassLoader());
      String marker = invoke(array),
          other =
              (String)
                  array
                      .loadClass("com.jacklee.haku.payload.Secondary")
                      .getMethod("value")
                      .invoke(null);
      cases.put(
          new JSONObject()
              .put("case", "buffer_array_two_dex")
              .put("marker", marker)
              .put("secondaryMarker", other)
              .put(
                  "passed",
                  MARKER.equals(marker)
                      && other.equals("haku_array_secondary_ok_v1")
                      && first.position() == p1
                      && second.position() == p2
                      && first.limit() == l1
                      && second.limit() == l2));
      File file = new File(context.getFilesDir(), "fixture-runtime-" + process + ".blob");
      try (FileOutputStream out = new FileOutputStream(file)) {
        out.write(main);
      }
      String disk =
          invoke(
              new DexClassLoader(
                  file.getAbsolutePath(),
                  context.getCodeCacheDir().getAbsolutePath(),
                  null,
                  context.getClassLoader()));
      boolean deleted = file.delete();
      cases.put(
          new JSONObject()
              .put("case", "disk_loader_deleted_after_capture")
              .put("marker", disk)
              .put("deletePolicy", "immediate_after_reflection_no_capture_wait")
              .put("sourceDeleted", deleted)
              .put("passed", MARKER.equals(disk) && deleted));
      boolean rejected = false;
      String failure = "";
      try {
        new InMemoryDexClassLoader(ByteBuffer.wrap(new byte[128]), context.getClassLoader())
            .loadClass("com.jacklee.haku.payload.Secret");
      } catch (Throwable expected) {
        rejected = true;
        failure = expected.getClass().getName();
      }
      cases.put(
          new JSONObject()
              .put("case", "invalid_zero_dex")
              .put("error", failure)
              .put("passed", rejected));
      boolean passed = true;
      for (int i = 0; i < cases.length(); i++)
        passed &= cases.getJSONObject(i).optBoolean("passed");
      report.put("passed", passed).put("cases", cases);
    } catch (Throwable e) {
      try {
        report.put("passed", false).put("cases", cases).put("error", e.toString());
      } catch (Exception ignored) {
      }
    }
    try {
      report.put("time", System.currentTimeMillis());
      report.put("pid", android.os.Process.myPid());
      try (FileOutputStream out =
          new FileOutputStream(
              new File(
                  context.getFilesDir(),
                  process.equals("main") ? "fixture-result.json" : "fixture-worker-result.json"))) {
        out.write(report.toString(2).getBytes("UTF-8"));
      }
    } catch (Exception ignored) {
    }
  }
}
