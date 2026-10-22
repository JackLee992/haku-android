package com.jacklee.haku.android;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import java.io.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.zip.*;
import org.json.*;

/** Independently validates private original-byte evidence and publishes only complete ZIPs. */
final class ExportEngine {
  static final long CAPTURE_LIMIT = 256L * 1024 * 1024;

  static final class Result {
    final File file;
    final String summary;

    Result(File f, String s) {
      file = f;
      summary = s;
    }
  }

  static String reader(Context c, ApplicationInfo a, String action, String run, String path) {
    String command =
        MainActivity.quote(
                new File(c.getApplicationInfo().nativeLibraryDir, "libhaku_reader.so")
                    .getAbsolutePath())
            + " "
            + MainActivity.quote(action);
    if (!action.equals("info"))
      command +=
          " "
              + MainActivity.quote(a.packageName)
              + " "
              + MainActivity.quote(a.dataDir)
              + " "
              + a.uid;
    if (run != null) command += " " + MainActivity.quote(run) + " " + MainActivity.quote(path);
    return command;
  }

  static JSONArray newestFirst(JSONArray input) throws JSONException {
    ArrayList<JSONObject> list = new ArrayList<>();
    for (int i = 0; i < input.length(); i++) list.add(input.getJSONObject(i));
    Collections.sort(
        list,
        (a, b) -> {
          int c = b.optString("run").compareTo(a.optString("run"));
          return c != 0 ? c : a.optString("path").compareTo(b.optString("path"));
        });
    return new JSONArray(list);
  }

  static byte[] collect(Context context, ApplicationInfo app, JSONObject entry) throws Exception {
    String run = entry.getString("run"), path = entry.getString("path");
    long expected = strictLong(entry, "bytes");
    if (!run.matches("[A-Za-z0-9._-]{1,96}")
        || !(path.equals("manifest.json") || path.matches("objects/[a-f0-9]{64}\\.dex")))
      throw new IOException("invalid_reader_entry");
    long limit = path.equals("manifest.json") ? 4L * 1024 * 1024 : CaptureStore.MAX_DEX;
    if (expected < 0 || expected > limit) throw new IOException("capture_size_limit");
    java.lang.Process process =
        RootShell.processBuilder(reader(context, app, "read", run, path))
            .redirectError(new File(context.getCacheDir(), "haku-reader-error.txt"))
            .start();
    try (ByteArrayOutputStream out = new ByteArrayOutputStream()) {
      long count = MainActivity.copy(process.getInputStream(), out, limit);
      if (process.waitFor() != 0 || count != expected)
        throw new IOException("reader_changed_or_failed");
      return out.toByteArray();
    } finally {
      process.destroy();
    }
  }

  static void write(ZipOutputStream zip, String name, byte[] bytes) throws IOException {
    zip.putNextEntry(new ZipEntry(name));
    zip.write(bytes);
    zip.closeEntry();
  }

  static JSONObject apk(ZipOutputStream zip, File input, String name) throws Exception {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    long bytes = 0;
    zip.putNextEntry(new ZipEntry(name));
    try (InputStream stream = new FileInputStream(input)) {
      byte[] chunk = new byte[32768];
      int n;
      while ((n = stream.read(chunk)) != -1) {
        bytes += n;
        if (bytes > 512L * 1024 * 1024) throw new IOException("apk_size_limit");
        digest.update(chunk, 0, n);
        zip.write(chunk, 0, n);
      }
    }
    zip.closeEntry();
    StringBuilder hash = new StringBuilder();
    for (byte value : digest.digest()) hash.append(String.format(Locale.ROOT, "%02x", value & 255));
    return new JSONObject().put("path", name).put("bytes", bytes).put("sha256", hash.toString());
  }

  static long strictLong(JSONObject object, String key) throws JSONException {
    Object value = object.opt(key);
    if (!(value instanceof Integer) && !(value instanceof Long))
      throw new JSONException("invalid_integer_" + key);
    return ((Number) value).longValue();
  }

  static Result export(Context context, ApplicationInfo app) throws Exception {
    File directory = new File(context.getCacheDir(), "exports");
    if (!directory.mkdirs() && !directory.isDirectory()) throw new IOException("export_directory");
    String id = "haku-" + app.packageName + "-" + System.currentTimeMillis();
    File partial = new File(directory, "." + id + ".partial"),
        published = new File(directory, id + ".zip");
    JSONArray verification = new JSONArray(),
        packageFiles = new JSONArray(),
        failures = new JSONArray(),
        sessions = new JSONArray();
    Set<String> validRuntime = new HashSet<>();
    int rejected = 0;
    String runtimeStatus = "NO_CAPTURE";
    long total = 0;
    try {
      try (ZipOutputStream zip = new ZipOutputStream(new FileOutputStream(partial))) {
        packageFiles.put(apk(zip, new File(app.sourceDir), "package/base.apk"));
        if (app.splitSourceDirs != null)
          for (int i = 0; i < app.splitSourceDirs.length; i++)
            packageFiles.put(
                apk(zip, new File(app.splitSourceDirs[i]), "package/split-" + i + ".apk"));
        Map<String, ReceiptPolicy> policies = new LinkedHashMap<>();
        Map<String, JSONObject> sessionDetails = new LinkedHashMap<>();
        Map<String, JSONObject> inventory = new LinkedHashMap<>();
        JSONArray entries = new JSONArray();
        try {
          entries =
              newestFirst(
                  new JSONArray(
                      MainActivity.command(
                          reader(context, app, "list", null, null), 2 * 1024 * 1024)));
        } catch (Exception error) {
          failures.put("reader_list: " + error.toString());
        }
        for (int i = 0; i < entries.length(); i++) {
          JSONObject entry = entries.getJSONObject(i);
          String run = entry.optString("run"), path = entry.optString("path");
          if (!run.matches("[A-Za-z0-9._-]{1,96}")
              || !(path.equals("manifest.json") || path.matches("objects/[a-f0-9]{64}\\.dex"))) {
            failures.put("unsafe_inventory_entry");
            continue;
          }
          ReceiptPolicy policy = policies.get(run);
          if (policy == null) {
            policy = new ReceiptPolicy(run);
            policies.put(run, policy);
            sessionDetails.put(run, new JSONObject().put("run", run));
          }
          String key = run + "/" + path;
          if (inventory.containsKey(key)) {
            policy.problem("duplicate_inventory_entry:" + path);
            continue;
          }
          inventory.put(key, entry);
        }
        for (Map.Entry<String, JSONObject> indexed : inventory.entrySet()) {
          JSONObject entry = indexed.getValue();
          if (!entry.getString("path").equals("manifest.json")) continue;
          String run = entry.getString("run");
          ReceiptPolicy policy = policies.get(run);
          JSONObject details = sessionDetails.get(run);
          try {
            byte[] bytes = collect(context, app, entry);
            total += bytes.length;
            if (total > CAPTURE_LIMIT) throw new IOException("capture_total_limit");
            write(zip, "capture-v1/" + run + "/manifest.json", bytes);
            JSONObject manifest = new JSONObject(new String(bytes, "UTF-8"));
            details
                .put("pid", manifest.opt("pid"))
                .put("process", manifest.opt("process"))
                .put("startedAt", manifest.opt("startedAt"))
                .put("buildId", manifest.opt("buildId"))
                .put("recordedStatus", manifest.opt("status"));
            Object rawErrors = manifest.opt("errors");
            details.put("captureErrors", rawErrors == null ? JSONObject.NULL : rawErrors);
            if (rawErrors instanceof JSONArray)
              policy.captureErrors(((JSONArray) rawErrors).length());
            else policy.problem("invalid_capture_errors_array");
            long receiptUid = -1;
            try {
              receiptUid = strictLong(manifest, "uid");
            } catch (JSONException invalidUid) {
              policy.problem("invalid_receipt_uid");
            }
            policy.identity(
                manifest.optString("schema"),
                app.packageName,
                app.uid,
                manifest.optString("package"),
                receiptUid,
                Boolean.TRUE.equals(manifest.opt("moduleLoaded")));
            Object rawFiles = manifest.opt("files");
            if (!(rawFiles instanceof JSONArray)) {
              policy.problem("invalid_files_array");
              continue;
            }
            JSONArray files = (JSONArray) rawFiles;
            if (files.length() > 512) {
              policy.problem("manifest_file_count_limit");
              continue;
            }
            for (int j = 0; j < files.length(); j++) {
              try {
                JSONObject file = files.getJSONObject(j);
                boolean returned =
                    file.has("loaderConstructorReturned")
                        ? Boolean.TRUE.equals(file.opt("loaderConstructorReturned"))
                        : Boolean.TRUE.equals(file.opt("loadSucceeded"));
                policy.declare(
                    new ReceiptPolicy.Declaration(
                        file.optString("path"),
                        file.optString("sha256"),
                        strictLong(file, "bytes"),
                        file.optString("origin"),
                        returned));
              } catch (Exception error) {
                policy.problem("invalid_object_declaration");
                policy.rejected++;
              }
            }
          } catch (Exception error) {
            policy.problem("manifest_read_or_identity_failure");
            failures.put("manifest " + run + ": " + error.toString());
          }
        }
        for (Map.Entry<String, JSONObject> indexed : inventory.entrySet()) {
          JSONObject entry = indexed.getValue();
          String path = entry.getString("path");
          if (path.equals("manifest.json")) continue;
          String run = entry.getString("run");
          ReceiptPolicy policy = policies.get(run);
          try {
            byte[] bytes = collect(context, app, entry);
            total += bytes.length;
            if (total > CAPTURE_LIMIT) throw new IOException("capture_total_limit");
            write(zip, "capture-v1/" + run + "/" + path, bytes);
            String actual = DexValidator.sha256(bytes);
            DexValidator.Result check = DexValidator.validate(bytes);
            boolean manifestMatch = policy.declarationsMatch(path, actual, bytes.length),
                filenameMatch = path.equals("objects/" + actual + ".dex");
            boolean valid = policy.observe(path, actual, bytes.length, check.valid);
            verification.put(
                new JSONObject()
                    .put("path", "capture-v1/" + run + "/" + path)
                    .put("sha256", actual)
                    .put("bytes", bytes.length)
                    .put("valid", valid)
                    .put("dexValidation", check.detail)
                    .put("filenameHashMatch", filenameMatch)
                    .put("manifestMatch", manifestMatch)
                    .put("receiptIdentityValid", policy.identityValid)
                    .put("runtimeOrigin", policy.validRuntime.contains(path)));
          } catch (Exception error) {
            policy.readFailed(path);
            failures.put("object " + run + "/" + path + ": " + error.toString());
          }
        }
        int captureErrors = 0, receiptIssues = 0;
        for (Map.Entry<String, ReceiptPolicy> item : policies.entrySet()) {
          ReceiptPolicy policy = item.getValue();
          policy.finish();
          captureErrors += policy.captureErrors;
          receiptIssues += policy.issues.size();
          rejected += policy.rejected;
          for (String path : policy.validRuntime) validRuntime.add(policy.run + "/" + path);
          JSONObject details = sessionDetails.get(item.getKey());
          details
              .put("identityValid", policy.identityValid)
              .put("verifiedStatus", policy.status())
              .put("validatedRuntimeDexCount", policy.validRuntime.size())
              .put("rejectedCount", policy.rejected)
              .put("captureErrorCount", policy.captureErrors)
              .put("verificationIssues", new JSONArray(policy.issues));
          sessions.put(details);
        }
        runtimeStatus =
            ReceiptPolicy.status(
                validRuntime.size(), rejected, captureErrors + receiptIssues + failures.length());
        JSONObject status =
            new JSONObject()
                .put("schema", "haku.export.v1")
                .put("package", app.packageName)
                .put("package_export", "VALIDATED")
                .put("runtime_export", runtimeStatus)
                .put("validRuntimeDexCount", validRuntime.size())
                .put("rejectedCount", rejected)
                .put("captureErrorCount", captureErrors)
                .put("receiptIssueCount", receiptIssues)
                .put("sessionsNewestFirst", sessions)
                .put("packageFiles", packageFiles)
                .put("failures", failures)
                .put(
                    "verificationPolicy",
                    "Independent original DEX structure/SHA1/Adler32/SHA256 checks; no repair")
                .put(
                    "coverage",
                    "Historical sessions are listed separately. Constructor return does not prove"
                        + " each class was resolved. Native/ART-only loads are not covered;"
                        + " VALIDATED describes recovered byte evidence only.");
        write(zip, "export-status.json", status.toString(2).getBytes("UTF-8"));
        write(zip, "export-validation.json", verification.toString(2).getBytes("UTF-8"));
      }
      ArchiveVerifier.verifyZip(partial);
      if (!partial.renameTo(published)) throw new IOException("export_publish_failed");
      return new Result(
          published,
          "Package export: VALIDATED\nRuntime export: "
              + runtimeStatus
              + " · Valid DEX: "
              + validRuntime.size()
              + " · Rejected: "
              + rejected
              + "\nSessions are reported separately in export-status.json.");
    } catch (Throwable error) {
      partial.delete();
      throw error;
    }
  }
}
