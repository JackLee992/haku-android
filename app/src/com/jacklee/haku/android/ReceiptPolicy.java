package com.jacklee.haku.android;

import java.util.*;

/** Per-receipt verification rules shared by Android export and independent JVM scenarios. */
public final class ReceiptPolicy {
  public static final class Declaration {
    public final String path, sha256, origin;
    public final long bytes;
    public final boolean constructorReturned;

    public Declaration(String path, String sha256, long bytes, String origin, boolean returned) {
      this.path = path;
      this.sha256 = sha256;
      this.bytes = bytes;
      this.origin = origin;
      this.constructorReturned = returned;
    }

    boolean runtime() {
      return "in_memory".equals(origin) || "dex_path".equals(origin);
    }
  }

  public final String run;
  public final List<String> issues = new ArrayList<>();
  public final Set<String> validRuntime = new HashSet<>();
  private final Map<String, List<Declaration>> declared = new LinkedHashMap<>();
  private final Set<String> observed = new HashSet<>();
  private final Set<String> poisoned = new HashSet<>();
  public boolean identityValid;
  public int rejected, captureErrors;
  private boolean finished;

  public ReceiptPolicy(String run) {
    this.run = run;
  }

  public void identity(
      String schema,
      String selectedPackage,
      long selectedUid,
      String receiptPackage,
      long receiptUid,
      boolean moduleLoaded) {
    identityValid =
        "haku.capture.v1".equals(schema)
            && selectedPackage.equals(receiptPackage)
            && selectedUid == receiptUid
            && moduleLoaded;
    if (!identityValid) problem("receipt_identity_mismatch");
  }

  public void problem(String code) {
    if (issues.size() < 1024) issues.add(code);
  }

  public void captureErrors(int count) {
    if (count < 0) problem("invalid_capture_errors");
    else captureErrors = count;
  }

  public void declare(Declaration item) {
    if (item.path == null
        || !item.path.matches("objects/[a-f0-9]{64}\\.dex")
        || item.sha256 == null
        || !item.path.equals("objects/" + item.sha256 + ".dex")
        || item.bytes < 0
        || item.bytes > 32L * 1024 * 1024) {
      if (item.path != null && item.path.matches("objects/[a-f0-9]{64}\\.dex"))
        poisoned.add(item.path);
      rejected++;
      problem("invalid_object_declaration");
      return;
    }
    List<Declaration> values = declared.get(item.path);
    if (values == null) {
      values = new ArrayList<>();
      declared.put(item.path, values);
    }
    values.add(item);
  }

  public boolean declarationsMatch(String path, String actualSha, long actualBytes) {
    if (poisoned.contains(path)) return false;
    List<Declaration> values = declared.get(path);
    if (values == null || values.isEmpty()) return false;
    for (Declaration item : values)
      if (item.bytes != actualBytes || !actualSha.equals(item.sha256)) return false;
    return true;
  }

  public boolean observe(String path, String actualSha, long actualBytes, boolean dexValid) {
    if (!observed.add(path)) {
      problem("duplicate_inventory_object");
      return false;
    }
    boolean valid =
        identityValid
            && dexValid
            && path.equals("objects/" + actualSha + ".dex")
            && declarationsMatch(path, actualSha, actualBytes);
    if (!valid) {
      rejected++;
      problem("object_verification_failed:" + path);
      return false;
    }
    for (Declaration item : declared.get(path))
      if (item.runtime()) {
        if (item.constructorReturned) validRuntime.add(path);
        else {
          rejected++;
          problem("constructor_did_not_return:" + path);
        }
      }
    return true;
  }

  public void readFailed(String path) {
    if (observed.add(path)) rejected++;
    problem("object_read_failed:" + path);
  }

  public void finish() {
    if (finished) return;
    finished = true;
    if (!identityValid) problem("missing_or_invalid_manifest_receipt");
    for (String path : declared.keySet())
      if (!observed.contains(path)) {
        rejected++;
        problem("declared_object_missing:" + path);
      }
  }

  public String status() {
    return status(validRuntime.size(), rejected, captureErrors + issues.size());
  }

  public static String status(int validated, int rejected, int errors) {
    boolean failed = rejected > 0 || errors > 0;
    return validated > 0 ? (failed ? "PARTIAL" : "VALIDATED") : (failed ? "FAILED" : "NO_CAPTURE");
  }
}
