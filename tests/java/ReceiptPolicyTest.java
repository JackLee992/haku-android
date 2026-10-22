import com.jacklee.haku.android.*;
import java.nio.file.*;
import java.util.*;

/** Scenarios describe export evidence contracts, independently of Android transport and JSON. */
public final class ReceiptPolicyTest {
  static int passed;
  static final String PACKAGE = "com.jacklee.haku.fixture";
  static final long UID = 10234;

  static void check(boolean value, String reason) {
    if (!value) throw new AssertionError(reason);
    passed++;
  }

  static ReceiptPolicy receipt(String run) {
    ReceiptPolicy policy = new ReceiptPolicy(run);
    policy.identity("haku.capture.v1", PACKAGE, UID, PACKAGE, UID, true);
    return policy;
  }

  static ReceiptPolicy.Declaration declaration(
      String hash, long bytes, String origin, boolean returned) {
    return new ReceiptPolicy.Declaration("objects/" + hash + ".dex", hash, bytes, origin, returned);
  }

  static void status(ReceiptPolicy receipt, String expected, String message) {
    receipt.finish();
    check(
        expected.equals(receipt.status()),
        message + " expected " + expected + " got " + receipt.status());
  }

  public static void main(String[] args) throws Exception {
    byte[] bytes = Files.readAllBytes(Paths.get(args[0]));
    String hash = DexValidator.sha256(bytes), path = "objects/" + hash + ".dex";
    boolean valid = DexValidator.validate(bytes).valid;
    check(valid, "independent genuine DEX used for policy scenarios");
    ReceiptPolicy good = receipt("1000-1");
    good.declare(declaration(hash, bytes.length, "in_memory", true));
    check(good.observe(path, hash, bytes.length, valid), "verified original accepted");
    status(good, "VALIDATED", "complete matching receipt");
    check(good.validRuntime.size() == 1 && good.rejected == 0, "one original runtime artifact");
    ReceiptPolicy withError = receipt("2000-2");
    withError.captureErrors(1);
    withError.declare(declaration(hash, bytes.length, "in_memory", true));
    withError.observe(path, hash, bytes.length, valid);
    status(withError, "PARTIAL", "good original with original capture error cannot be green");
    check(withError.captureErrors == 1, "capture error count retained");
    ReceiptPolicy errorsOnly = receipt("3000-3");
    errorsOnly.captureErrors(2);
    status(errorsOnly, "FAILED", "error-only receipt is a failure");
    status(receipt("4000-4"), "NO_CAPTURE", "genuinely empty receipt has no failure");
    ReceiptPolicy missing = receipt("5000-5");
    missing.declare(declaration(hash, bytes.length, "dex_path", true));
    status(missing, "FAILED", "declared object missing from inventory cannot disappear");
    check(missing.rejected == 1, "missing declared object counted once");
    missing.finish();
    check(missing.rejected == 1, "receipt finalization idempotent");
    ReceiptPolicy extraMissing = receipt("6000-6");
    extraMissing.declare(declaration(hash, bytes.length, "in_memory", true));
    extraMissing.declare(
        declaration(new String(new char[64]).replace('\0', 'a'), 100, "dex_path", true));
    extraMissing.observe(path, hash, bytes.length, valid);
    status(
        extraMissing, "PARTIAL", "one readable object does not hide another missing declaration");
    ReceiptPolicy contradiction = receipt("7000-7");
    contradiction.declare(declaration(hash, bytes.length, "in_memory", true));
    contradiction.declare(declaration(hash, bytes.length - 1, "dex_path", true));
    check(
        !contradiction.observe(path, hash, bytes.length, valid),
        "any contradictory duplicate rejects object");
    status(contradiction, "FAILED", "correct duplicate cannot mask wrong byte count");
    check(
        contradiction.validRuntime.isEmpty(),
        "contradictory duplicate produces no accepted object");
    ReceiptPolicy matching = receipt("8000-8");
    matching.declare(declaration(hash, bytes.length, "in_memory", true));
    matching.declare(declaration(hash, bytes.length, "dex_path", true));
    matching.observe(path, hash, bytes.length, valid);
    status(matching, "VALIDATED", "matching duplicate observations preserve content deduplication");
    check(matching.validRuntime.size() == 1, "same original is counted once per receipt");
    String[][] identities = {
      {"wrong.schema", PACKAGE, Long.toString(UID), "true"},
      {"haku.capture.v1", "com.other.target", Long.toString(UID), "true"},
      {"haku.capture.v1", PACKAGE, "10235", "true"},
      {"haku.capture.v1", PACKAGE, Long.toString(UID), "false"}
    };
    for (String[] identity : identities) {
      ReceiptPolicy wrong = new ReceiptPolicy("9000-9");
      wrong.identity(
          identity[0],
          PACKAGE,
          UID,
          identity[1],
          Long.parseLong(identity[2]),
          Boolean.parseBoolean(identity[3]));
      wrong.declare(declaration(hash, bytes.length, "in_memory", true));
      check(
          !wrong.observe(path, hash, bytes.length, valid),
          "wrong identity cannot accept even genuine DEX");
      status(wrong, "FAILED", "schema/package/uid/module receipt enforced");
    }
    ReceiptPolicy orphan = new ReceiptPolicy("10000-10");
    check(!orphan.observe(path, hash, bytes.length, valid), "inventory without receipt rejected");
    status(orphan, "FAILED", "orphan inventory cannot validate");
    ReceiptPolicy undeclared = receipt("11000-11");
    undeclared.observe(path, hash, bytes.length, valid);
    status(undeclared, "FAILED", "valid but undeclared object rejected");
    ReceiptPolicy failedConstructor = receipt("12000-12");
    failedConstructor.declare(declaration(hash, bytes.length, "in_memory", false));
    failedConstructor.observe(path, hash, bytes.length, valid);
    status(failedConstructor, "FAILED", "structure alone does not imply constructor returned");
    ReceiptPolicy failedRead = receipt("13000-13");
    failedRead.declare(declaration(hash, bytes.length, "in_memory", true));
    failedRead.readFailed(path);
    status(failedRead, "FAILED", "listed but unreadable declaration fails");
    check(failedRead.rejected == 1, "read failure does not also double-count missing object");
    ReceiptPolicy unsafe = receipt("14000-14");
    unsafe.declare(
        new ReceiptPolicy.Declaration("../outside.dex", hash, bytes.length, "in_memory", true));
    status(unsafe, "FAILED", "unsafe declaration rejected");
    ReceiptPolicy hashMismatch = receipt("15000-15");
    hashMismatch.declare(
        new ReceiptPolicy.Declaration(
            path, new String(new char[64]).replace('\0', '0'), bytes.length, "in_memory", true));
    status(hashMismatch, "FAILED", "declared hash inconsistent with filename rejected");
    ReceiptPolicy corrupted = receipt("16000-16");
    byte[] corrupt = bytes.clone();
    corrupt[corrupt.length - 1] ^= 1;
    String corruptHash = DexValidator.sha256(corrupt);
    corrupted.declare(declaration(corruptHash, corrupt.length, "in_memory", true));
    corrupted.observe(
        "objects/" + corruptHash + ".dex",
        corruptHash,
        corrupt.length,
        DexValidator.validate(corrupt).valid);
    status(
        corrupted, "FAILED", "matching content hash cannot excuse corrupt DEX structure/digests");
    ReceiptPolicy apkOnly = receipt("17000-17");
    apkOnly.declare(declaration(hash, bytes.length, "apk_base", true));
    apkOnly.observe(path, hash, bytes.length, valid);
    status(apkOnly, "NO_CAPTURE", "APK copies do not establish runtime capture");
    check(
        "VALIDATED".equals(good.status()) && "FAILED".equals(errorsOnly.status()),
        "historical success and later failure retain independent receipt results");
    check(
        "PARTIAL"
            .equals(
                ReceiptPolicy.status(
                    good.validRuntime.size(), errorsOnly.rejected, errorsOnly.captureErrors)),
        "history aggregate cannot hide later capture errors");
    check(
        "FAILED".equals(ReceiptPolicy.status(0, 1, 0)), "zero-valid rejected-only aggregate fails");
    check("FAILED".equals(ReceiptPolicy.status(0, 0, 1)), "zero-valid error-only aggregate fails");
    for (long invalidSize : new long[] {-1, 33L * 1024 * 1024}) {
      ReceiptPolicy invalidDuplicate = receipt("18000-18");
      invalidDuplicate.declare(declaration(hash, bytes.length, "in_memory", true));
      invalidDuplicate.declare(declaration(hash, invalidSize, "dex_path", true));
      check(
          !invalidDuplicate.observe(path, hash, bytes.length, valid),
          "invalid-size duplicate poisons its safe object path");
      status(invalidDuplicate, "FAILED", "good declaration cannot hide invalid-size companion");
      check(
          invalidDuplicate.validRuntime.isEmpty(),
          "invalid-size duplicate cannot promote runtime evidence");
    }
    for (boolean invalidFirst : new boolean[] {false, true}) {
      ReceiptPolicy wrongHashDuplicate = receipt("19000-19");
      ReceiptPolicy.Declaration wrong =
          new ReceiptPolicy.Declaration(
              path, new String(new char[64]).replace('\0', 'f'), bytes.length, "dex_path", true);
      if (invalidFirst) wrongHashDuplicate.declare(wrong);
      wrongHashDuplicate.declare(declaration(hash, bytes.length, "in_memory", true));
      if (!invalidFirst) wrongHashDuplicate.declare(wrong);
      check(
          !wrongHashDuplicate.observe(path, hash, bytes.length, valid),
          "contradictory hash companion poisons safe object path regardless of order");
      status(wrongHashDuplicate, "FAILED", "good declaration cannot hide wrong-hash companion");
      check(
          wrongHashDuplicate.validRuntime.isEmpty(),
          "wrong-hash duplicate contributes no accepted runtime artifact");
    }
    System.out.println("ReceiptPolicyTest: " + passed + " assertions passed");
  }
}
