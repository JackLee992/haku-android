import com.jacklee.haku.android.*;
import java.nio.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.zip.*;

public final class CaptureCoreTest {
  static int passed;

  static void check(boolean b, String name) {
    if (!b) throw new AssertionError(name);
    passed++;
  }

  static void put32(byte[] b, int off, int v) {
    for (int i = 0; i < 4; i++) b[off + i] = (byte) (v >>> (8 * i));
  }

  static void rehash(byte[] b) throws Exception {
    byte[] hash = MessageDigest.getInstance("SHA-1").digest(Arrays.copyOfRange(b, 32, b.length));
    System.arraycopy(hash, 0, b, 12, 20);
    Adler32 a = new Adler32();
    a.update(b, 12, b.length - 12);
    put32(b, 8, (int) a.getValue());
  }

  public static void main(String[] args) throws Exception {
    byte[] valid = Files.readAllBytes(Paths.get(args[0]));
    check(DexValidator.validate(valid).valid, "genuine D8 payload accepted");
    check(
        DexValidator.validate(Files.readAllBytes(Paths.get(args[1]))).valid,
        "genuine secondary D8 payload accepted");
    check(!DexValidator.validate(new byte[0]).valid, "empty rejected");
    check(!DexValidator.validate(new byte[4096]).valid, "4KiB zero page rejected");
    check(!DexValidator.validate(Arrays.copyOf(valid, 100)).valid, "truncated rejected");
    byte[] bad = valid.clone();
    bad[bad.length - 1] ^= 1;
    check(!DexValidator.validate(bad).valid, "corrupt original hash rejected");
    bad = valid.clone();
    put32(bad, 32, valid.length + 4);
    rehash(bad);
    check(!DexValidator.validate(bad).valid, "rehash does not hide declared size mismatch");
    bad = valid.clone();
    put32(bad, 52, bad.length - 1);
    rehash(bad);
    check(!DexValidator.validate(bad).valid, "out of bounds map rejected");
    bad = valid.clone();
    put32(bad, 96, 0);
    put32(bad, 100, 0);
    rehash(bad);
    check(!DexValidator.validate(bad).valid, "no classes rejected");
    for (boolean direct : new boolean[] {false, true}) {
      ByteBuffer buffer =
          direct
              ? ByteBuffer.allocateDirect(valid.length + 40)
              : ByteBuffer.allocate(valid.length + 40);
      buffer.position(17);
      buffer.put(valid);
      buffer.position(17);
      buffer.limit(17 + valid.length);
      buffer.mark();
      ByteBuffer view = buffer.asReadOnlyBuffer();
      check(
          Arrays.equals(valid, BufferSnapshot.copy(view, 32 * 1024 * 1024)),
          "exact active buffer slice");
      check(
          buffer.position() == 17 && buffer.limit() == 17 + valid.length,
          "source cursor preserved");
      check(
          view.position() == 17 && view.limit() == 17 + valid.length, "readonly cursor preserved");
      buffer.reset();
      check(buffer.position() == 17, "source mark preserved");
      try {
        BufferSnapshot.copy(view, 1);
        throw new AssertionError("expected size cap");
      } catch (IllegalArgumentException expected) {
        passed++;
      }
    }
    Path exports = Files.createTempDirectory("haku-export-test");
    Path export = exports.resolve("haku-fixture-1.zip");
    Files.write(export, new byte[] {1, 2, 3});
    check(
        ExportPaths.resolve(exports.toFile(), "haku-fixture-1.zip")
            .equals(export.toFile().getCanonicalFile()),
        "owned export resolves");
    for (String badName :
        new String[] {
          "../haku-fixture-1.zip", "haku-../outside.zip", "other.zip", "haku-missing.zip"
        })
      try {
        ExportPaths.resolve(exports.toFile(), badName);
        throw new AssertionError("unsafe export accepted");
      } catch (java.io.IOException expected) {
        passed++;
      }
    Path external = Files.createTempFile("haku-outside", ".zip");
    Path symlink = exports.resolve("haku-link.zip");
    Files.createSymbolicLink(symlink, external);
    try {
      ExportPaths.resolve(exports.toFile(), symlink.getFileName().toString());
      throw new AssertionError("symlink export accepted");
    } catch (java.io.IOException expected) {
      passed++;
    }
    Files.delete(symlink);
    Files.delete(export);
    Files.delete(exports);
    Files.delete(external);
    byte[] misaligned = valid.clone();
    int stringOffset = ByteBuffer.wrap(valid, 60, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
    put32(misaligned, 60, stringOffset + 2);
    int mapOffset = ByteBuffer.wrap(valid, 52, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
    int mapCount = ByteBuffer.wrap(valid, mapOffset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
    for (int i = 0; i < mapCount; i++) {
      int off = mapOffset + 4 + i * 12;
      if ((misaligned[off] & 255) == 1 && (misaligned[off + 1] & 255) == 0)
        put32(misaligned, off + 8, stringOffset + 2);
    }
    rehash(misaligned);
    check(
        !DexValidator.validate(misaligned).valid,
        "rehashed misaligned matching header/map rejected");
    check(valid.length > 8192, "fixture has genuine code exceeding 8KiB");
    check(
        !DexValidator.validate(Arrays.copyOf(valid, 4096)).valid,
        "genuine DEX truncated at 4096 rejected");
    java.nio.file.Path archive = Files.createTempFile("haku-export", ".zip");
    try (java.util.zip.ZipOutputStream zip =
        new java.util.zip.ZipOutputStream(Files.newOutputStream(archive))) {
      for (String name :
          new String[] {"package/base.apk", "export-status.json", "export-validation.json"}) {
        zip.putNextEntry(new java.util.zip.ZipEntry(name));
        zip.write(new byte[] {1, 2, 3});
        zip.closeEntry();
      }
    }
    ArchiveVerifier.verifyZip(archive.toFile());
    passed++;
    byte[] zipBytes = Files.readAllBytes(archive);
    Files.write(archive, Arrays.copyOf(zipBytes, zipBytes.length - 12));
    try {
      ArchiveVerifier.verifyZip(archive.toFile());
      throw new AssertionError("truncated ZIP accepted");
    } catch (Exception expected) {
      passed++;
    }
    try (java.util.zip.ZipOutputStream zip =
        new java.util.zip.ZipOutputStream(Files.newOutputStream(archive))) {
      zip.putNextEntry(new java.util.zip.ZipEntry("package/base.apk"));
      zip.write(new byte[] {1});
      zip.closeEntry();
    }
    try {
      ArchiveVerifier.verifyZip(archive.toFile());
      throw new AssertionError("missing report ZIP accepted");
    } catch (java.io.IOException expected) {
      passed++;
    }
    try (java.util.zip.ZipOutputStream zip =
        new java.util.zip.ZipOutputStream(Files.newOutputStream(archive))) {
      for (String name :
          new String[] {"package/base.apk", "export-status.json", "export-validation.json"}) {
        byte[] data = {1, 2, 3};
        java.util.zip.CRC32 crc = new java.util.zip.CRC32();
        crc.update(data);
        java.util.zip.ZipEntry entry = new java.util.zip.ZipEntry(name);
        entry.setMethod(java.util.zip.ZipEntry.STORED);
        entry.setSize(3);
        entry.setCrc(crc.getValue());
        zip.putNextEntry(entry);
        zip.write(data);
        zip.closeEntry();
      }
    }
    zipBytes = Files.readAllBytes(archive);
    int filenameLength = (zipBytes[26] & 255) | ((zipBytes[27] & 255) << 8),
        extraLength = (zipBytes[28] & 255) | ((zipBytes[29] & 255) << 8);
    zipBytes[30 + filenameLength + extraLength] ^= 1;
    Files.write(archive, zipBytes);
    try {
      ArchiveVerifier.verifyZip(archive.toFile());
      throw new AssertionError("CRC mismatch accepted");
    } catch (java.io.IOException expected) {
      passed++;
    }
    Files.delete(archive);
    ProcessInitGuard guard = new ProcessInitGuard();
    check(guard.claim(100), "first process init claimed");
    check(!guard.claim(100), "reentrant same-PID init rejected");
    check(guard.claim(101), "forked worker PID initializes independently");
    ProcessInitGuard concurrentGuard = new ProcessInitGuard();
    java.util.concurrent.atomic.AtomicInteger claims =
        new java.util.concurrent.atomic.AtomicInteger();
    java.util.concurrent.CountDownLatch start = new java.util.concurrent.CountDownLatch(1);
    java.util.ArrayList<Thread> threads = new java.util.ArrayList<>();
    for (int i = 0; i < 12; i++) {
      Thread thread =
          new Thread(
              () -> {
                try {
                  start.await();
                  if (concurrentGuard.claim(300)) claims.incrementAndGet();
                } catch (InterruptedException error) {
                  throw new RuntimeException(error);
                }
              });
      threads.add(thread);
      thread.start();
    }
    start.countDown();
    for (Thread thread : threads) thread.join();
    check(claims.get() == 1, "concurrent process callbacks claim initialization once");
    System.out.println("CaptureCoreTest: " + passed + " assertions passed");
  }
}
