package com.jacklee.haku.android;

import java.io.*;
import java.util.*;
import java.util.zip.*;

public final class ArchiveVerifier {
  public static void verifyZip(File file) throws Exception {
    try (ZipFile zip = new ZipFile(file)) {
      Set<String> names = new HashSet<>();
      Enumeration<? extends ZipEntry> entries = zip.entries();
      while (entries.hasMoreElements()) {
        ZipEntry entry = entries.nextElement();
        if (!names.add(entry.getName())
            || entry.getName().contains("..")
            || entry.getName().startsWith("/")) throw new IOException("invalid_zip_member");
        CRC32 crc = new CRC32();
        long count = 0;
        try (InputStream input = zip.getInputStream(entry)) {
          byte[] bytes = new byte[32768];
          int n;
          while ((n = input.read(bytes)) != -1) {
            count += n;
            crc.update(bytes, 0, n);
          }
        }
        if (count != entry.getSize() || crc.getValue() != entry.getCrc())
          throw new IOException("zip_integrity_failed");
      }
      if (!names.contains("package/base.apk")
          || !names.contains("export-status.json")
          || !names.contains("export-validation.json"))
        throw new IOException("zip_required_members");
    }
  }
}
