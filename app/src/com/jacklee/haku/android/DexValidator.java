package com.jacklee.haku.android;

import java.security.MessageDigest;
import java.util.*;
import java.util.zip.Adler32;

/** Validates original bytes without repairing or rewriting them. */
public final class DexValidator {
  public static final class Result {
    public final boolean valid;
    public final String detail;

    public Result(boolean v, String d) {
      valid = v;
      detail = d;
    }
  }

  static long u32(byte[] b, int p) {
    return ((long) b[p] & 255)
        | (((long) b[p + 1] & 255) << 8)
        | (((long) b[p + 2] & 255) << 16)
        | (((long) b[p + 3] & 255) << 24);
  }

  static int u16(byte[] b, int p) {
    return (b[p] & 255) | ((b[p + 1] & 255) << 8);
  }

  static boolean range(long off, long count, long width, long size) {
    return count == 0 ? off == 0 : off >= 112 && off <= size && count <= ((size - off) / width);
  }

  public static Result validate(byte[] b) {
    try {
      if (b == null || b.length < 112) return new Result(false, "truncated_header");
      if (b[0] != 'd' || b[1] != 'e' || b[2] != 'x' || b[3] != '\n' || b[7] != 0)
        return new Result(false, "not_standard_dex");
      String v = new String(b, 4, 3, "US-ASCII");
      if (!Arrays.asList("035", "037", "038", "039", "040").contains(v))
        return new Result(false, "unsupported_dex_version_" + v);
      if (u32(b, 32) != b.length || u32(b, 36) != 112 || u32(b, 40) != 0x12345678L)
        return new Result(false, "header_size_or_endian");
      if (u32(b, 44) != 0 || u32(b, 48) != 0) return new Result(false, "unsupported_link_data");
      int[] widths = {4, 4, 12, 8, 8, 32};
      for (int i = 0; i < 6; i++)
        if (!range(u32(b, 60 + i * 8), u32(b, 56 + i * 8), widths[i], b.length))
          return new Result(false, "section_bounds_" + i);
      long dataSize = u32(b, 104), dataOff = u32(b, 108), map = u32(b, 52);
      if (dataSize == 0
          || dataOff < 112
          || (dataOff & 3) != 0
          || dataSize != b.length - dataOff
          || map < dataOff
          || map > b.length - 4
          || (map & 3) != 0) return new Result(false, "data_or_map_bounds");
      long n = u32(b, (int) map);
      if (n < 2 || n > (b.length - map - 4) / 12) return new Result(false, "map_size");
      long previous = -1, previousEnd = 0;
      Set<Integer> types = new HashSet<>();
      boolean header = false, mapFound = false;
      for (int i = 0; i < n; i++) {
        int p = (int) map + 4 + i * 12, t = u16(b, p);
        long count = u32(b, p + 4), off = u32(b, p + 8);
        if (u16(b, p + 2) != 0 || count == 0 || !types.add(t) || off <= previous || off >= b.length)
          return new Result(false, "map_entry");
        if (off < previousEnd) return new Result(false, "map_section_overlap");
        int alignment =
            t <= 8 || (t >= 0x1000 && t <= 0x1003) || t == 0x2001 || t == 0x2006 ? 4 : 1;
        if (off % alignment != 0) return new Result(false, "map_section_alignment");
        long itemMinimum =
            t == 0
                ? 112
                : t >= 1 && t <= 6
                    ? widths[t - 1]
                    : t == 7
                        ? 4
                        : t == 8
                            ? 8
                            : t == 0x1000
                                ? 4 + n * 12
                                : t >= 0x1001 && t <= 0x1003
                                    ? 4
                                    : t == 0x2000
                                        ? 4
                                        : t == 0x2001 || t == 0x2006
                                            ? 16
                                            : t == 0x2002 ? 2 : t == 0x2003 ? 3 : 1;
        if (count > (b.length - off) / itemMinimum)
          return new Result(false, "map_section_minimum_bounds");
        previousEnd = off + count * itemMinimum;
        previous = off;
        if (t >= 1 && t <= 6) {
          int idx = t - 1;
          if (count != u32(b, 56 + idx * 8)
              || off != u32(b, 60 + idx * 8)
              || !range(off, count, widths[idx], b.length))
            return new Result(false, "map_header_section_mismatch");
        } else if (t == 7 || t == 8) {
          if (!range(off, count, t == 7 ? 4 : 8, b.length))
            return new Result(false, "map_extension_bounds");
        } else if (t != 0 && t != 0x1000) {
          if (off < dataOff || !((t >= 0x1001 && t <= 0x1003) || (t >= 0x2000 && t <= 0x2006)))
            return new Result(false, "map_data_type_or_offset");
          long minimum =
              t == 0x1001
                  ? 4
                  : t == 0x1002 || t == 0x1003 ? 4 : t == 0x2001 ? 16 : t == 0x2006 ? 16 : 1;
          if (count > (b.length - off) / minimum) return new Result(false, "map_data_bounds");
        }
        if (t == 0) {
          header = count == 1 && off == 0;
        }
        if (t == 0x1000) {
          mapFound = count == 1 && off == map;
        }
      }
      for (int i = 0; i < 6; i++)
        if (u32(b, 56 + i * 8) > 0 && !types.contains(i + 1))
          return new Result(false, "map_missing_header_section");
      if (!header || !mapFound) return new Result(false, "map_required_entries");
      byte[] signature = sha1(b);
      if (!MessageDigest.isEqual(signature, Arrays.copyOfRange(b, 12, 32)))
        return new Result(false, "sha1_mismatch");
      Adler32 a = new Adler32();
      a.update(b, 12, b.length - 12);
      if (a.getValue() != u32(b, 8)) return new Result(false, "adler32_mismatch");
      if (u32(b, 96) == 0) return new Result(false, "no_class_definitions");
      return new Result(true, "structure_and_original_hashes_valid");
    } catch (Exception e) {
      return new Result(false, "validation_error_" + e.getClass().getSimpleName());
    }
  }

  private static byte[] sha1(byte[] b) throws Exception {
    MessageDigest digest = MessageDigest.getInstance("SHA-1");
    digest.update(b, 32, b.length - 32);
    return digest.digest();
  }

  public static String sha256(byte[] b) throws Exception {
    byte[] h = MessageDigest.getInstance("SHA-256").digest(b);
    StringBuilder s = new StringBuilder();
    for (byte x : h) s.append(String.format(Locale.ROOT, "%02x", x & 255));
    return s.toString();
  }
}
