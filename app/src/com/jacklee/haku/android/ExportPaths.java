package com.jacklee.haku.android;

import java.io.*;

public final class ExportPaths {
  public static File resolve(File directory, String name) throws IOException {
    if (name == null || !name.matches("haku-[A-Za-z0-9._-]+\\.zip"))
      throw new IOException("invalid_name");
    File dir = directory.getCanonicalFile(),
        candidate = new File(dir, name),
        file = candidate.getCanonicalFile();
    if (!file.equals(candidate) || !file.getParentFile().equals(dir) || !file.isFile())
      throw new IOException("invalid_export");
    return file;
  }
}
