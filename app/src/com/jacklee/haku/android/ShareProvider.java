package com.jacklee.haku.android;

import android.content.*;
import android.database.*;
import android.net.Uri;
import android.os.*;
import android.provider.OpenableColumns;
import java.io.*;

/** Private provider: only explicit framework URI grants allow another UID to read. */
public final class ShareProvider extends ContentProvider {
  public boolean onCreate() {
    return true;
  }

  File resolve(Uri uri) throws FileNotFoundException {
    try {
      if (!"com.jacklee.haku.android.export".equals(uri.getAuthority())
          || uri.getPathSegments().size() != 1) throw new IOException("invalid_uri");
      return ExportPaths.resolve(
          new File(getContext().getCacheDir(), "exports"), uri.getLastPathSegment());
    } catch (IOException e) {
      throw new FileNotFoundException(e.getMessage());
    }
  }

  public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
    if (!"r".equals(mode)) throw new FileNotFoundException("read_only");
    return ParcelFileDescriptor.open(resolve(uri), ParcelFileDescriptor.MODE_READ_ONLY);
  }

  public String getType(Uri uri) {
    return "application/zip";
  }

  public Cursor query(Uri uri, String[] projection, String selection, String[] args, String sort) {
    try {
      File f = resolve(uri);
      String[] cols =
          projection == null
              ? new String[] {OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE}
              : projection;
      MatrixCursor c = new MatrixCursor(cols);
      Object[] values = new Object[cols.length];
      for (int i = 0; i < cols.length; i++)
        values[i] =
            OpenableColumns.DISPLAY_NAME.equals(cols[i])
                ? f.getName()
                : OpenableColumns.SIZE.equals(cols[i]) ? f.length() : null;
      c.addRow(values);
      return c;
    } catch (FileNotFoundException e) {
      return null;
    }
  }

  public Uri insert(Uri u, ContentValues v) {
    throw new UnsupportedOperationException();
  }

  public int delete(Uri u, String s, String[] a) {
    throw new UnsupportedOperationException();
  }

  public int update(Uri u, ContentValues v, String s, String[] a) {
    throw new UnsupportedOperationException();
  }
}
