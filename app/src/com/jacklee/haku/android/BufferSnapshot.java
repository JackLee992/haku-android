package com.jacklee.haku.android;

import java.nio.ByteBuffer;

public final class BufferSnapshot {
  public static byte[] copy(ByteBuffer original, int maximum) {
    ByteBuffer view = original.duplicate();
    int n = view.remaining();
    if (n > maximum) throw new IllegalArgumentException("memory_snapshot_limit");
    byte[] bytes = new byte[n];
    view.get(bytes);
    return bytes;
  }
}
