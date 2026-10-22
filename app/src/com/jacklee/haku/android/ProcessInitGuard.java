package com.jacklee.haku.android;

/**
 * A module class can survive zygote fork; the real PID, rather than a global boolean, owns init.
 */
public final class ProcessInitGuard {
  private int claimedPid = -1;

  public synchronized boolean claim(int pid) {
    if (pid == claimedPid) return false;
    claimedPid = pid;
    return true;
  }
}
