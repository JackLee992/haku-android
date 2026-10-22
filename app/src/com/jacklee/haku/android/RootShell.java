package com.jacklee.haku.android;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/** Negotiates only explicitly advertised su namespace options; changes no root policy. */
public final class RootShell {
  private static final int HELP_LIMIT = 64 * 1024;
  private static final Pattern MAGISK = Pattern.compile("(?im)^\\s*Magisk\\s*SU\\b");
  private static final Pattern TARGET = option("target");
  private static final Pattern MOUNT_MASTER = option("mount-master");
  private static final RootShell SYSTEM = new RootShell(RootShell::readSuHelp);

  public interface HelpProbe {
    String read() throws Exception;
  }

  private final HelpProbe probe;
  private boolean helpRead;
  private String help = "";

  public RootShell(HelpProbe probe) {
    if (probe == null) throw new IllegalArgumentException("missing_help_probe");
    this.probe = probe;
  }

  private static Pattern option(String name) {
    return Pattern.compile("(?m)^\\s*(?:-[A-Za-z0-9]+\\s*,\\s*)?--" + name + "(?=\\s|=|,|$)");
  }

  private synchronized String help() {
    if (!helpRead) {
      helpRead = true;
      try {
        String output = probe.read();
        if (output != null && output.length() <= HELP_LIMIT) help = output;
      } catch (Exception unavailable) {
        // A failed capability probe grants no capability. The normal su command remains observable.
        help = "";
      }
    }
    return help;
  }

  public String[] arguments(String command) {
    return argumentsForHelp(help(), command);
  }

  public static String[] argumentsForHelp(String help, String command) {
    if (command == null) throw new IllegalArgumentException("missing_root_command");
    String advertised = help == null ? "" : help;
    if (MAGISK.matcher(advertised).find() && TARGET.matcher(advertised).find())
      return new String[] {"su", "--target", "0", "-c", command};
    if (MOUNT_MASTER.matcher(advertised).find())
      return new String[] {"su", "--mount-master", "-c", command};
    return new String[] {"su", "-c", command};
  }

  public static ProcessBuilder processBuilder(String command) {
    return new ProcessBuilder(SYSTEM.arguments(command));
  }

  private static String readSuHelp() throws Exception {
    java.lang.Process process =
        new ProcessBuilder("su", "--help").redirectErrorStream(true).start();
    FutureTask<String> read =
        new FutureTask<>(
            () -> {
              try (InputStream input = process.getInputStream();
                  ByteArrayOutputStream output = new ByteArrayOutputStream()) {
                byte[] buffer = new byte[4096];
                int count;
                while ((count = input.read(buffer)) != -1) {
                  if (output.size() + count > HELP_LIMIT)
                    throw new IOException("root_help_size_limit");
                  output.write(buffer, 0, count);
                }
                return output.toString("UTF-8");
              }
            });
    Thread reader = new Thread(read, "haku-su-capabilities");
    reader.setDaemon(true);
    reader.start();
    try {
      String output = read.get(2, TimeUnit.SECONDS);
      if (!process.waitFor(1, TimeUnit.SECONDS)) throw new IOException("root_help_timeout");
      return output;
    } finally {
      read.cancel(true);
      process.destroy();
    }
  }
}
