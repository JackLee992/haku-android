import com.jacklee.haku.android.RootShell;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

public final class RootShellTest {
  static int passed;
  static final String COMMAND =
      "'/data/app/Haku/libhaku_reader.so' read 'com.example.target'"
          + " '/data/user/0/com.example.target' 10234 '1000-1234' 'manifest.json'";
  static final String MAGISK_TARGET =
      "MagiskSU 30.7:MAGISK:ALPHA (30700)\n"
          + "Usage: su [options]\n"
          + "  -t, --target PID  Run in target mount namespace; pid 0 means global\n";

  static void argv(String help, String[] expected, String label) {
    if (!Arrays.equals(expected, RootShell.argumentsForHelp(help, COMMAND)))
      throw new AssertionError(label);
    passed++;
  }

  static String[] normal() {
    return new String[] {"su", "-c", COMMAND};
  }

  static String[] target() {
    return new String[] {"su", "--target", "0", "-c", COMMAND};
  }

  static String[] mount() {
    return new String[] {"su", "--mount-master", "-c", COMMAND};
  }

  public static void main(String[] args) throws Exception {
    argv(MAGISK_TARGET, target(), "Alpha Magisk explicit target0 namespace negotiated");
    argv(
        "Magisk SU\n --target=PID target namespace\n",
        target(),
        "Magisk spaced identity and long target syntax");
    argv(
        "MagiskSU\n -mm, --mount-master global namespace\n",
        mount(),
        "older advertised mount-master negotiated");
    argv(
        MAGISK_TARGET + " -mm, --mount-master global\n",
        target(),
        "target takes precedence when both supported");
    argv(
        "KernelSU\n --mount-master global namespace\n",
        mount(),
        "explicit mount-master is supported independently");
    argv(
        "KernelSU\n -t, --target PID vendor-specific meaning\n",
        normal(),
        "unqualified target does not assume Magisk semantics");
    argv(
        "MagiskSU\n -c, --command COMMAND\n",
        normal(),
        "Magisk branding alone adds no unsupported flag");
    argv(
        "MagiskSU\nsu: unrecognized option '--target'\n",
        normal(),
        "error mentioning target is not advertised support");
    argv(
        "MagiskSU\n --targeted PID unrelated\n",
        normal(),
        "target prefix does not match another option");
    argv(
        "MagiskSU\n --mount-mastered unrelated\n",
        normal(),
        "mount-master prefix does not match another option");
    argv(
        "This wrapper describes MagiskSU behavior\n --target PID\n",
        normal(),
        "incidental Magisk mention is not backend identity");
    argv(null, normal(), "null help falls back truthfully");
    argv("", normal(), "empty help falls back truthfully");
    String tricky = "literal spaces ' quotes $() `ticks` ; newline\nend";
    String[] preserved = RootShell.argumentsForHelp(MAGISK_TARGET, tricky);
    if (preserved.length != 5 || !preserved[4].equals(tricky))
      throw new AssertionError("command string changed");
    passed++;
    AtomicInteger probes = new AtomicInteger();
    RootShell cached =
        new RootShell(
            () -> {
              probes.incrementAndGet();
              return MAGISK_TARGET;
            });
    String[] first = cached.arguments(COMMAND);
    first[1] = "mutated";
    if (!Arrays.equals(target(), cached.arguments(COMMAND)) || probes.get() != 1)
      throw new AssertionError("help not cached or argv leaked mutation");
    passed++;
    AtomicInteger failures = new AtomicInteger();
    RootShell unavailable =
        new RootShell(
            () -> {
              failures.incrementAndGet();
              throw new IOException("probe unavailable");
            });
    if (!Arrays.equals(normal(), unavailable.arguments(COMMAND))
        || !Arrays.equals(normal(), unavailable.arguments(COMMAND))
        || failures.get() != 1)
      throw new AssertionError("failed help probe retried or advertised capabilities");
    passed++;
    RootShell oversized =
        new RootShell(() -> MAGISK_TARGET + new String(new char[65536]).replace('\0', 'x'));
    if (!Arrays.equals(normal(), oversized.arguments(COMMAND)))
      throw new AssertionError("unbounded help accepted");
    passed++;
    AtomicInteger concurrentProbes = new AtomicInteger();
    RootShell concurrent =
        new RootShell(
            () -> {
              concurrentProbes.incrementAndGet();
              return MAGISK_TARGET;
            });
    CountDownLatch start = new CountDownLatch(1);
    ArrayList<Thread> threads = new ArrayList<>();
    AtomicInteger matching = new AtomicInteger();
    for (int i = 0; i < 12; i++) {
      Thread t =
          new Thread(
              () -> {
                try {
                  start.await();
                  if (Arrays.equals(target(), concurrent.arguments(COMMAND)))
                    matching.incrementAndGet();
                } catch (InterruptedException error) {
                  throw new RuntimeException(error);
                }
              });
      threads.add(t);
      t.start();
    }
    start.countDown();
    for (Thread thread : threads) thread.join();
    if (concurrentProbes.get() != 1 || matching.get() != 12)
      throw new AssertionError("concurrent help cache negotiation failed");
    passed++;
    System.out.println("RootShellTest: " + passed + " assertions passed");
  }
}
