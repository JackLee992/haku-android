package com.jacklee.haku.android;

import android.app.*;
import android.content.*;
import android.content.pm.*;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.*;
import android.text.*;
import android.widget.*;
import java.io.*;
import java.util.*;
import java.util.zip.*;
import org.json.*;

public final class MainActivity extends Activity {
  static final int INK = Color.rgb(47, 38, 34),
      CREAM = Color.rgb(250, 245, 230),
      CHESTNUT = Color.rgb(151, 85, 52);
  LinearLayout body;
  TextView state, selection;
  ListView list;
  ArrayAdapter<String> adapter;
  ArrayList<ApplicationInfo> apps = new ArrayList<>(), filtered = new ArrayList<>();
  ApplicationInfo selected;
  boolean busy;

  public static boolean moduleActive() {
    return false;
  }

  public void onCreate(Bundle b) {
    super.onCreate(b);
    body = new LinearLayout(this);
    body.setOrientation(1);
    body.setPadding(28, 32, 28, 16);
    body.setBackgroundColor(CREAM);
    setContentView(body);
    LinearLayout brand = new LinearLayout(this);
    brand.setGravity(android.view.Gravity.CENTER_VERTICAL);
    ImageView chestnut = new ImageView(this);
    chestnut.setImageResource(
        getResources().getIdentifier("haku_chestnut", "drawable", getPackageName()));
    chestnut.setContentDescription("Haku chestnut mascot");
    int mascotSize = (int) (64 * getResources().getDisplayMetrics().density);
    brand.addView(chestnut, new LinearLayout.LayoutParams(mascotSize, mascotSize));
    TextView title = label("Haku", 30);
    title.setTypeface(Typeface.SERIF, Typeface.BOLD);
    brand.addView(title);
    body.addView(brand);
    body.addView(label("Original DEX capture · explicit LSPosed scope", 14));
    state =
        label(
            "Module scope: "
                + (moduleActive() ? "active in Haku" : "verify target scope in LSPosed")
                + "\nRoot collector: not checked",
            14);
    state.setMaxLines(7);
    state.setMovementMethod(new android.text.method.ScrollingMovementMethod());
    body.addView(state);
    selection = label("Choose an installed application", 17);
    body.addView(selection);
    EditText search = new EditText(this);
    search.setSingleLine(true);
    search.setHint("Search apps or package names");
    search.setTextColor(INK);
    body.addView(search);
    list = new ListView(this);
    adapter = new ArrayAdapter<>(this, android.R.layout.simple_list_item_1, new ArrayList<>());
    list.setAdapter(adapter);
    body.addView(list, new LinearLayout.LayoutParams(-1, 0, 1));
    for (ApplicationInfo a : getPackageManager().getInstalledApplications(0))
      if (!a.packageName.equals(getPackageName())) apps.add(a);
    Collections.sort(
        apps,
        (a, c) ->
            a.loadLabel(getPackageManager())
                .toString()
                .compareToIgnoreCase(c.loadLabel(getPackageManager()).toString()));
    filter("");
    String previous = getPreferences(MODE_PRIVATE).getString("selectedPackage", "");
    for (ApplicationInfo app : apps)
      if (app.packageName.equals(previous)) {
        selected = app;
        selection.setText(selected.loadLabel(getPackageManager()) + "\n" + selected.packageName);
        break;
      }
    search.addTextChangedListener(
        new TextWatcher() {
          public void beforeTextChanged(CharSequence s, int st, int c, int a) {}

          public void onTextChanged(CharSequence s, int st, int before, int count) {
            filter(s.toString());
          }

          public void afterTextChanged(Editable e) {}
        });
    list.setOnItemClickListener(
        (p, v, pos, id) -> {
          selected = filtered.get(pos);
          selection.setText(selected.loadLabel(getPackageManager()) + "\n" + selected.packageName);
          getPreferences(MODE_PRIVATE)
              .edit()
              .putString("selectedPackage", selected.packageName)
              .apply();
        });
    button(
        "1  Open LSPosed scope",
        () -> {
          Intent i = getPackageManager().getLaunchIntentForPackage("org.lsposed.manager");
          if (i != null) startActivity(i);
          else
            new AlertDialog.Builder(this)
                .setTitle("Enable target scope")
                .setMessage(
                    "Open LSPosed from its notification or shortcut. Enable Haku and select this"
                        + " application. Force stop the target, then launch it. Haku does not"
                        + " change scope automatically.")
                .setPositiveButton("OK", null)
                .show();
        });
    button(
        "2  Launch selected app",
        () -> {
          if (!ready()) return;
          Intent i = getPackageManager().getLaunchIntentForPackage(selected.packageName);
          if (i != null) startActivity(i);
          else state.setText("This application has no launcher activity.");
        });
    button(
        "3  Refresh capture status",
        () -> {
          if (!ready()) return;
          ApplicationInfo app = selected;
          work(
              () -> {
                String identity = command(readerCommand(app, "info", null, null), 4096);
                JSONArray entries =
                    ExportEngine.newestFirst(
                        new JSONArray(
                            command(readerCommand(app, "list", null, null), 2 * 1024 * 1024)));
                StringBuilder status =
                    new StringBuilder("Root collector: " + identity.trim() + "\n");
                int manifests = 0;
                for (int i = 0; i < entries.length(); i++) {
                  JSONObject e = entries.getJSONObject(i);
                  if ("manifest.json".equals(e.getString("path"))) {
                    if (++manifests > 8) break;
                    JSONObject m =
                        new JSONObject(
                            command(
                                readerCommand(app, "read", e.getString("run"), "manifest.json"),
                                4 * 1024 * 1024));
                    status
                        .append(m.optString("process"))
                        .append(" PID ")
                        .append(m.optInt("pid"))
                        .append(" · session ")
                        .append(e.getString("run"))
                        .append(": ")
                        .append(m.optString("status"))
                        .append("\n");
                    JSONArray fs = m.optJSONArray("files");
                    int validRuntime = 0, invalid = 0, apk = 0;
                    if (fs != null)
                      for (int j = 0; j < fs.length(); j++) {
                        JSONObject f = fs.getJSONObject(j);
                        boolean valid =
                            f.optJSONObject("validation") != null
                                && f.getJSONObject("validation").optBoolean("valid");
                        if (!valid) invalid++;
                        else if (f.optString("origin").startsWith("apk_")) apk++;
                        else validRuntime++;
                      }
                    status
                        .append("Recorded valid runtime DEX: ")
                        .append(validRuntime)
                        .append(" · APK DEX: ")
                        .append(apk)
                        .append(" · Invalid: ")
                        .append(invalid)
                        .append(" · Errors: ")
                        .append(
                            m.optJSONArray("errors") == null
                                ? 0
                                : m.getJSONArray("errors").length())
                        .append("\n");
                  }
                }
                if (manifests == 0)
                  status.append("No capture manifest. Enable LSPosed scope and restart target.");
                return status.toString();
              });
        });
    button(
        "4  Export and share",
        () -> {
          if (!ready()) return;
          ApplicationInfo app = selected;
          busy = true;
          state.setText("Collecting original APKs and private capture spool…");
          new Thread(
                  () -> {
                    try {
                      ExportEngine.Result result = ExportEngine.export(this, app);
                      File out = result.file;
                      Uri uri =
                          Uri.parse("content://" + getPackageName() + ".export/" + out.getName());
                      runOnUiThread(
                          () -> {
                            busy = false;
                            state.setText("Export ready: " + out.getName() + "\n" + result.summary);
                            Intent send =
                                new Intent(Intent.ACTION_SEND)
                                    .setType("application/zip")
                                    .putExtra(Intent.EXTRA_STREAM, uri)
                                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                            send.setClipData(ClipData.newRawUri("Haku export", uri));
                            startActivity(Intent.createChooser(send, "Share Haku export"));
                          });
                    } catch (Throwable e) {
                      runOnUiThread(
                          () -> {
                            busy = false;
                            state.setText("Export failed: " + e.getMessage());
                          });
                    }
                  },
                  "haku-export")
              .start();
        });
    body.addView(
        label(
            "Capture status describes available evidence. A package copy or empty/invalid DEX does"
                + " not prove full unpacking.",
            12));
  }

  void filter(String q) {
    q = q.toLowerCase(Locale.ROOT);
    filtered.clear();
    adapter.clear();
    for (ApplicationInfo a : apps) {
      String name = a.loadLabel(getPackageManager()).toString();
      if ((name + " " + a.packageName).toLowerCase(Locale.ROOT).contains(q)) {
        filtered.add(a);
        adapter.add(name + "\n" + a.packageName);
      }
    }
    adapter.notifyDataSetChanged();
  }

  TextView label(String text, int size) {
    TextView t = new TextView(this);
    t.setText(text);
    t.setTextSize(size);
    t.setTextColor(INK);
    t.setPadding(0, 8, 0, 8);
    return t;
  }

  void button(String text, Runnable action) {
    Button b = new Button(this);
    b.setText(text);
    b.setTextColor(CHESTNUT);
    b.setAllCaps(false);
    body.addView(b);
    b.setOnClickListener(
        v -> {
          if (!busy) action.run();
        });
  }

  boolean ready() {
    if (selected == null) {
      state.setText("Choose an application first.");
      return false;
    }
    return !busy;
  }

  interface Job {
    String run() throws Exception;
  }

  void work(Job job) {
    busy = true;
    state.setText("Checking root collector and capture manifests…");
    new Thread(
            () -> {
              String result;
              try {
                result = job.run();
              } catch (Throwable e) {
                result = "Root collector unavailable: " + e.getMessage();
              }
              final String r = result;
              runOnUiThread(
                  () -> {
                    busy = false;
                    state.setText(r);
                  });
            },
            "haku-status")
        .start();
  }

  String readerCommand(ApplicationInfo app, String action, String run, String path) {
    return ExportEngine.reader(this, app, action, run, path);
  }

  static String quote(String s) {
    return "'" + s.replace("'", "'\\''") + "'";
  }

  static String command(String s, int limit) throws Exception {
    java.lang.Process p = RootShell.processBuilder(s).redirectErrorStream(true).start();
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try {
      copy(p.getInputStream(), out, limit);
      if (p.waitFor() != 0) throw new IOException(out.toString("UTF-8"));
      return out.toString("UTF-8");
    } finally {
      p.destroy();
    }
  }

  static long copy(InputStream in, OutputStream out, long limit) throws IOException {
    try (InputStream s = in) {
      byte[] b = new byte[8192];
      long total = 0;
      int n;
      while ((n = s.read(b)) != -1) {
        total += n;
        if (total > limit) throw new IOException("collection_size_limit");
        out.write(b, 0, n);
      }
      return total;
    }
  }

  static void add(ZipOutputStream zip, File f, String path) throws Exception {
    zip.putNextEntry(new ZipEntry(path));
    copy(new FileInputStream(f), zip, 512L * 1024 * 1024);
    zip.closeEntry();
  }
}
