package com.jacklee.haku.fixture;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.widget.TextView;
import java.io.*;

public final class FixtureActivity extends Activity {
  public void onCreate(Bundle b) {
    super.onCreate(b);
    TextView text = new TextView(this);
    text.setPadding(30, 60, 30, 30);
    text.setText(
        "Haku fixture running: direct / heap / read-only / slice / array / disk / invalid / worker"
            + " process");
    setContentView(text);
    startService(new Intent(this, FixtureWorkerService.class));
    new Thread(
            () -> {
              FixtureRunner.run(this, "main");
              runOnUiThread(
                  () -> {
                    try (FileInputStream in =
                            new FileInputStream(new File(getFilesDir(), "fixture-result.json"));
                        ByteArrayOutputStream out = new ByteArrayOutputStream()) {
                      byte[] bytes = new byte[4096];
                      int n;
                      while ((n = in.read(bytes)) != -1) out.write(bytes, 0, n);
                      text.setText(out.toString("UTF-8"));
                    } catch (Exception e) {
                      text.setText(e.toString());
                    }
                  });
            },
            "fixture-main-cases")
        .start();
  }
}
