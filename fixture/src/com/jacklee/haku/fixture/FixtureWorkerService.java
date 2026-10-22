package com.jacklee.haku.fixture;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;

public final class FixtureWorkerService extends Service {
  public IBinder onBind(Intent i) {
    return null;
  }

  public int onStartCommand(Intent i, int f, int id) {
    new Thread(
            () -> {
              FixtureRunner.run(this, "worker");
              stopSelf(id);
            },
            "fixture-worker-cases")
        .start();
    return START_NOT_STICKY;
  }
}
