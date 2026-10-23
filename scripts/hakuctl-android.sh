#!/system/bin/sh
# Haku's manually managed Android daemon. Run on the device as root.
# Intentionally changes no SELinux policy, mode, root-manager grants or boot services.
set -eu
BASE=/data/adb/haku
BIN=$BASE/haku-server
PIDFILE=$BASE/server.pid
PORTFILE=$BASE/server.port
LOG=$BASE/server.log
VERSION=17.24.3+haku.2

fail() { echo "haku: $*" >&2; exit 1; }
usage() {
  echo "Usage: sh hakuctl-android.sh {install BINARY SHA256|start|stop|restart|status|port [PORT]|info|log}"
}
[ "$#" -gt 0 ] || { usage; exit 2; }
case "$1" in help|-h|--help) usage; exit 0;; esac
[ "$(id -u)" = 0 ] || fail "run through an explicitly authorized root shell"
# Fixed paths keep root input independent of app-controlled files or environment.
umask 077
mkdir -p "$BASE"
chmod 700 "$BASE"

valid_port() {
  case "$1" in ''|*[!0-9]*) return 1;; esac
  [ "${#1}" -le 5 ] || return 1
  [ "$1" -ge 1 ] && [ "$1" -le 65535 ] && [ "$1" -ne 27042 ] && [ "$1" -ne 27043 ]
}
port() {
  value=57042
  [ ! -f "$PORTFILE" ] || value=$(cat "$PORTFILE")
  valid_port "$value" || fail "invalid stored port"
  echo "$value"
}
pid() {
  [ -f "$PIDFILE" ] || return 1
  value=$(cat "$PIDFILE")
  case "$value" in ''|*[!0-9]*) return 1;; esac
  [ "$value" -gt 1 ] || return 1
  [ "$(readlink "/proc/$value/exe" 2>/dev/null || true)" = "$BIN" ] || return 1
  kill -0 "$value" 2>/dev/null || return 1
  echo "$value"
}
stop() {
  if running=$(pid); then
    kill "$running"
    count=0
    while kill -0 "$running" 2>/dev/null; do
      count=$((count + 1))
      [ "$count" -lt 10 ] || fail "daemon did not exit; PID file retained"
      sleep 1
    done
  fi
  rm -f "$PIDFILE"
  echo "Haku stopped"
}
start() {
  [ -x "$BIN" ] || fail "install a source-built Haku server first"
  if running=$(pid); then echo "Haku already running, pid=$running port=$(port)"; return; fi
  [ "$(getenforce)" = Enforcing ] || fail "expected SELinux Enforcing; no mode changes are made"
  nohup "$BIN" --port "$(port)" >"$LOG" 2>&1 </dev/null &
  running=$!
  echo "$running" >"$PIDFILE"
  sleep 1
  pid >/dev/null || { rm -f "$PIDFILE"; fail "daemon exited; inspect $LOG"; }
  [ "$(getenforce)" = Enforcing ] || fail "SELinux no longer Enforcing; inspect device state"
  echo "Haku started, pid=$running endpoint=127.0.0.1:$(port)"
}
case "$1" in
  install)
    [ "$#" = 3 ] || fail "install requires the source-built server path and SHA256 from build.json"
    [ -f "$2" ] || fail "binary does not exist"
    [ "$(sha256sum "$2" | cut -d ' ' -f 1)" = "$3" ] || fail "binary checksum differs from build.json"
    if pid >/dev/null; then fail "stop Haku before replacing its binary"; fi
    [ "$("$2" --version)" = "$VERSION" ] || fail "unexpected server version"
    "$2" --haku-info
    cp "$2" "$BIN.new"
    chmod 700 "$BIN.new"
    mv "$BIN.new" "$BIN"
    echo "Installed $BIN; start is a separate command"
    ;;
  start) [ "$#" = 1 ] || fail "unexpected argument"; start;;
  stop) [ "$#" = 1 ] || fail "unexpected argument"; stop;;
  restart) [ "$#" = 1 ] || fail "unexpected argument"; stop; start;;
  status)
    echo "endpoint=127.0.0.1:$(port) selinux=$(getenforce)"
    if running=$(pid); then echo "running pid=$running"; else echo "stopped"; exit 3; fi
    ;;
  port)
    if [ "$#" = 1 ]; then port; else
      [ "$#" = 2 ] && valid_port "$2" || fail "use 1-65535 except 27042/27043"
      echo "$2" >"$PORTFILE"
      echo "Saved port=$2. Restart Haku to apply; update the client port too."
    fi
    ;;
  info) "$BIN" --haku-info;;
  log) [ ! -f "$LOG" ] || tail -n 80 "$LOG";;
  *) usage; exit 2;;
esac
