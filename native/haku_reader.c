#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define MAX_DEX (32LL * 1024 * 1024)
#define MAX_MANIFEST (4LL * 1024 * 1024)
#define MAX_RUNS 4096U
#define MAX_FILES 32768U
static uid_t expected_uid;
static _Noreturn void die(const char *reason) { fprintf(stderr, "haku-reader: %s\n", reason); exit(1); }
static bool alpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
static bool digit(char c) { return c >= '0' && c <= '9'; }
static bool package_ok(const char *p) {
  size_t n = strlen(p); if (n < 1 || n > 255) return false;
  bool first = true;
  for (; *p; p++) {
    if (*p == '.') { if (first) return false; first = true; }
    else { if (!(alpha(*p) || *p == '_' || (!first && digit(*p)))) return false; first = false; }
  }
  return !first;
}
static bool run_ok(const char *p) {
  size_t n = strlen(p); if (!n || n > 100) return false;
  for (; *p; p++) if (!(alpha(*p) || digit(*p) || *p == '_' || *p == '-')) return false;
  return true;
}
static bool dex_ok(const char *p) {
  if (strlen(p) != 68 || strcmp(p + 64, ".dex")) return false;
  for (unsigned i = 0; i < 64; i++) if (!(digit(p[i]) || (p[i] >= 'a' && p[i] <= 'f'))) return false;
  return true;
}
static bool data_path_ok(const char *path, const char *pkg) {
  const char *p;
  if (!strncmp(path, "/data/data/", 11)) p = path + 11;
  else if (!strncmp(path, "/data/user/", 11)) {
    p = path + 11; if (!digit(*p)) return false;
    while (digit(*p)) p++;
    if (*p++ != '/') return false;
  } else return false;
  return !strcmp(p, pkg);
}
static void check_dir(int fd) {
  struct stat st;
  if (fstat(fd, &st) || !S_ISDIR(st.st_mode) || st.st_uid != expected_uid) die("directory type or UID mismatch");
}
static int dir_at(int parent, const char *name, bool missing_ok) {
  int fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) { if (missing_ok && errno == ENOENT) return -1; die("cannot open capture directory"); }
  check_dir(fd); return fd;
}
static int spool(const char *pkg, const char *path, const char *uid) {
  if (!package_ok(pkg) || !data_path_ok(path, pkg)) die("invalid package or data directory");
  if (!*uid || strlen(uid) > 10) die("invalid UID");
  for (const char *p = uid; *p; p++) if (!digit(*p)) die("invalid UID");
  errno = 0; unsigned long long value = strtoull(uid, NULL, 10);
  if (errno || value == 0 || value > UINT32_MAX || (uid_t)value != value) die("invalid UID");
  expected_uid = (uid_t)value;
  char resolved[PATH_MAX];
  if (!realpath(path, resolved) || !data_path_ok(resolved, pkg)) die("data directory canonicalization failed");
  int fd = open(resolved, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) die("cannot open app data directory");
  check_dir(fd);
  const char *parts[] = {"files", "haku", "capture-v1"};
  for (unsigned i = 0; i < 3; i++) {
    int next = dir_at(fd, parts[i], true); close(fd); if (next < 0) return -1; fd = next;
  }
  return fd;
}
static int file_at(int parent, const char *name, int64_t limit, struct stat *st) {
  int fd = openat(parent, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) die("cannot open capture file");
  if (fstat(fd, st) || !S_ISREG(st->st_mode) || st->st_uid != expected_uid || st->st_nlink != 1 || st->st_size < 0 || st->st_size > limit)
    die("capture file type, UID, links or size mismatch");
  return fd;
}
struct entry { char run[101]; char path[77]; int64_t bytes; };
static struct entry *entries;
static unsigned count;
static void append(const char *run, const char *path, int64_t bytes) {
  if (count >= MAX_FILES) die("capture file limit exceeded");
  struct entry *e = &entries[count++];
  snprintf(e->run, sizeof(e->run), "%s", run); snprintf(e->path, sizeof(e->path), "%s", path); e->bytes = bytes;
}
static void list_files(int root) {
  if (root < 0) { puts("[]"); return; }
  entries = calloc(MAX_FILES, sizeof(*entries)); if (!entries) die("out of memory");
  DIR *runs = fdopendir(root); if (!runs) die("cannot enumerate captures");
  struct dirent *r; unsigned nruns = 0;
  errno = 0;
  while ((r = readdir(runs))) {
    if (!run_ok(r->d_name)) continue;
    if (++nruns > MAX_RUNS) die("capture run limit exceeded");
    int run = dir_at(root, r->d_name, false);
    struct stat st;
    if (!fstatat(run, "manifest.json", &st, AT_SYMLINK_NOFOLLOW)) {
      int file = file_at(run, "manifest.json", MAX_MANIFEST, &st); close(file); append(r->d_name, "manifest.json", st.st_size);
    } else if (errno != ENOENT) die("cannot inspect manifest");
    int objects = dir_at(run, "objects", true);
    if (objects >= 0) {
      DIR *files = fdopendir(objects); if (!files) die("cannot enumerate objects");
      struct dirent *f;
      for (;;) {
        errno = 0; f = readdir(files); if (!f) { if (errno) die("object enumeration failed"); break; }
        if (!dex_ok(f->d_name)) continue;
        int file = file_at(objects, f->d_name, MAX_DEX, &st); close(file);
        char rel[77]; snprintf(rel, sizeof(rel), "objects/%s", f->d_name); append(r->d_name, rel, st.st_size);
      }
      closedir(files);
    }
    close(run); errno = 0;
  }
  if (errno) die("capture enumeration failed");
  closedir(runs);
  putchar('[');
  for (unsigned i = 0; i < count; i++) printf("%s{\"run\":\"%s\",\"path\":\"%s\",\"bytes\":%" PRId64 "}", i ? "," : "", entries[i].run, entries[i].path, entries[i].bytes);
  puts("]"); free(entries);
  if (ferror(stdout)) die("output failed");
}
static bool same(const struct stat *a, const struct stat *b) {
  return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size && a->st_uid == b->st_uid && a->st_nlink == b->st_nlink && a->st_mode == b->st_mode &&
    a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec && a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}
static void read_file(int root, const char *run_name, const char *relative) {
  if (root < 0 || !run_ok(run_name)) die("missing spool or invalid run");
  const char *name; int64_t limit; int parent = dir_at(root, run_name, false); close(root);
  if (!strcmp(relative, "manifest.json")) { name = relative; limit = MAX_MANIFEST; }
  else if (!strncmp(relative, "objects/", 8) && dex_ok(relative + 8)) {
    int next = dir_at(parent, "objects", false); close(parent); parent = next; name = relative + 8; limit = MAX_DEX;
  } else die("invalid relative capture path");
  struct stat before, after, named;
  int fd = file_at(parent, name, limit, &before);
  unsigned char buffer[65536]; int64_t total = 0;
  while (total < before.st_size) {
    size_t want = (size_t)(before.st_size - total); if (want > sizeof(buffer)) want = sizeof(buffer);
    ssize_t n = read(fd, buffer, want); if (n < 0 && errno == EINTR) continue;
    if (n <= 0) die("capture changed or read failed");
    ssize_t sent = 0; while (sent < n) { ssize_t wrote = write(STDOUT_FILENO, buffer + sent, (size_t)(n - sent)); if (wrote < 0 && errno == EINTR) continue; if (wrote <= 0) die("output failed"); sent += wrote; }
    total += n;
  }
  if (fstat(fd, &after) || fstatat(parent, name, &named, AT_SYMLINK_NOFOLLOW) || !same(&before, &after) || !same(&before, &named)) die("capture changed during read");
  close(fd); close(parent);
}
int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "info")) {
    puts("{\"schema\":\"haku.reader.v1\",\"version\":\"0.1.0\",\"spool\":\"files/haku/capture-v1\",\"maxDexBytes\":33554432,\"maxManifestBytes\":4194304,\"rootRequired\":true}"); return 0;
  }
  if (geteuid() != 0) die("root required");
  bool listing = argc == 5 && !strcmp(argv[1], "list");
  bool reading = argc == 7 && !strcmp(argv[1], "read");
  if (!listing && !reading) die("usage: info | list PACKAGE DATADIR UID | read PACKAGE DATADIR UID RUN RELPATH");
  int root = spool(argv[2], argv[3], argv[4]);
  if (listing) list_files(root); else read_file(root, argv[5], argv[6]);
  return 0;
}
