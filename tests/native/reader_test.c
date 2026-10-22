#ifdef __APPLE__
#define st_mtim st_mtimespec
#define st_ctim st_ctimespec
#endif
#define main reader_main
#include "../../native/haku_reader.c"
#undef main
#include <assert.h>
#include <sys/wait.h>

static unsigned checks;
#define CHECK(x) do { assert(x); checks++; } while (0)
static void rejected(int root, const char *name, bool directory, bool wrong_uid) {
  pid_t child = fork(); CHECK(child >= 0);
  if (child == 0) {
    int quiet = open("/dev/null", O_WRONLY); if (quiet >= 0) { dup2(quiet, 2); close(quiet); }
    if (wrong_uid) expected_uid++;
    if (directory) { int d = dir_at(root, name, false); close(d); }
    else { struct stat st; int f = file_at(root, name, MAX_DEX, &st); close(f); }
    _exit(0);
  }
  int status; CHECK(waitpid(child, &status, 0) == child); CHECK(WIFEXITED(status) && WEXITSTATUS(status) != 0);
}
int main(void) {
  CHECK(package_ok("com.jacklee.haku.fixture")); CHECK(package_ok("android"));
  CHECK(!package_ok("com..example")); CHECK(!package_ok("../com.example")); CHECK(!package_ok("com.example/other"));
  CHECK(!package_ok("com.1example")); CHECK(!package_ok("com.example;id"));
  CHECK(data_path_ok("/data/user/0/com.example", "com.example"));
  CHECK(data_path_ok("/data/user/10/com.example", "com.example"));
  CHECK(data_path_ok("/data/data/com.example", "com.example"));
  CHECK(!data_path_ok("/data/user/0/com.example/", "com.example"));
  CHECK(!data_path_ok("/data/user/0/other", "com.example"));
  CHECK(!data_path_ok("/data/user/../com.example", "com.example"));
  CHECK(!data_path_ok("/data/user_de/0/com.example", "com.example"));
  CHECK(!data_path_ok("/data/data/com.example/../../secret", "com.example"));
  CHECK(run_ok("1234567890-1234")); CHECK(run_ok("a_B-09"));
  CHECK(!run_ok("..")); CHECK(!run_ok("../safe")); CHECK(!run_ok("run.name")); CHECK(!run_ok(""));
  char run[102]; memset(run, 'a', 100); run[100] = 0; CHECK(run_ok(run)); run[100] = 'a'; run[101] = 0; CHECK(!run_ok(run));
  char dex[70]; memset(dex, 'a', 64); strcpy(dex + 64, ".dex"); CHECK(dex_ok(dex));
  dex[0] = 'A'; CHECK(!dex_ok(dex)); dex[0] = 'g'; CHECK(!dex_ok(dex)); dex[0] = 'a'; dex[68] = '/'; dex[69] = 0; CHECK(!dex_ok(dex));
  char temp[] = "/tmp/haku-reader-test-XXXXXX"; CHECK(mkdtemp(temp) != NULL);
  int root = open(temp, O_RDONLY | O_DIRECTORY); CHECK(root >= 0); expected_uid = getuid(); check_dir(root);
  CHECK(mkdirat(root, "safe-dir", 0700) == 0); int dir = dir_at(root, "safe-dir", false); close(dir); checks++;
  CHECK(symlinkat("safe-dir", root, "linked-dir") == 0); rejected(root, "linked-dir", true, false);
  int fd = openat(root, "safe-file", O_CREAT | O_WRONLY | O_EXCL, 0600); CHECK(fd >= 0); CHECK(write(fd, "dex\0", 4) == 4); close(fd);
  struct stat st; fd = file_at(root, "safe-file", MAX_DEX, &st); CHECK(st.st_size == 4); close(fd);
  CHECK(symlinkat("safe-file", root, "linked-file") == 0); rejected(root, "linked-file", false, false);
  rejected(root, "safe-file", false, true); rejected(root, "safe-dir", true, true);
  CHECK(linkat(root, "safe-file", root, "hardlinked-file", 0) == 0); rejected(root, "safe-file", false, false);
  CHECK(unlinkat(root, "hardlinked-file", 0) == 0);
  fd = openat(root, "oversize", O_CREAT | O_WRONLY | O_EXCL, 0600); CHECK(fd >= 0); CHECK(ftruncate(fd, MAX_DEX + 1) == 0); close(fd); rejected(root, "oversize", false, false);
  CHECK(mkfifoat(root, "fifo", 0600) == 0); rejected(root, "fifo", false, false);
  const char *files[] = {"linked-dir", "linked-file", "safe-file", "oversize", "fifo"};
  for (unsigned i = 0; i < sizeof(files)/sizeof(files[0]); i++) CHECK(unlinkat(root, files[i], 0) == 0);
  CHECK(unlinkat(root, "safe-dir", AT_REMOVEDIR) == 0); close(root); CHECK(rmdir(temp) == 0);
  printf("reader_test: %u assertions passed\n", checks); return 0;
}
