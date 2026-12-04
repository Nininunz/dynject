#include "../build_gate.h"

#include <assert.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char g_dir[PATH_MAX];
static char g_allow[PATH_MAX];

static void put(const char* text, mode_t mode) {
  int fd;
  unlink(g_allow);
  fd = open(g_allow, O_WRONLY | O_CREAT | O_EXCL, 0600);
  assert(fd >= 0);
  assert(write(fd, text, strlen(text)) == (ssize_t)strlen(text));
  assert(fchmod(fd, mode) == 0);
  close(fd);
}

static BuildVerdict gate(const char* tested, const char* current, char* why,
                         size_t size) {
  return build_gate(tested, current, g_allow, getuid(), why, size);
}

int main(void) {
  char why[320];
  char now[BUILD_NAME_MAX];
  char other[PATH_MAX];

  assert(realpath("build", g_dir) != NULL);
  snprintf(g_allow, sizeof(g_allow), "%s/test-allow-build", g_dir);
  unlink(g_allow);

  /* names */
  assert(build_name_ok("26B131"));
  assert(build_name_ok("26C5027f"));
  assert(!build_name_ok(""));
  assert(!build_name_ok(NULL));
  assert(!build_name_ok("26B131 "));
  assert(!build_name_ok("26B/131"));
  assert(!build_name_ok("0123456789012345678901234567890123456789"));

  /* this machine has a build name */
  assert(build_current(now, sizeof(now)) == 0);
  assert(build_name_ok(now));

  /* no tested build compiled in: not checked, whatever is running */
  assert(gate("", "26C5", why, sizeof(why)) == BUILD_UNRECORDED);
  assert(gate(NULL, "26C5", why, sizeof(why)) == BUILD_UNRECORDED);

  /* the tested build runs; the allow file is not even needed */
  assert(gate("26B131", "26B131", why, sizeof(why)) == BUILD_TESTED);

  /* another build, no allow file: refused, and the line names both builds */
  assert(gate("26B131", "26C5", why, sizeof(why)) == BUILD_REFUSED);
  assert(strstr(why, "26C5") != NULL && strstr(why, "26B131") != NULL);
  assert(strstr(why, "no allow file") != NULL);
  /* a build that cannot be read is never taken for the tested one */
  assert(gate("26B131", "", why, sizeof(why)) == BUILD_REFUSED);
  assert(gate("26B131", "26B131\n", why, sizeof(why)) == BUILD_REFUSED);

  /* the allow file names the running build, with or without a newline */
  put("26C5", 0600);
  assert(gate("26B131", "26C5", why, sizeof(why)) == BUILD_ALLOWED);
  assert(strstr(why, "running anyway") != NULL);
  put("  26C5\n", 0644);
  assert(gate("26B131", "26C5", why, sizeof(why)) == BUILD_ALLOWED);
  /* it covers that build only: the next update pauses again */
  assert(gate("26B131", "26D1", why, sizeof(why)) == BUILD_REFUSED);
  assert(strstr(why, "names another build") != NULL);
  /* a prefix, two names, a wildcard or nothing: not this build */
  put("26C", 0600);
  assert(gate("26B131", "26C5", why, sizeof(why)) == BUILD_REFUSED);
  put("26C5 26D1\n", 0600);
  assert(gate("26B131", "26C5", why, sizeof(why)) == BUILD_REFUSED);
  assert(strstr(why, "one build name") != NULL);
  put("26C5\n26D1\n", 0600);
  assert(gate("26B131", "26C5", why, sizeof(why)) == BUILD_REFUSED);
  put("*\n", 0600);
  assert(gate("26B131", "26C5", why, sizeof(why)) == BUILD_REFUSED);
  put("", 0600);
  assert(gate("26B131", "26C5", why, sizeof(why)) == BUILD_REFUSED);
  put("0123456789012345678901234567890123456789012345678901234567890123456789",
      0600);
  assert(gate("26B131", "26C5", why, sizeof(why)) == BUILD_REFUSED);

  /* a file others can write, or one reached through a link, is not believed */
  put("26C5\n", 0666);
  assert(gate("26B131", "26C5", why, sizeof(why)) == BUILD_REFUSED);
  assert(strstr(why, "no allow file") == NULL);
  put("26C5\n", 0600);
  snprintf(other, sizeof(other), "%s/test-allow-build-link", g_dir);
  unlink(other);
  assert(symlink(g_allow, other) == 0);
  assert(build_gate("26B131", "26C5", other, getuid(), why, sizeof(why)) ==
         BUILD_REFUSED);
  /* another owner's file (root's, here) is not this caller's word */
  assert(build_gate("26B131", "26C5", g_allow, getuid() + 1, why,
                    sizeof(why)) == BUILD_REFUSED);
  unlink(other);
  unlink(g_allow);

  printf("build gate tests passed\n");
  return 0;
}
