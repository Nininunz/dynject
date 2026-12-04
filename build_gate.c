#include "build_gate.h"

#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

#include "tweak_trust.h"

int build_name_ok(const char* name) {
  size_t i;

  if (name == NULL || name[0] == '\0') return 0;
  for (i = 0; name[i] != '\0'; i++) {
    char c = name[i];
    if (i >= BUILD_NAME_MAX - 1) return 0;
    if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
          (c >= 'a' && c <= 'z')))
      return 0;
  }
  return 1;
}

int build_current(char* out, size_t out_size) {
  size_t size = out_size;

  if (out == NULL || out_size == 0) return -1;
  if (sysctlbyname("kern.osversion", out, &size, NULL, 0) != 0) return -1;
  out[out_size - 1] = '\0';
  return build_name_ok(out) ? 0 : -1;
}

static int is_space(char c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

/* 1: the file names exactly this build.  0: it does not, or cannot be
   trusted; reason says which. */
static int allow_file_names(const char* path, uid_t owner, const char* current,
                            const char** reason) {
  char text[BUILD_NAME_MAX * 2 + 1];
  const char* open_reason = NULL;
  ssize_t got;
  size_t start = 0, end;
  int fd;

  *reason = "no allow file";
  if (path == NULL) return 0;
  fd = tweak_open_trusted(path, owner, &open_reason);
  if (fd < 0) {
    if (access(path, F_OK) == 0)
      *reason = open_reason != NULL ? open_reason : "the allow file cannot be trusted";
    return 0;
  }
  got = read(fd, text, sizeof(text));
  close(fd);
  if (got < 0 || (size_t)got >= sizeof(text)) {
    *reason = "the allow file is unreadable or too long";
    return 0;
  }
  text[got] = '\0';
  if (strlen(text) != (size_t)got) {
    *reason = "the allow file is not plain text";
    return 0;
  }
  end = (size_t)got;
  while (start < end && is_space(text[start])) start++;
  while (end > start && is_space(text[end - 1])) end--;
  text[end] = '\0';
  if (!build_name_ok(text + start)) {
    *reason = "the allow file does not hold one build name";
    return 0;
  }
  if (strcmp(text + start, current) != 0) {
    *reason = "the allow file names another build";
    return 0;
  }
  return 1;
}

BuildVerdict build_gate(const char* tested, const char* current,
                        const char* allow_path, uid_t allow_owner, char* why,
                        size_t why_size) {
  const char* reason = NULL;

  if (tested == NULL || tested[0] == '\0') {
    snprintf(why, why_size,
             "no tested macOS build is recorded in this loader; not checked");
    return BUILD_UNRECORDED;
  }
  if (!build_name_ok(current)) {
    snprintf(why, why_size,
             "the running macOS build could not be read; tested on %s", tested);
    return BUILD_REFUSED;
  }
  if (strcmp(tested, current) == 0) {
    snprintf(why, why_size, "macOS build %s is the tested build", current);
    return BUILD_TESTED;
  }
  if (allow_file_names(allow_path, allow_owner, current, &reason)) {
    snprintf(why, why_size,
             "macOS build %s is not the tested build (%s); running anyway "
             "because %s names it",
             current, tested, allow_path);
    return BUILD_ALLOWED;
  }
  snprintf(why, why_size,
           "macOS build %s is not the build this engine was tested on (%s); %s",
           current, tested, reason);
  return BUILD_REFUSED;
}
