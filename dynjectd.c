/*
 * dynjectd.c — dylib injection daemon
 *
 */

#include <CoreFoundation/CoreFoundation.h>
#include <EndpointSecurity/EndpointSecurity.h>
#include <bsm/libbsm.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach/arm/thread_state.h>
#include <mach/exception_types.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <ptrauth.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "log.h"
#include "tweak_trust.h"

#define MAX_DYLIBS 32
#define MAX_OVERRIDES 64
#define MAX_RULES 128
#define MAX_APPROVALS 64

#define HW_BP_BCR_ENABLE 0x1E5U
/* How long a launch may take to reach posix_spawn. xpcproxy needs more than
 * a few hundred ms on a busy system (at login, or when many apps start at
 * once); the wait ends early when the process is gone. */
#define BP_WAIT_TIMEOUT_MS 10000
#define BP_WAIT_SLICE_MS 250

typedef struct {
  struct {
    char path[PATH_MAX];
    int default_allow;
    struct {
      char pattern[256];
      int allow;
    } overrides[MAX_OVERRIDES];
    int override_count;
    /* From a dylib-sha256 line for this path (any order in the file). */
    int has_approval;
    unsigned char approved_sha256[32];
  } dylibs[MAX_DYLIBS];
  int dylib_count;
  /* dylib-sha256 lines as read; matched to dylibs by path once the whole file is read. */
  struct {
    char path[PATH_MAX];
    unsigned char digest[32];
  } approvals[MAX_APPROVALS];
  int approval_count;
  int malformed_approvals;
  /* dylib-approval:enforce skips a dylib without a matching approval; audit (the default, also when the line is
     missing) logs it and injects as before. */
  int approval_enforce;
  int approval_mode_invalid;
  char allow_rules[MAX_RULES][PATH_MAX];
  int allow_count;
  char deny_rules[MAX_RULES][PATH_MAX];
  int deny_count;
  int inject_ui_apps;
  int skip_helpers;
} Config;

static Config g_config;

/* Problems found while reading the config. main() logs them once the log is
 * open; config_load runs before that. */
#define MAX_CONFIG_WARNINGS 16
static char g_config_warnings[MAX_CONFIG_WARNINGS][PATH_MAX + 160];
static int g_config_warning_count;

/* Whether the config that was read came through tweak_open_trusted: the very
 * file that passed the ownership check is the one that was parsed. If it
 * didn't pass, the file is read by name as before and the reason is kept. */
static int g_config_trusted;
static const char* g_config_untrusted_reason = "";

__attribute__((format(printf, 1, 2))) static void config_warn(const char* fmt,
                                                              ...) {
  va_list args;

  if (g_config_warning_count < MAX_CONFIG_WARNINGS) {
    va_start(args, fmt);
    vsnprintf(g_config_warnings[g_config_warning_count],
              sizeof(g_config_warnings[0]), fmt, args);
    va_end(args);
  }
  g_config_warning_count++;
}

static void config_set_defaults(void) {
  memset(&g_config, 0, sizeof(g_config));
  g_config.inject_ui_apps = 1;
  g_config.skip_helpers = 1;
  g_config_warning_count = 0;
  g_config_trusted = 0;
  g_config_untrusted_reason = "";
}

/* yes/no settings. Anything that isn't a known word keeps the current value
 * and is reported, instead of counting as yes. */
static void config_set_bool(int* setting, const char* key, const char* value,
                            int line_no) {
  static const char* off[] = {"no", "0", "false", "off", NULL};
  static const char* on[] = {"yes", "1", "true", "on", NULL};
  int i;

  for (i = 0; off[i] != NULL; i++) {
    if (strcasecmp(value, off[i]) == 0) {
      *setting = 0;
      return;
    }
  }
  for (i = 0; on[i] != NULL; i++) {
    if (strcasecmp(value, on[i]) == 0) {
      *setting = 1;
      return;
    }
  }
  config_warn("line %d: %s:%s is neither yes nor no; keeping %s", line_no, key,
              value, *setting ? "yes" : "no");
}

/* dylib-override lines as read. They are matched to their dylib once the
 * whole file is read, so one written above its dylib line still counts. */
typedef struct {
  char path[PATH_MAX];
  char pattern[256];
  int allow;
  int line_no;
} PendingOverride;

static void config_attach_overrides(const PendingOverride* pending,
                                    int count) {
  int k;
  int i;

  for (k = 0; k < count; k++) {
    for (i = 0; i < g_config.dylib_count; i++) {
      if (strcmp(g_config.dylibs[i].path, pending[k].path) == 0) break;
    }
    if (i == g_config.dylib_count) {
      config_warn("line %d: dylib-override for %s, which has no dylib line; "
                  "ignored",
                  pending[k].line_no, pending[k].path);
      continue;
    }
    int oi = g_config.dylibs[i].override_count;
    if (oi >= MAX_OVERRIDES) {
      config_warn("line %d: more than %d overrides for %s; ignored",
                  pending[k].line_no, MAX_OVERRIDES, pending[k].path);
      continue;
    }
    strlcpy(g_config.dylibs[i].overrides[oi].pattern, pending[k].pattern, 256);
    g_config.dylibs[i].overrides[oi].allow = pending[k].allow;
    g_config.dylibs[i].override_count++;
  }
}

/* Matches dylib-sha256 lines to dylib lines by path, so their order in the file doesn't matter. A later line for
 * the same path wins. Returns how many approvals name no configured dylib. */
static int config_attach_approvals(void) {
  int unmatched = 0;
  for (int a = 0; a < g_config.approval_count; a++) {
    int found = 0;
    for (int i = 0; i < g_config.dylib_count; i++) {
      if (strcmp(g_config.dylibs[i].path, g_config.approvals[a].path) == 0) {
        g_config.dylibs[i].has_approval = 1;
        memcpy(g_config.dylibs[i].approved_sha256, g_config.approvals[a].digest, 32);
        found = 1;
      }
    }
    if (!found) unmatched++;
  }
  return unmatched;
}

static void config_load(const char* path) {
  FILE* file;
  char line[PATH_MAX + 64];
  char* s;
  char* colon;
  char* key;
  char* value;
  size_t len;
  PendingOverride* pending = NULL;
  int pending_count = 0;
  int pending_capacity = 0;
  int line_no = 0;

  {
    int fd = tweak_open_trusted(path, geteuid(), &g_config_untrusted_reason);

    file = NULL;
    if (fd >= 0) {
      file = fdopen(fd, "r");
      if (file != NULL) {
        g_config_trusted = 1;
      } else {
        close(fd);
        g_config_untrusted_reason = "could not be read";
      }
    }
    if (file == NULL) file = fopen(path, "r");
  }
  if (file == NULL) {
    return;
  }

  while (fgets(line, sizeof(line), file) != NULL) {
    line_no++;

    /* A line that doesn't fit the buffer would have its tail read as a line
     * of its own. Drop all of it instead. */
    len = strlen(line);
    if (len == sizeof(line) - 1 && line[len - 1] != '\n') {
      int ch;
      while ((ch = fgetc(file)) != EOF && ch != '\n') {
      }
      config_warn("line %d: longer than %zu bytes; ignored", line_no,
                  sizeof(line) - 2);
      continue;
    }

    s = line;
    while (*s == ' ' || *s == '\t') {
      s++;
    }

    len = strlen(s);
    while (len > 0 &&
           (s[len - 1] == '\n' || s[len - 1] == '\r' || s[len - 1] == ' ')) {
      s[--len] = '\0';
    }

    if (len == 0 || s[0] == '#') {
      continue;
    }

    colon = strchr(s, ':');
    if (colon == NULL) {
      config_warn("line %d: no ':' in the line; ignored", line_no);
      continue;
    }
    *colon = '\0';
    key = s;
    value = colon + 1;
    while (*value == ' ') {
      value++;
    }

    /* An empty rule or pattern is a substring of everything. */
    if ((strcmp(key, "allow") == 0 || strcmp(key, "deny") == 0) &&
        value[0] == '\0') {
      config_warn("line %d: empty %s rule would match every process; ignored",
                  line_no, key);
      continue;
    }

    if (strcmp(key, "dylib") == 0 && g_config.dylib_count >= MAX_DYLIBS) {
      config_warn("line %d: more than %d dylib lines; ignored", line_no,
                  MAX_DYLIBS);

    } else if (strcmp(key, "dylib") == 0) {
      char dylib_path[PATH_MAX];
      int default_allow = 1;
      char* colon = strchr(value, ':');

      if (colon != NULL) {
        size_t plen = (size_t)(colon - value);
        if (plen >= PATH_MAX) plen = PATH_MAX - 1;
        memcpy(dylib_path, value, plen);
        dylib_path[plen] = '\0';
        default_allow = (strcmp(colon + 1, "allow") == 0) ? 1 : 0;
      } else {
        strlcpy(dylib_path, value, PATH_MAX);
      }

      strlcpy(g_config.dylibs[g_config.dylib_count].path, dylib_path, PATH_MAX);
      g_config.dylibs[g_config.dylib_count].default_allow = default_allow;
      g_config.dylib_count++;

    } else if (strcmp(key, "dylib-override") == 0) {
      char dylib_path[PATH_MAX];
      char policy_str[8];
      char pattern[256];
      char* p1;
      char* p2;
      char* p3;

      p1 = strchr(value, ':');
      if (p1 == NULL) {
        config_warn("line %d: dylib-override needs path:allow|deny:pattern; "
                    "ignored",
                    line_no);
        continue;
      }

      size_t plen = (size_t)(p1 - value);
      if (plen >= PATH_MAX) plen = PATH_MAX - 1;
      memcpy(dylib_path, value, plen);
      dylib_path[plen] = '\0';

      p2 = strchr(p1 + 1, ':');
      if (p2 == NULL) {
        config_warn("line %d: dylib-override needs path:allow|deny:pattern; "
                    "ignored",
                    line_no);
        continue;
      }

      plen = (size_t)(p2 - (p1 + 1));
      if (plen >= sizeof(policy_str)) plen = sizeof(policy_str) - 1;
      memcpy(policy_str, p1 + 1, plen);
      policy_str[plen] = '\0';

      p3 = p2 + 1;
      strlcpy(pattern, p3, sizeof(pattern));
      if (pattern[0] == '\0') {
        config_warn("line %d: dylib-override with an empty pattern would "
                    "match every app; ignored",
                    line_no);
        continue;
      }

      if (pending_count == pending_capacity) {
        int capacity = pending_capacity == 0 ? 16 : pending_capacity * 2;
        PendingOverride* grown = realloc(pending, (size_t)capacity * sizeof(*pending));
        if (grown == NULL) {
          config_warn("line %d: out of memory; dylib-override ignored", line_no);
          continue;
        }
        pending = grown;
        pending_capacity = capacity;
      }
      strlcpy(pending[pending_count].path, dylib_path, PATH_MAX);
      strlcpy(pending[pending_count].pattern, pattern, 256);
      pending[pending_count].allow = (strcmp(policy_str, "allow") == 0) ? 1 : 0;
      pending[pending_count].line_no = line_no;
      pending_count++;

    } else if ((strcmp(key, "allow") == 0 && g_config.allow_count >= MAX_RULES) ||
               (strcmp(key, "deny") == 0 && g_config.deny_count >= MAX_RULES)) {
      config_warn("line %d: more than %d %s rules; ignored", line_no, MAX_RULES,
                  key);

    } else if (strcmp(key, "allow") == 0 && g_config.allow_count < MAX_RULES) {
      strlcpy(g_config.allow_rules[g_config.allow_count], value, PATH_MAX);
      g_config.allow_count++;

    } else if (strcmp(key, "deny") == 0 && g_config.deny_count < MAX_RULES) {
      strlcpy(g_config.deny_rules[g_config.deny_count], value, PATH_MAX);
      g_config.deny_count++;

    } else if (strcmp(key, "ui_apps") == 0) {
      config_set_bool(&g_config.inject_ui_apps, key, value, line_no);

    } else if (strcmp(key, "skip_helpers") == 0) {
      config_set_bool(&g_config.skip_helpers, key, value, line_no);

    } else if (strcmp(key, "dylib-sha256") == 0) {
      /* dylib-sha256:<path>:<64 hex>. The digest has no colon, so the last one splits. */
      char* sep = strrchr(value, ':');
      unsigned char digest[32];
      if (sep == NULL || sep == value || !tweak_parse_sha256(sep + 1, digest)) {
        g_config.malformed_approvals++;
        continue;
      }
      if (g_config.approval_count >= MAX_APPROVALS) {
        config_warn("line %d: more than %d dylib-sha256 lines; ignored",
                    line_no, MAX_APPROVALS);
        continue;
      }
      *sep = '\0';
      strlcpy(g_config.approvals[g_config.approval_count].path, value, PATH_MAX);
      memcpy(g_config.approvals[g_config.approval_count].digest, digest, 32);
      g_config.approval_count++;

    } else if (strcmp(key, "dylib-approval") == 0) {
      if (strcmp(value, "enforce") == 0) {
        g_config.approval_enforce = 1;
      } else if (strcmp(value, "audit") == 0) {
        g_config.approval_enforce = 0;
      } else {
        /* A typo must not switch the check off: enforce, and say so. */
        g_config.approval_enforce = 1;
        g_config.approval_mode_invalid = 1;
      }

    } else {
      config_warn("line %d: unknown setting '%.40s'; ignored", line_no, key);
    }
  }

  fclose(file);
  config_attach_overrides(pending, pending_count);
  free(pending);
  config_attach_approvals();
}

typedef enum {
  MATCH_INJECT = 1,
  SKIP_HELPER = -1,
  SKIP_DENIED = -2,
  SKIP_NO_GUI = -3,
} MatchResult;

static const char* match_skip_reason(MatchResult result) {
  switch (result) {
    case SKIP_HELPER:
      return "helper";
    case SKIP_DENIED:
      return "denied";
    case SKIP_NO_GUI:
      return "no_gui";
    default:
      return "unknown";
  }
}

static int path_is_ui_app(const char* path) {
  /* Safari and other apps delivered in a cryptex run from the last two, not
   * from /Applications. Their signatures ask for library validation, so they
   * only take a tweak where that is switched off (DisableLibraryValidation);
   * elsewhere they are matched and dyld drops the dylib without a word. */
  static const char* ui_prefixes[] = {
      "/Applications/",
      "/System/Applications/",
      "/System/Library/CoreServices/",
      "/System/Volumes/Preboot/Cryptexes/App/System/Applications/",
      "/System/Cryptexes/App/System/Applications/",
      NULL};
  size_t prefix_len;
  int i;

  for (i = 0; ui_prefixes[i] != NULL; i++) {
    prefix_len = strlen(ui_prefixes[i]);

    if (strncmp(path, ui_prefixes[i], prefix_len) != 0) {
      continue;
    }
    if (strstr(path + prefix_len, ".app/") != NULL) {
      return 1;
    }
  }

  return 0;
}

static int name_is_helper(const char* name) {
  static const char* helper_patterns[] = {" Helper", NULL};
  int i;

  for (i = 0; helper_patterns[i] != NULL; i++) {
    if (strstr(name, helper_patterns[i]) != NULL) {
      return 1;
    }
  }

  return 0;
}

static MatchResult check_match(const char* process_name,
                               const char* process_path) {
  int i;

  if (g_config.skip_helpers && name_is_helper(process_name)) {
    return SKIP_HELPER;
  }

  for (i = 0; i < g_config.deny_count; i++) {
    if (strstr(process_name, g_config.deny_rules[i]) != NULL ||
        strstr(process_path, g_config.deny_rules[i]) != NULL) {
      return SKIP_DENIED;
    }
  }

  for (i = 0; i < g_config.allow_count; i++) {
    if (strstr(process_name, g_config.allow_rules[i]) != NULL ||
        strstr(process_path, g_config.allow_rules[i]) != NULL) {
      return MATCH_INJECT;
    }
  }

  if (g_config.inject_ui_apps && path_is_ui_app(process_path)) {
    return MATCH_INJECT;
  }

  return SKIP_NO_GUI;
}

static mach_vm_address_t g_posix_spawn_addr = 0;
static mach_vm_address_t g_execve_addr = 0;

static mach_vm_address_t strip_pac(void* function_pointer) {
  return (mach_vm_address_t)ptrauth_strip(function_pointer,
                                          ptrauth_key_function_pointer);
}

static int find_intercept_addresses(void) {
  void* posix_spawn_sym;
  void* execve_sym;

  posix_spawn_sym = dlsym(RTLD_DEFAULT, "posix_spawn");
  execve_sym = dlsym(RTLD_DEFAULT, "execve");

  if (posix_spawn_sym == NULL && execve_sym == NULL) {
    LOG("ERROR posix_spawn and execve not found via dlsym");
    return -1;
  }

  if (posix_spawn_sym != NULL) {
    g_posix_spawn_addr = strip_pac(posix_spawn_sym);
    VLOG("addr posix_spawn @0x%llx", (unsigned long long)g_posix_spawn_addr);
  }

  if (execve_sym != NULL) {
    g_execve_addr = strip_pac(execve_sym);
    VLOG("addr execve @0x%llx", (unsigned long long)g_execve_addr);
  }

  return 0;
}

typedef enum {
  APPROVAL_OK = 1,
  APPROVAL_MISSING,
  APPROVAL_MISMATCH,
  APPROVAL_UNSAFE,
  APPROVAL_DEPENDENCY, /* the approved file links a library that isn't a system one */
} ApprovalState;

/* The last hash of each configured dylib, reused while the file's identity and times are unchanged, so a launch
 * doesn't read the whole file again. Indexed like g_config.dylibs. */
static struct {
  int valid;
  dev_t dev;
  ino_t ino;
  off_t size;
  struct timespec mtime;
  struct timespec ctime;
  unsigned char digest[32];
  int links_ok;           /* tweak_links_only_system, for the same file state */
  char links_reason[160]; /* why not: "links a library outside the system: @rpath/x.dylib" */
  ApprovalState logged; /* last state logged in audit mode (0: none yet) */
} g_digest_cache[MAX_DYLIBS];
static pthread_mutex_t g_digest_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned long g_digest_computations; /* for tests */

static int same_file_state(int i, const struct stat* st) {
  return g_digest_cache[i].valid && g_digest_cache[i].dev == st->st_dev &&
         g_digest_cache[i].ino == st->st_ino && g_digest_cache[i].size == st->st_size &&
         g_digest_cache[i].mtime.tv_sec == st->st_mtimespec.tv_sec &&
         g_digest_cache[i].mtime.tv_nsec == st->st_mtimespec.tv_nsec &&
         g_digest_cache[i].ctime.tv_sec == st->st_ctimespec.tv_sec &&
         g_digest_cache[i].ctime.tv_nsec == st->st_ctimespec.tv_nsec;
}

/* Whether g_config.dylibs[i] is the build its dylib-sha256 line approves. The path has to open through root- (or,
 * in tests, owner-) controlled components without symlinks. `actual_hex` gets the file's digest when it was read
 * (65 bytes). */
static ApprovalState dylib_approval(int i, const char** reason, char* actual_hex) {
  static _Thread_local char links_reason[160];
  struct stat st;
  unsigned char digest[32];
  int links_ok = 0;
  int fd;

  actual_hex[0] = '\0';
  fd = tweak_open_trusted(g_config.dylibs[i].path, geteuid(), reason);
  if (fd < 0) return APPROVAL_UNSAFE;
  if (fstat(fd, &st) != 0) {
    *reason = "unreadable";
    close(fd);
    return APPROVAL_UNSAFE;
  }
  pthread_mutex_lock(&g_digest_lock);
  int cached = same_file_state(i, &st);
  if (cached) {
    memcpy(digest, g_digest_cache[i].digest, 32);
    links_ok = g_digest_cache[i].links_ok;
    strlcpy(links_reason, g_digest_cache[i].links_reason, sizeof(links_reason));
  }
  pthread_mutex_unlock(&g_digest_lock);
  if (!cached) {
    char offender[128];
    const char* why = "";

    if (!tweak_hash_fd(fd, &st, digest, reason)) {
      close(fd);
      return APPROVAL_UNSAFE;
    }
    /* The same bytes also say what dyld will load after this file. */
    links_ok = tweak_links_only_system(fd, offender, sizeof(offender), &why);
    if (links_ok) {
      links_reason[0] = '\0';
    } else if (offender[0] != '\0') {
      snprintf(links_reason, sizeof(links_reason), "%s: %s", why, offender);
    } else {
      snprintf(links_reason, sizeof(links_reason), "its libraries can't be read (%s)", why);
    }
    pthread_mutex_lock(&g_digest_lock);
    g_digest_computations++;
    g_digest_cache[i].valid = 1;
    g_digest_cache[i].dev = st.st_dev;
    g_digest_cache[i].ino = st.st_ino;
    g_digest_cache[i].size = st.st_size;
    g_digest_cache[i].mtime = st.st_mtimespec;
    g_digest_cache[i].ctime = st.st_ctimespec;
    memcpy(g_digest_cache[i].digest, digest, 32);
    g_digest_cache[i].links_ok = links_ok;
    strlcpy(g_digest_cache[i].links_reason, links_reason, sizeof(g_digest_cache[i].links_reason));
    pthread_mutex_unlock(&g_digest_lock);
  }
  close(fd);
  for (int b = 0; b < 32; b++) snprintf(actual_hex + b * 2, 3, "%02x", digest[b]);
  if (!g_config.dylibs[i].has_approval) {
    *reason = "no dylib-sha256 line";
    return APPROVAL_MISSING;
  }
  if (memcmp(digest, g_config.dylibs[i].approved_sha256, 32) != 0) {
    *reason = "the file isn't the approved build";
    return APPROVAL_MISMATCH;
  }
  /* The approval is for this file only. What it links must be the system's,
   * or the approved bytes would bring unapproved ones with them. */
  if (!links_ok) {
    *reason = links_reason;
    return APPROVAL_DEPENDENCY;
  }
  *reason = "ok";
  return APPROVAL_OK;
}

/* Audit mode logs a dylib's approval problem when it first appears or changes, not at every launch. */
static int approval_state_changed(int i, ApprovalState state) {
  pthread_mutex_lock(&g_digest_lock);
  int changed = g_digest_cache[i].logged != state;
  g_digest_cache[i].logged = state;
  pthread_mutex_unlock(&g_digest_lock);
  return changed;
}

#define INFO_PLIST_MAX (1024 * 1024)

/* CFBundleIdentifier from one Info.plist. The file is opened without
 * following a symlink and read with a size limit. */
static int read_info_plist_identifier(const char* plist_path, char* out,
                                      size_t out_size) {
  struct stat st;
  uint8_t* bytes = NULL;
  CFDataRef data = NULL;
  CFPropertyListRef plist = NULL;
  ssize_t got = 0;
  size_t total = 0;
  int found = 0;
  int fd;

  fd = open(plist_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) return 0;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
      st.st_size > INFO_PLIST_MAX) {
    close(fd);
    return 0;
  }
  bytes = malloc((size_t)st.st_size);
  while (bytes != NULL && total < (size_t)st.st_size &&
         (got = read(fd, bytes + total, (size_t)st.st_size - total)) > 0) {
    total += (size_t)got;
  }
  close(fd);
  if (bytes == NULL || total != (size_t)st.st_size) {
    free(bytes);
    return 0;
  }

  data = CFDataCreateWithBytesNoCopy(kCFAllocatorDefault, bytes,
                                     (CFIndex)total, kCFAllocatorNull);
  if (data != NULL) {
    plist = CFPropertyListCreateWithData(kCFAllocatorDefault, data,
                                         kCFPropertyListImmutable, NULL, NULL);
  }
  if (plist != NULL && CFGetTypeID(plist) == CFDictionaryGetTypeID()) {
    CFTypeRef value =
        CFDictionaryGetValue((CFDictionaryRef)plist, CFSTR("CFBundleIdentifier"));
    if (value != NULL && CFGetTypeID(value) == CFStringGetTypeID() &&
        CFStringGetCString((CFStringRef)value, out, (CFIndex)out_size,
                           kCFStringEncodingASCII) &&
        out[0] != '\0') {
      found = 1;
    }
  }
  if (plist != NULL) CFRelease(plist);
  if (data != NULL) CFRelease(data);
  free(bytes);
  if (!found && out_size > 0) out[0] = '\0';
  return found;
}

/* The bundle identifier of the app an executable belongs to: the innermost
 * ".app" directory in its resolved path. Returns 1 with the identifier, 0
 * when the path is not inside an app bundle, and -1 (identifier empty) when
 * it is but no identifier could be read. */
static int bundle_identifier_for_executable(const char* executable_path,
                                            char* out, size_t out_size) {
  char resolved[PATH_MAX];
  char plist_path[PATH_MAX];
  const char* path = executable_path;
  const char* scan;
  const char* last = NULL;
  size_t bundle_len;

  if (out_size > 0) out[0] = '\0';
  if (realpath(executable_path, resolved) != NULL) path = resolved;

  for (scan = path; (scan = strstr(scan, ".app/")) != NULL; scan += 5) {
    last = scan;
  }
  if (last == NULL) return 0;
  bundle_len = (size_t)(last - path) + 4;

  if (snprintf(plist_path, sizeof(plist_path), "%.*s/Contents/Info.plist",
               (int)bundle_len, path) < (int)sizeof(plist_path) &&
      read_info_plist_identifier(plist_path, out, out_size)) {
    return 1;
  }
  if (snprintf(plist_path, sizeof(plist_path), "%.*s/Info.plist",
               (int)bundle_len, path) < (int)sizeof(plist_path) &&
      read_info_plist_identifier(plist_path, out, out_size)) {
    return 1;
  }
  return -1;
}

/* A dylib's policy for one subject: the first override whose pattern is in
 * it wins, else the dylib's default. */
static int dylib_policy_for(int i, const char* subject, int ignore_case,
                            const char** reason) {
  int j;

  for (j = 0; j < g_config.dylibs[i].override_count; j++) {
    const char* pattern = g_config.dylibs[i].overrides[j].pattern;
    if ((ignore_case ? strcasestr(subject, pattern) : strstr(subject, pattern)) !=
        NULL) {
      *reason = g_config.dylibs[i].overrides[j].allow ? "override allow"
                                                      : "override deny";
      return g_config.dylibs[i].overrides[j].allow;
    }
  }
  *reason = g_config.dylibs[i].default_allow ? "default allow" : "default deny";
  return g_config.dylibs[i].default_allow;
}

/* `bundle_id` is the launchd label, which whoever submits the job chooses.
 * `verified` is "application.<bundle identifier>." built from the launched
 * app's own Info.plist, or NULL when the program is not in an app bundle. A
 * dylib is injected only if its policy says so for both, so a made-up label
 * can neither pull a dylib into an app it isn't meant for nor dodge a deny. */
static void copy_printable(char* out, size_t out_size, const char* in,
                           size_t in_len, int ascii_only);

static const char* build_dyld_for_bundle(const char* bundle_id,
                                         const char* verified, char* out_buf,
                                         size_t out_size) {
  int i;
  int first;

  strlcpy(out_buf, "DYLD_INSERT_LIBRARIES=", out_size);
  first = 1;

  for (i = 0; i < g_config.dylib_count; i++) {
    const char* reason = "";
    int should_inject = dylib_policy_for(i, bundle_id, 0, &reason);

    if (should_inject && verified != NULL) {
      const char* verified_reason = "";
      if (!dylib_policy_for(i, verified, 1, &verified_reason)) {
        /* The identifier is whatever the app's Info.plist holds. */
        char verified_log[256];
        copy_printable(verified_log, sizeof(verified_log), verified,
                       strlen(verified), 1);
        LOG("SKIP dylib[%d] %s: the label %s says inject, the app's own "
            "identifier (%s) says %s",
            i, g_config.dylibs[i].path, bundle_id, verified_log,
            verified_reason);
        should_inject = 0;
        reason = "label and app identifier disagree";
      }
    }

    VLOG("policy dylib[%d] %s: %s %s", i, g_config.dylibs[i].path, reason,
         should_inject ? "INJECT" : "skip");

    if (!should_inject) {
      continue;
    }

    if (access(g_config.dylibs[i].path, F_OK) != 0) {
      LOG("SKIP dylib[%d] %s: file not found (remove from config to suppress)",
          i, g_config.dylibs[i].path);
      continue;
    }

    {
      const char* why = "";
      char actual[65];
      ApprovalState state = dylib_approval(i, &why, actual);
      if (state != APPROVAL_OK) {
        if (g_config.approval_enforce) {
          LOG("SKIP dylib[%d] %s: not approved: %s%s%.16s", i, g_config.dylibs[i].path, why,
              actual[0] ? "; file sha256 " : "", actual);
          continue;
        }
        if (approval_state_changed(i, state)) {
          LOG("AUDIT dylib[%d] %s: not approved: %s%s%.16s; injected (dylib-approval:audit)", i,
              g_config.dylibs[i].path, why, actual[0] ? "; file sha256 " : "", actual);
        }
      } else if (approval_state_changed(i, state)) {
        VLOG("dylib[%d] %s: approved (sha256 %.16s)", i, g_config.dylibs[i].path, actual);
      }
    }

    /* Never hand dyld part of a path. */
    size_t used = strlen(out_buf);
    size_t needed = strlen(g_config.dylibs[i].path) + (!first ? 1 : 0);
    if (needed >= out_size - used) {
      LOG("SKIP dylib[%d] %s: injection value full", i,
          g_config.dylibs[i].path);
      continue;
    }

    if (!first) {
      strlcat(out_buf, ":", out_size);
    }
    strlcat(out_buf, g_config.dylibs[i].path, out_size);
    first = 0;
  }

  return first ? NULL : out_buf;
}

static int dylib_count_in_value(const char* dyld_value) {
  const char* p;
  int count;

  p = strchr(dyld_value, '=');
  if (p == NULL || *(p + 1) == '\0') {
    return 0;
  }

  count = 1;
  p++;
  while (*p) {
    if (*p == ':') count++;
    p++;
  }
  return count;
}

/* Reads a NUL-terminated string from the target into local_buffer. It reads at
 * most to the next 4 KiB boundary at a time (every page boundary is one), so a
 * short string that ends just before an unmapped page still reads. Returns the
 * length read (local_buffer is always terminated; a string longer than
 * buffer_size - 1 is cut there), or -1 if a page before the string's end, or
 * the buffer's end, couldn't be read. */
static ssize_t read_remote_string(task_t task, mach_vm_address_t remote_address,
                                  char* local_buffer, size_t buffer_size) {
  size_t got;

  if (local_buffer == NULL || buffer_size == 0) {
    return -1;
  }
  memset(local_buffer, 0, buffer_size);
  if (remote_address == 0) {
    return -1;
  }

  got = 0;
  while (got < buffer_size - 1) {
    mach_vm_address_t address = remote_address + got;
    size_t to_boundary = 4096 - (size_t)(address & 4095);
    size_t want = buffer_size - 1 - got;
    mach_vm_size_t bytes_read = 0;
    kern_return_t kr;

    if (want > to_boundary) {
      want = to_boundary;
    }
    kr = mach_vm_read_overwrite(task, address, want,
                                (mach_vm_address_t)(local_buffer + got),
                                &bytes_read);
    if (kr != KERN_SUCCESS || bytes_read != want) {
      memset(local_buffer, 0, buffer_size);
      return -1;
    }
    if (memchr(local_buffer + got, '\0', want) != NULL) {
      return (ssize_t)strlen(local_buffer);
    }
    got += want;
  }

  local_buffer[buffer_size - 1] = '\0';
  return (ssize_t)(buffer_size - 1);
}

/* Returns 0 and the value, or -1 if the target's memory couldn't be read. A
 * failed read is not the same as a NULL entry. */
static int read_remote_u64(task_t task, mach_vm_address_t remote_address,
                           uint64_t* value) {
  mach_vm_size_t bytes_read;
  kern_return_t kr;

  *value = 0;
  bytes_read = 0;

  kr = mach_vm_read_overwrite(task, remote_address, sizeof(*value),
                              (mach_vm_address_t)value, &bytes_read);

  if (kr != KERN_SUCCESS || bytes_read != sizeof(*value)) {
    *value = 0;
    return -1;
  }

  return 0;
}

static size_t envp_pointer_count(int existing_count, int has_dyld,
                                 size_t capacity) {
  if (existing_count < 0) return 0;
  size_t required = (size_t)existing_count + (has_dyld ? 0 : 1) + 1;
  return required <= capacity ? required : 0;
}

#define DYLD_PREFIX "DYLD_INSERT_LIBRARIES="
#define DYLD_EXISTING_MAX 8192

/* Whether `path` (path_len bytes) is one of the ':'-separated entries of
 * `list`. */
static int dyld_list_has(const char* list, const char* path, size_t path_len) {
  const char* at = list;

  while (*at != '\0') {
    const char* end = strchr(at, ':');
    size_t len = end != NULL ? (size_t)(end - at) : strlen(at);
    if (len == path_len && memcmp(at, path, len) == 0) return 1;
    if (end == NULL) break;
    at = end + 1;
  }
  return 0;
}

/* Both arguments are whole "DYLD_INSERT_LIBRARIES=..." strings. Writes the
 * launch's own value followed by each of ours it doesn't already list, so a
 * job that inserts libraries of its own keeps them. Returns 0 if the result
 * doesn't fit. */
static int merge_dyld_values(const char* ours, const char* existing, char* out,
                             size_t out_size) {
  size_t prefix_len = strlen(DYLD_PREFIX);
  const char* at = ours + prefix_len;

  if (strlcpy(out, existing, out_size) >= out_size) return 0;
  while (*at != '\0') {
    const char* end = strchr(at, ':');
    size_t len = end != NULL ? (size_t)(end - at) : strlen(at);
    if (len > 0 && !dyld_list_has(out + prefix_len, at, len)) {
      size_t used = strlen(out);
      int needs_colon = out[prefix_len] != '\0';
      if (used + (size_t)needs_colon + len >= out_size) return 0;
      if (needs_colon) out[used++] = ':';
      memcpy(out + used, at, len);
      out[used + len] = '\0';
    }
    if (end == NULL) break;
    at = end + 1;
  }
  return 1;
}

static mach_vm_address_t make_envp_with_dyld(
    task_t task, mach_vm_address_t original_envp_address,
    const char* dyld_value) {
  mach_vm_address_t existing_ptrs[512];
  int existing_count;
  int dyld_entry_index;

  /* 511 existing entries, one new DYLD entry, and the NULL terminator. */
  mach_vm_address_t new_ptr_array[513];
  int new_count;

  size_t dyld_string_len;
  size_t ptr_array_bytes;
  size_t total_allocation;
  mach_vm_address_t allocation_base;
  mach_vm_address_t string_address;

  kern_return_t kr;
  char preview[64];
  int i;

  if (original_envp_address == 0) {
    LOG("ERROR envp pointer (x5) is NULL");
    return 0;
  }

  existing_count = 0;
  dyld_entry_index = -1;

  for (i = 0; i < 511; i++) {
    mach_vm_address_t probe_address;
    mach_vm_address_t entry_value;

    probe_address = original_envp_address + (mach_vm_address_t)(i * 8);
    if (read_remote_u64(task, probe_address, &entry_value) != 0) {
      LOG("SKIP envp: entry %d unreadable", i);
      return 0;
    }

    if (entry_value == 0) {
      break;
    }

    existing_ptrs[existing_count] = entry_value;

    /* Unreadable, we can't tell whether it's an existing DYLD entry. */
    if (read_remote_string(task, entry_value, preview, sizeof(preview)) < 0) {
      LOG("SKIP envp: string %d unreadable", i);
      return 0;
    }
    if (strncmp(preview, "DYLD_INSERT_LIBRARIES=", 22) == 0) {
      dyld_entry_index = existing_count;
    }

    existing_count++;
  }

  /* Do not silently drop the remainder of an unusually large environment. */
  if (i == 511) {
    uint64_t next;
    if (read_remote_u64(task, original_envp_address + (mach_vm_address_t)(i * 8),
                        &next) != 0 ||
        next != 0) {
      LOG("SKIP envp: too many entries");
      return 0;
    }
  }

  /* The launch already inserts libraries: keep them, add ours. */
  if (dyld_entry_index >= 0) {
    static _Thread_local char existing[DYLD_EXISTING_MAX];
    static _Thread_local char merged[DYLD_EXISTING_MAX + 4096];
    ssize_t existing_len = read_remote_string(
        task, existing_ptrs[dyld_entry_index], existing, sizeof(existing));

    if (existing_len < 0) {
      LOG("SKIP envp: existing DYLD_INSERT_LIBRARIES unreadable");
      return 0;
    }
    if ((size_t)existing_len >= sizeof(existing) - 1 ||
        !merge_dyld_values(dyld_value, existing, merged, sizeof(merged))) {
      LOG("SKIP envp: existing DYLD_INSERT_LIBRARIES too long to add to");
      return 0;
    }
    dyld_value = merged;
  }

  dyld_string_len = strlen(dyld_value) + 1;
  size_t pointer_count = envp_pointer_count(
      existing_count, dyld_entry_index >= 0,
      sizeof(new_ptr_array) / sizeof(new_ptr_array[0]));
  if (pointer_count == 0) {
    LOG("SKIP envp: pointer array capacity exceeded");
    return 0;
  }
  ptr_array_bytes = pointer_count * sizeof(new_ptr_array[0]);
  total_allocation = ptr_array_bytes + dyld_string_len + 16;

  allocation_base = 0;
  kr = mach_vm_allocate(task, &allocation_base, total_allocation,
                        VM_FLAGS_ANYWHERE);
  if (kr != KERN_SUCCESS) {
    LOG("ERROR mach_vm_allocate envp: %s", mach_error_string(kr));
    return 0;
  }

  string_address = allocation_base + ptr_array_bytes;

  kr = mach_vm_write(task, string_address, (vm_offset_t)dyld_value,
                     (mach_msg_type_number_t)dyld_string_len);
  if (kr != KERN_SUCCESS) {
    LOG("ERROR mach_vm_write DYLD string: %s", mach_error_string(kr));
    mach_vm_deallocate(task, allocation_base, total_allocation);
    return 0;
  }

  new_count = 0;

  for (i = 0; i < existing_count; i++) {
    if (i == dyld_entry_index) {
      new_ptr_array[new_count] = string_address;
    } else {
      new_ptr_array[new_count] = existing_ptrs[i];
    }
    new_count++;
  }

  if (dyld_entry_index < 0) {
    new_ptr_array[new_count] = string_address;
    new_count++;
  }

  new_ptr_array[new_count] = 0;

  kr = mach_vm_write(task, allocation_base, (vm_offset_t)new_ptr_array,
                     (mach_msg_type_number_t)((new_count + 1) * 8));
  if (kr != KERN_SUCCESS) {
    LOG("ERROR mach_vm_write envp pointer array: %s", mach_error_string(kr));
    mach_vm_deallocate(task, allocation_base, total_allocation);
    return 0;
  }

  VLOG("envp %d entries, new array @0x%llx (DYLD at index %d)", new_count,
       (unsigned long long)allocation_base, new_count - 1);

  return allocation_base;
}

static int set_hw_bps(task_t task, int enable) {
  thread_act_array_t thread_list;
  mach_msg_type_number_t thread_count;
  arm_debug_state64_t debug_state;
  mach_msg_type_number_t debug_count;
  kern_return_t kr;
  mach_msg_type_number_t i;

  kr = task_threads(task, &thread_list, &thread_count);
  if (kr != KERN_SUCCESS) {
    return -1;
  }

  for (i = 0; i < thread_count; i++) {
    debug_count = ARM_DEBUG_STATE64_COUNT;
    kr = thread_get_state(thread_list[i], ARM_DEBUG_STATE64,
                          (thread_state_t)&debug_state, &debug_count);
    if (kr != KERN_SUCCESS) {
      mach_port_deallocate(mach_task_self(), thread_list[i]);
      continue;
    }

    if (enable) {
      if (g_posix_spawn_addr != 0) {
        debug_state.__bvr[0] = g_posix_spawn_addr;
        debug_state.__bcr[0] = HW_BP_BCR_ENABLE;
      }
      if (g_execve_addr != 0) {
        debug_state.__bvr[1] = g_execve_addr;
        debug_state.__bcr[1] = HW_BP_BCR_ENABLE;
      }
    } else {
      debug_state.__bvr[0] = 0;
      debug_state.__bcr[0] = 0;
      debug_state.__bvr[1] = 0;
      debug_state.__bcr[1] = 0;
    }

    thread_set_state(thread_list[i], ARM_DEBUG_STATE64,
                     (thread_state_t)&debug_state, debug_count);

    mach_port_deallocate(mach_task_self(), thread_list[i]);
  }

  vm_deallocate(mach_task_self(), (vm_address_t)thread_list,
                thread_count * sizeof(thread_act_t));
  return 0;
}

#pragma pack(4)
typedef struct {
  mach_msg_header_t header;
  mach_msg_body_t body;
  mach_msg_port_descriptor_t thread_port;
  mach_msg_port_descriptor_t task_port;
  NDR_record_t ndr;
  exception_type_t exception_type;
  mach_msg_type_number_t code_count;
  mach_exception_data_type_t codes[2];
  uint8_t padding[128];
} ExceptionRequest;

typedef struct {
  mach_msg_header_t header;
  NDR_record_t ndr;
  kern_return_t return_code;
} ExceptionReply;
#pragma pack()

static void send_exception_reply(mach_msg_header_t* request,
                                 kern_return_t return_code) {
  ExceptionReply reply;

  memset(&reply, 0, sizeof(reply));

  reply.header.msgh_bits = request->msgh_bits & MACH_MSGH_BITS_REMOTE_MASK;
  reply.header.msgh_size = sizeof(reply);
  reply.header.msgh_remote_port = request->msgh_remote_port;
  reply.header.msgh_local_port = MACH_PORT_NULL;
  reply.header.msgh_id = request->msgh_id + 100;
  reply.ndr = NDR_record;
  reply.return_code = return_code;

  mach_msg(&reply.header, MACH_SEND_MSG, sizeof(reply), 0, MACH_PORT_NULL,
           MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
}

static kern_return_t receive_exception(mach_port_t port, int timeout_ms,
                                       ExceptionRequest* out_request) {
  memset(out_request, 0, sizeof(*out_request));
  out_request->header.msgh_local_port = port;
  out_request->header.msgh_size = sizeof(*out_request);

  return mach_msg(&out_request->header,
                  MACH_RCV_MSG | MACH_RCV_TIMEOUT |
                      MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0) |
                      MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
                  0, sizeof(*out_request), port,
                  (mach_msg_timeout_t)timeout_ms, MACH_PORT_NULL);
}

/* Launch handlers that are running, and whether the daemon is shutting down.
 * A thread stopped at our breakpoint needs its answer before the daemon goes,
 * or the launch dies with the exception port. */
static atomic_int g_active_handlers;
static atomic_int g_stopping;

#define WAIT_TASK_GONE 1
#define WAIT_STOPPING 2

/* A task's port turns into a dead name when the task ends. */
static int task_is_gone(task_t task) {
  mach_port_type_t type = 0;

  return mach_port_type(mach_task_self(), task, &type) != KERN_SUCCESS ||
         (type & MACH_PORT_TYPE_DEAD_NAME) != 0;
}

/* Waits up to max_ms for a message, in slices, and gives up early if the
 * task has ended or the daemon is stopping. Returns what mach_msg returned;
 * with MACH_RCV_TIMED_OUT, *gone says why it ended early (WAIT_TASK_GONE,
 * WAIT_STOPPING) or is 0 for the full time. */
static kern_return_t wait_for_exception(mach_port_t port, task_t task,
                                        int max_ms, ExceptionRequest* request,
                                        int* gone) {
  int waited = 0;

  *gone = 0;
  for (;;) {
    int slice = max_ms - waited;
    kern_return_t kr;

    if (slice > BP_WAIT_SLICE_MS) slice = BP_WAIT_SLICE_MS;
    kr = receive_exception(port, slice, request);
    if (kr != MACH_RCV_TIMED_OUT) return kr;
    waited += slice;
    if (waited >= max_ms) return kr;
    if (task_is_gone(task)) {
      *gone = WAIT_TASK_GONE;
      return kr;
    }
    if (atomic_load(&g_stopping)) {
      *gone = WAIT_STOPPING;
      return kr;
    }
  }
}

#define MACH_EXCEPTION_RAISE_ID 2405

/* The target can read its own exception port (task_get_exception_ports) and
 * send anything to it, so a received message is only used if it is a
 * mach_exception_raise that the kernel sent: the right shape, and a sender
 * audit token with pid 0, which no user process has. Anything else must be
 * dropped with mach_msg_destroy and none of its fields used. */
static int exception_request_valid(const ExceptionRequest* request) {
  const mach_msg_header_t* header = &request->header;
  const mach_msg_audit_trailer_t* trailer;
  size_t fixed_size = offsetof(ExceptionRequest, codes);

  if ((header->msgh_bits & MACH_MSGH_BITS_COMPLEX) == 0 ||
      header->msgh_id != MACH_EXCEPTION_RAISE_ID ||
      header->msgh_size < fixed_size) {
    return 0;
  }
  if (request->body.msgh_descriptor_count != 2 ||
      request->thread_port.type != MACH_MSG_PORT_DESCRIPTOR ||
      request->task_port.type != MACH_MSG_PORT_DESCRIPTOR ||
      request->thread_port.disposition != MACH_MSG_TYPE_PORT_SEND ||
      request->task_port.disposition != MACH_MSG_TYPE_PORT_SEND) {
    return 0;
  }
  if (request->code_count > 2 ||
      header->msgh_size !=
          fixed_size + request->code_count * sizeof(request->codes[0])) {
    return 0;
  }

  trailer = (const mach_msg_audit_trailer_t*)((const uint8_t*)request +
                                              round_msg(header->msgh_size));
  if ((const uint8_t*)trailer + sizeof(*trailer) >
          (const uint8_t*)request + sizeof(*request) ||
      trailer->msgh_trailer_size < sizeof(*trailer)) {
    return 0;
  }
  return audit_token_to_pid(trailer->msgh_audit) == 0;
}

/* Copies text that came from outside (a launchd label, a path read from the
 * target) for the log, so it can't start a new line. With ascii_only, bytes
 * above 0x7E become '?' too. */
static void copy_printable(char* out, size_t out_size, const char* in,
                           size_t in_len, int ascii_only) {
  size_t i;

  if (out_size == 0) return;
  for (i = 0; in != NULL && i < in_len && i < out_size - 1 && in[i] != '\0';
       i++) {
    unsigned char c = (unsigned char)in[i];
    out[i] = (c < 0x20 || c == 0x7F || (ascii_only && c > 0x7E)) ? '?'
                                                                 : (char)c;
  }
  out[i] = '\0';
}

/* How long a launch may be held at its breakpoint while the daemon decides.
 * Kept under STOP_WAIT_MS, so a daemon that is asked to stop still answers
 * every launch it holds. */
#define DECISION_BUDGET_MS 2000

/* Runs work(payload) on a thread of its own and waits for it at most
 * budget_ms. Returns 1 when it finished in time: the caller then owns the
 * payload. Returns 0 when it didn't: the work goes on, nobody waits for it,
 * and destroy(payload) runs when it ends, so the caller must not touch the
 * payload again. If no thread could be made the work runs here, without a
 * limit, and 1 is returned. */
typedef struct {
  pthread_mutex_t lock;
  pthread_cond_t finished;
  int done;
  int abandoned;
  void (*work)(void*);
  void (*destroy)(void*);
  void* payload;
} BudgetJob;

static void* budget_job_thread(void* raw) {
  BudgetJob* job = raw;
  int abandoned;

  job->work(job->payload);
  pthread_mutex_lock(&job->lock);
  job->done = 1;
  abandoned = job->abandoned;
  pthread_cond_signal(&job->finished);
  pthread_mutex_unlock(&job->lock);
  if (abandoned) {
    job->destroy(job->payload);
    pthread_mutex_destroy(&job->lock);
    pthread_cond_destroy(&job->finished);
    free(job);
  }
  return NULL;
}

static int run_with_budget(void (*work)(void*), void (*destroy)(void*),
                           void* payload, int budget_ms) {
  BudgetJob* job = calloc(1, sizeof(*job));
  pthread_attr_t attr;
  pthread_t thread;
  struct timespec wait;
  int in_time;

  if (job == NULL) {
    work(payload);
    return 1;
  }
  pthread_mutex_init(&job->lock, NULL);
  pthread_cond_init(&job->finished, NULL);
  job->work = work;
  job->destroy = destroy;
  job->payload = payload;

  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  if (pthread_create(&thread, &attr, budget_job_thread, job) != 0) {
    pthread_attr_destroy(&attr);
    pthread_mutex_destroy(&job->lock);
    pthread_cond_destroy(&job->finished);
    free(job);
    work(payload);
    return 1;
  }
  pthread_attr_destroy(&attr);

  wait.tv_sec = budget_ms / 1000;
  wait.tv_nsec = (long)(budget_ms % 1000) * 1000000L;
  pthread_mutex_lock(&job->lock);
  while (!job->done) {
    /* one wait for the whole budget; a wake-up without the work being done
     * ends it early, which only makes the launch go ahead sooner */
    if (pthread_cond_timedwait_relative_np(&job->finished, &job->lock,
                                           &wait) != 0) {
      break;
    }
  }
  in_time = job->done;
  if (!in_time) job->abandoned = 1;
  pthread_mutex_unlock(&job->lock);

  if (in_time) {
    pthread_mutex_destroy(&job->lock);
    pthread_cond_destroy(&job->finished);
    free(job);
  }
  return in_time;
}

/* What one launch needs decided. The handler fills the first two fields from
 * the target; decide_launch fills the rest from the config and from files. It
 * never touches the target, so it can be left to finish alone. */
typedef struct {
  char app_path[PATH_MAX];
  char service_name[256];
  MatchResult match;
  char dyld_value[4096];
} LaunchDecision;

static void decide_launch(void* raw) {
  LaunchDecision* decision = raw;
  const char* app_name = strrchr(decision->app_path, '/');
  char identifier[200];
  char verified[256];
  int in_bundle;

  app_name = app_name != NULL ? app_name + 1 : decision->app_path;
  decision->dyld_value[0] = '\0';
  decision->match = check_match(app_name, decision->app_path);
  if (decision->match != MATCH_INJECT) return;

  in_bundle = bundle_identifier_for_executable(decision->app_path, identifier,
                                               sizeof(identifier));
  if (in_bundle != 0) {
    /* In a bundle without a readable identifier: no allow override can
     * match, deny overrides and defaults still apply. */
    snprintf(verified, sizeof(verified), "application.%s.", identifier);
  }
  build_dyld_for_bundle(decision->service_name,
                        in_bundle != 0 ? verified : NULL, decision->dyld_value,
                        sizeof(decision->dyld_value));
}

static int handle_posix_spawn_bp(task_t task, pid_t xpcproxy_pid,
                                 const char* service_name,
                                 thread_act_t exc_thread,
                                 arm_thread_state64_t* thread_state,
                                 mach_msg_type_number_t state_count) {
  LaunchDecision* decision;
  char app_log[NAME_MAX + 1];
  const char* app_name;
  mach_vm_address_t new_envp_address;
  kern_return_t kr;
  int result = 0;

  decision = calloc(1, sizeof(*decision));
  if (decision == NULL) {
    LOG("%s SKIP (out of memory)", service_name);
    return -1;
  }

  /* x1 contains the path of the binary xpcproxy is about to spawn */
  if (read_remote_string(task, thread_state->__x[1], decision->app_path,
                         sizeof(decision->app_path)) <= 0) {
    LOG("%s SKIP (spawn path unreadable)", service_name);
    free(decision);
    return 0;
  }
  strlcpy(decision->service_name, service_name,
          sizeof(decision->service_name));

  app_name = strrchr(decision->app_path, '/');
  app_name = app_name != NULL ? app_name + 1 : decision->app_path;
  copy_printable(app_log, sizeof(app_log), app_name, strlen(app_name), 0);
  VLOG("caught pid=%d posix_spawn(%s)", (int)xpcproxy_pid, app_log);

  /* The thread is held from here on. Everything that reads files happens in
   * decide_launch, within the budget; past it the launch goes ahead as it
   * was, and the work finishes alone (which fills the digest cache). */
  if (!run_with_budget(decide_launch, free, decision, DECISION_BUDGET_MS)) {
    LOG("%s SKIP (decision took too long)", service_name);
    return 0;
  }

  if (decision->match != MATCH_INJECT) {
    LOG("%s SKIP (%s)", service_name, match_skip_reason(decision->match));
    goto out;
  }

  VLOG("match pid=%d %s", (int)xpcproxy_pid, app_log);

  if (decision->dyld_value[strlen("DYLD_INSERT_LIBRARIES=")] == '\0') {
    LOG("%s SKIP (no dylibs allowed for this bundle)", service_name);
    goto out;
  }

  /* x5 points to xpcproxy envp array */
  if (thread_state->__x[5] == 0) {
    LOG("%s SKIP (envp is NULL)", service_name);
    result = -1;
    goto out;
  }

  new_envp_address = make_envp_with_dyld(
      task, (mach_vm_address_t)thread_state->__x[5], decision->dyld_value);

  if (new_envp_address == 0) {
    LOG("%s SKIP (make_envp_with_dyld failed)", service_name);
    result = -1;
    goto out;
  }

  thread_state->__x[5] = (uint64_t)new_envp_address;

  kr = thread_set_state(exc_thread, ARM_THREAD_STATE64,
                        (thread_state_t)thread_state, state_count);
  if (kr != KERN_SUCCESS) {
    LOG("%s SKIP (thread_set_state: %s)", service_name, mach_error_string(kr));
    result = -1;
    goto out;
  }

  LOG("%s(%s) MATCH (%d dylib(s) injected)", service_name, app_log,
      dylib_count_in_value(decision->dyld_value));
  result = 1;

out:
  free(decision);
  return result;
}

typedef struct {
  pid_t pid;
  task_t task;
  mach_port_t exception_port;
  char service_name[256];
} XpcHandlerArgs;

/* A receive right with one send right under the same name, which
 * task_set_exception_ports copies into the target. */
static kern_return_t make_exception_port(mach_port_t* port) {
  kern_return_t kr;

  *port = MACH_PORT_NULL;
  kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, port);
  if (kr != KERN_SUCCESS) {
    return kr;
  }
  kr = mach_port_insert_right(mach_task_self(), *port, *port,
                              MACH_MSG_TYPE_MAKE_SEND);
  if (kr != KERN_SUCCESS) {
    mach_port_mod_refs(mach_task_self(), *port, MACH_PORT_RIGHT_RECEIVE, -1);
    *port = MACH_PORT_NULL;
  }
  return kr;
}

/* Drops both rights. Dropping only the receive right leaves the send right
 * behind as a dead name, one per intercepted launch. */
static void release_exception_port(mach_port_t port) {
  mach_port_destruct(mach_task_self(), port, -1, 0);
}

static void* xpc_handler_thread(void* raw_args) {
  XpcHandlerArgs* args;
  task_t task;
  pid_t pid;
  mach_port_t exc_port;
  char service_name[256];
  ExceptionRequest exc_request;
  arm_thread_state64_t thread_state;
  mach_msg_type_number_t state_count;
  uint64_t pc_raw;
  kern_return_t kr;
  char app_path[PATH_MAX];
  const char* app_name;
  int gone;

  args = (XpcHandlerArgs*)raw_args;
  task = args->task;
  pid = args->pid;
  exc_port = args->exception_port;

  strlcpy(service_name, args->service_name, sizeof(service_name));
  free(args);

  kr = wait_for_exception(exc_port, task, BP_WAIT_TIMEOUT_MS, &exc_request,
                          &gone);

  if (kr == MACH_RCV_TIMED_OUT) {
    /* Take the breakpoints out, then look once more: a thread that hit one
     * while we were giving up is waiting for an answer, and would die with
     * the port. */
    set_hw_bps(task, 0);
    kr = receive_exception(exc_port, 0, &exc_request);
    if (kr == MACH_RCV_TIMED_OUT) {
      LOG("%s SKIP (%s)", service_name,
          gone == WAIT_TASK_GONE ? "launch ended"
                                 : gone == WAIT_STOPPING ? "daemon stopping"
                                                         : "timeout");
      goto cleanup;
    }
  }

  if (kr != MACH_MSG_SUCCESS) {
    LOG("%s SKIP (mach_msg error: %s)", service_name, mach_error_string(kr));
    goto cleanup;
  }

  if (!exception_request_valid(&exc_request)) {
    LOG("%s SKIP (exception message not from the kernel)", service_name);
    mach_msg_destroy(&exc_request.header);
    goto cleanup;
  }

  if (exc_request.exception_type != EXC_BREAKPOINT) {
    VLOG("ERROR pid=%d unexpected exception type %d", (int)pid,
         (int)exc_request.exception_type);
    send_exception_reply(&exc_request.header, KERN_SUCCESS);
    mach_port_deallocate(mach_task_self(), exc_request.thread_port.name);
    mach_port_deallocate(mach_task_self(), exc_request.task_port.name);
    goto cleanup;
  }

  state_count = ARM_THREAD_STATE64_COUNT;
  kr = thread_get_state(exc_request.thread_port.name, ARM_THREAD_STATE64,
                        (thread_state_t)&thread_state, &state_count);
  if (kr != KERN_SUCCESS) {
    LOG("ERROR thread_get_state: %s", mach_error_string(kr));
    send_exception_reply(&exc_request.header, KERN_SUCCESS);
    mach_port_deallocate(mach_task_self(), exc_request.thread_port.name);
    mach_port_deallocate(mach_task_self(), exc_request.task_port.name);
    goto cleanup;
  }

  mach_port_deallocate(mach_task_self(), exc_request.task_port.name);

  pc_raw = (uint64_t)ptrauth_strip((void*)thread_state.__opaque_pc,
                                   ptrauth_key_function_pointer);

  set_hw_bps(task, 0);

  if (pc_raw == g_posix_spawn_addr) {
    handle_posix_spawn_bp(task, pid, service_name, exc_request.thread_port.name,
                          &thread_state, state_count);

  } else if (pc_raw == g_execve_addr) {
    memset(app_path, 0, sizeof(app_path));
    read_remote_string(task, thread_state.__x[0], app_path, sizeof(app_path));
    app_name = strrchr(app_path, '/');
    app_name = (app_name != NULL) ? (app_name + 1) : app_path;
    LOG("%s SKIP (execve path)", service_name);

  } else {
    VLOG("ERROR pid=%d unexpected bp @0x%llx", (int)pid,
         (unsigned long long)pc_raw);
  }

  send_exception_reply(&exc_request.header, KERN_SUCCESS);
  mach_port_deallocate(mach_task_self(), exc_request.thread_port.name);

cleanup:
  set_hw_bps(task, 0);
  mach_port_deallocate(mach_task_self(), task);
  release_exception_port(exc_port);
  return NULL;
}

static void* xpc_handler_entry(void* raw_args) {
  xpc_handler_thread(raw_args);
  atomic_fetch_sub(&g_active_handlers, 1);
  return NULL;
}

static int spawn_xpc_handler(pid_t pid, task_t task, mach_port_t exc_port,
                             const char* service_name, size_t service_len) {
  XpcHandlerArgs* args;
  pthread_t thread;
  pthread_attr_t attr;
  int create_result;

  args = calloc(1, sizeof(*args));
  if (args == NULL) {
    LOG("ERROR calloc XpcHandlerArgs failed");
    return -1;
  }

  args->pid = pid;
  args->task = task;
  args->exception_port = exc_port;

  if (service_name != NULL && service_len > 0) {
    size_t copy_len = service_len < sizeof(args->service_name) - 1
                          ? service_len
                          : sizeof(args->service_name) - 1;
    memcpy(args->service_name, service_name, copy_len);
    args->service_name[copy_len] = '\0';
  }

  size_t si;
  for (si = 0; si < sizeof(args->service_name) - 1 && args->service_name[si];
       si++) {
    unsigned char c = (unsigned char)args->service_name[si];
    if (c < 0x20 || c > 0x7E) {
      args->service_name[si] = '?';
    }
  }

  if (args->service_name[0] == '\0' || args->service_name[0] == '?') {
    strlcpy(args->service_name, "?", sizeof(args->service_name));
  }

  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);

  atomic_fetch_add(&g_active_handlers, 1);
  create_result = pthread_create(&thread, &attr, xpc_handler_entry, args);

  pthread_attr_destroy(&attr);

  if (create_result != 0) {
    atomic_fetch_sub(&g_active_handlers, 1);
    LOG("ERROR pthread_create: %d", create_result);
    free(args);
    return -1;
  }

  return 0;
}

static const char* g_daemon_patterns[] = {
  "mdworker",
  "mds_stores",
  "searchpartyd",
  "symptomsd",
  "symptomsd-diag",
  "corecaptured",
  "revisiond",
  "logd",
  "notifyd",
  "newsyslog",
  "nsurlsessiond",
  "rapportd",
  "cloudd",
  "bird",
  "appleevents",
  "itunescloudd",
  "cloudkeychainproxy",
  "cfprefsd",
  "usernoted",
  "contextstored",
  "knowledgegraphd",
  "coreduetd",
  "trustd",
  "AddressBook.",
  "audio.SandboxHelper",
  "filesystems.netfs",
  "distnoted",
  "BackgroundShortcutRunner",
  "intents-helper",
  "WebKit.GPU",
  "WebKit.Networking",
  "WebKit.WebContent",
  "MTLCompilerService",
  "security.authhost",
  "dock.external.extra",
  "IOUserBluetoothSerialDriver",
  "remotemanagement.",
  "extensionkitservice",
  "mdmclient.daemon",
  "siri.context.service",
  NULL };

/* A name on the list counts only as a whole word of the label: it starts
 * the label or follows a '.', and no lowercase letter follows it. So "bird"
 * matches com.apple.bird but not an app called Thunderbird, and "logd" still
 * matches com.apple.logd_helper. */
static int service_name_is_system_daemon(const char* service_name,
                                         size_t service_len) {
  int i;

  for (i = 0; g_daemon_patterns[i] != NULL; i++) {
    const char* pattern = g_daemon_patterns[i];
    size_t pattern_len = strlen(pattern);
    size_t at;

    for (at = 0; at + pattern_len <= service_len; at++) {
      if (at > 0 && service_name[at - 1] != '.') continue;
      if (memcmp(service_name + at, pattern, pattern_len) != 0) continue;
      if (pattern[pattern_len - 1] == '.' || at + pattern_len == service_len) {
        return 1;
      }
      char next = service_name[at + pattern_len];
      if (next < 'a' || next > 'z') return 1;
    }
  }

  return 0;
}

static const char* g_ui_bundle_patterns[] = {
    "application.",    "com.apple.Finder",
    "com.apple.Dock.", "com.apple.controlcenter",
    "homebrew.",       NULL};

static int bundle_id_wants_injection(const char* bundle_id, size_t bundle_len) {
  int i;

  /* deny first, as in check_match: a label that matches both is refused */
  for (i = 0; i < g_config.deny_count; i++) {
    if (strnstr(bundle_id, g_config.deny_rules[i], bundle_len) != NULL) {
      return 0;
    }
  }

  for (i = 0; i < g_config.allow_count; i++) {
    if (strnstr(bundle_id, g_config.allow_rules[i], bundle_len) != NULL) {
      return 1;
    }
  }

  for (i = 0; g_ui_bundle_patterns[i] != NULL; i++) {
    if (strnstr(bundle_id, g_ui_bundle_patterns[i], bundle_len) != NULL) {
      return 1;
    }
  }

  return 0;
}

/* Checks every configured dylib once before any launch is intercepted, so the
 * first launch after a start doesn't wait for the hashing. Results go to the
 * digest cache; what they mean for a launch is still decided per launch. */
static void warm_digest_cache(void) {
  uint64_t started = mach_absolute_time();
  uint64_t per_ms;
  mach_timebase_info_data_t timebase;
  int i;

  for (i = 0; i < g_config.dylib_count; i++) {
    const char* why = "";
    char actual[65];
    dylib_approval(i, &why, actual);
  }
  mach_timebase_info(&timebase);
  per_ms = timebase.numer != 0 ? 1000000ULL * timebase.denom / timebase.numer : 0;
  LOG("checked %d dylib(s) before the first launch (%llu ms)",
      g_config.dylib_count,
      per_ms != 0 ? (unsigned long long)((mach_absolute_time() - started) / per_ms)
                  : 0ULL);
}

#define XPCPROXY_PATH "/usr/libexec/xpcproxy"
#define DYNJECT_FAULT_AFTER_ARM "/opt/dynject/etc/fault-after-arm"

/* The system kills a client that hasn't answered an exec by the message's
 * deadline, and every exec it was asked about waits until then. So the
 * callback stops setting a launch up when less than this is left, and
 * answers. The launch then runs without tweaks. */
#define AUTH_MARGIN_MS 1000

/* Whether there is still more than `margin` before `deadline`. All three are
 * mach_absolute_time ticks. */
static int auth_time_left(uint64_t deadline, uint64_t now, uint64_t margin) {
  return deadline > now && deadline - now > margin;
}

static uint64_t ms_to_ticks(uint64_t ms) {
  static mach_timebase_info_data_t timebase;

  if (timebase.denom == 0) mach_timebase_info(&timebase);
  if (timebase.numer == 0) return 0;
  return ms * 1000000ULL * timebase.denom / timebase.numer;
}

/* Milliseconds from `now` to `deadline`, 0 when it has passed. */
static uint64_t auth_ms_left(uint64_t deadline, uint64_t now) {
  uint64_t per_ms = ms_to_ticks(1);

  if (deadline <= now || per_ms == 0) return 0;
  return (deadline - now) / per_ms;
}

static int auth_can_go_on(const es_message_t* message) {
  return auth_time_left(message->deadline, mach_absolute_time(),
                        ms_to_ticks(AUTH_MARGIN_MS));
}

/* Asks the system to send this client only execs of xpcproxy, so that a slow
 * or stopped daemon can't hold up every other program start. The client must
 * not be subscribed yet. Returns 1 when that is in place; 0 leaves the client
 * as it was made, receiving every exec, which works as before. */
static int watch_only_xpcproxy(es_client_t* client) {
  /* Inverting keeps the paths the system mutes by default, which would then
   * be the ones selected. Start from an empty set. */
  if (es_unmute_all_target_paths(client) != ES_RETURN_SUCCESS) return 0;
  if (es_mute_path(client, XPCPROXY_PATH, ES_MUTE_PATH_TYPE_TARGET_LITERAL) !=
      ES_RETURN_SUCCESS) {
    return 0;
  }
  if (es_invert_muting(client, ES_MUTE_INVERSION_TYPE_TARGET_PATH) !=
      ES_RETURN_SUCCESS) {
    es_unmute_all_target_paths(client);
    return 0;
  }
  return 1;
}

/* Only Apple's xpcproxy: a path that merely contains "xpcproxy" lets any
 * program have itself intercepted. */
static int exec_target_is_xpcproxy(const char* path, size_t path_len,
                                   int is_platform_binary) {
  return is_platform_binary && path != NULL &&
         path_len == strlen(XPCPROXY_PATH) &&
         memcmp(path, XPCPROXY_PATH, path_len) == 0;
}

static void handle_auth_exec(es_client_t* client, const es_message_t* message) {
  const es_process_t* current_process;
  const es_process_t* target_process;
  char service_log[256];
  pid_t pid;
  uint32_t arg_count;
  es_string_token_t service_token;

  memset(&service_token, 0, sizeof(service_token));
  task_t task;
  mach_port_t exc_port;
  kern_return_t kr;

  current_process = message->process;
  target_process = message->event.exec.target;

  if (current_process == NULL || target_process == NULL) {
    es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
    return;
  }

  /* shutting down: let everything through untouched */
  if (atomic_load(&g_stopping)) {
    es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
    return;
  }

  /* only intercept xpcproxy */
  if (target_process->executable == NULL ||
      !exec_target_is_xpcproxy(target_process->executable->path.data,
                               target_process->executable->path.length,
                               target_process->is_platform_binary)) {
    es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
    return;
  }

  pid = audit_token_to_pid(current_process->audit_token);

  arg_count = es_exec_arg_count(&message->event.exec);
  if (arg_count < 2) {
    es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
    return;
  }

  service_token = es_exec_arg(&message->event.exec, 1);
  copy_printable(service_log, sizeof(service_log), service_token.data,
                 service_token.length, 1);
  VLOG("pid=%d %s evaluating bundleID, %llu ms to answer", (int)pid,
       service_log,
       (unsigned long long)auth_ms_left(message->deadline,
                                        mach_absolute_time()));

  if (service_token.data != NULL && service_token.length > 0) {
    if (service_name_is_system_daemon(service_token.data,
                                      service_token.length)) {
      LOG("%s SKIP (system_daemon)", service_log);
      es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
      return;
    }

    if (!bundle_id_wants_injection(service_token.data, service_token.length)) {
      VLOG("%s SKIP (not UI bundle)", service_log);
      es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
      return;
    }
  } else {
    es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
    return;
  }

  VLOG("xpcproxy pid=%d intercepting", (int)pid);

  if (!auth_can_go_on(message)) {
    LOG("%s SKIP (deadline, %llu ms left)", service_log,
        (unsigned long long)auth_ms_left(message->deadline,
                                         mach_absolute_time()));
    es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
    return;
  }

  task = MACH_PORT_NULL;
  kr = task_for_pid(mach_task_self(), pid, &task);

  if (kr != KERN_SUCCESS) {
    LOG("%s SKIP (task_for_pid: %s)", "xpcproxy", mach_error_string(kr));
    es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
    return;
  }

  exc_port = MACH_PORT_NULL;

  kr = make_exception_port(&exc_port);
  if (kr != KERN_SUCCESS) {
    LOG("ERROR exception port: %s", mach_error_string(kr));
    mach_port_deallocate(mach_task_self(), task);
    es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
    return;
  }

  kr = task_set_exception_ports(task, EXC_MASK_BREAKPOINT, exc_port,
                                EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES,
                                ARM_THREAD_STATE64);
  if (kr != KERN_SUCCESS) {
    LOG("%s SKIP (task_set_exception_ports: %s)", service_log,
        mach_error_string(kr));
    mach_port_deallocate(mach_task_self(), task);
    release_exception_port(exc_port);
    es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
    return;
  }

  /* Arming touches every thread and the handler waits on the result, so
   * this is the last point where giving up leaves nothing behind. */
  if (!auth_can_go_on(message)) {
    LOG("%s SKIP (deadline, %llu ms left)", service_log,
        (unsigned long long)auth_ms_left(message->deadline,
                                         mach_absolute_time()));
    mach_port_deallocate(mach_task_self(), task);
    release_exception_port(exc_port);
    es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
    return;
  }

  if (set_hw_bps(task, 1) != 0) {
    LOG("%s SKIP (set_hw_bps failed)", service_log);
    mach_port_deallocate(mach_task_self(), task);
    release_exception_port(exc_port);
    es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
    return;
  }

  VLOG("hw-bp pid=%d armed in ES callback", (int)pid);

  if (spawn_xpc_handler(pid, task, exc_port, service_token.data,
                        service_token.length) != 0) {
    set_hw_bps(task, 0);
    mach_port_deallocate(mach_task_self(), task);
    release_exception_port(exc_port);
  }

  es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);

#ifdef DYNJECT_FAULT_POINTS
  /* Test builds only (tools/vm/faults): the daemon dies right after it armed
   * a launch and answered, before the breakpoint can be hit. */
  if (access(DYNJECT_FAULT_AFTER_ARM, F_OK) == 0) {
    unlink(DYNJECT_FAULT_AFTER_ARM);
    LOG("FAULT exiting after arming %s", service_log);
    _exit(70);
  }
#endif
}

#define STOP_WAIT_MS 2500

/* SIGTERM and SIGINT: take no new launches, let the handlers that are
 * running answer their threads, then exit. */
static void stop_daemon(es_client_t* client, int signal_number) {
  int waited_ms;

  if (atomic_exchange(&g_stopping, 1)) return;
  es_unsubscribe_all(client);
  for (waited_ms = 0;
       waited_ms < STOP_WAIT_MS && atomic_load(&g_active_handlers) > 0;
       waited_ms += 10) {
    usleep(10 * 1000);
  }
  LOG("stopping on signal %d (%d launch(es) still in flight)", signal_number,
      atomic_load(&g_active_handlers));
  exit(0);
}

static void install_stop_handler(es_client_t* client, int signal_number) {
  dispatch_source_t source;

  signal(signal_number, SIG_IGN);
  source = dispatch_source_create(
      DISPATCH_SOURCE_TYPE_SIGNAL, (uintptr_t)signal_number, 0,
      dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0));
  dispatch_source_set_event_handler(source, ^{
    stop_daemon(client, signal_number);
  });
  dispatch_resume(source);
}

int main(int argc, char* argv[]) {
  const char* config_path;
  es_client_t* es_client;
  es_new_client_result_t client_result;
  es_event_type_t events[1];
  es_return_t subscribe_result;
  int i;

  const char* log_path = NULL;
  int verbose = 0;

  setvbuf(stdout, NULL, _IONBF, 0);

  config_set_defaults();
  config_path = NULL;

  for (i = 1; i < argc; i++) {
    if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
      config_path = argv[++i];

    } else if (strcmp(argv[i], "-l") == 0 && i + 1 < argc) {
      log_path = argv[++i];

    } else if (strcmp(argv[i], "-v") == 0) {
      verbose = 1;

    } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
      fprintf(stderr,
              "usage: dynjectd [-c config] [-l logfile] [-v]\n\n"
              "  -c config    config file\n"
              "  -l logfile   log file (default: stderr)\n"
              "  -v           verbose output\n"
              "\n");
      return 0;
    }
  }

  if (config_path != NULL) {
    config_load(config_path);
  } else {
    config_load("/opt/dynject/etc/dynjectd.conf");
  }

  if (geteuid() != 0) {
    fprintf(stderr, "error: must run as root\n");
    return 1;
  }

  if (g_config.dylib_count == 0) {
    fprintf(stderr, "error: no dylibs configured\n");
    return 1;
  }

  if (find_intercept_addresses() != 0) {
    return 1;
  }

  log_init("dynjectd", log_path, verbose);

  LOG("starting");

  for (i = 0; i < g_config_warning_count && i < MAX_CONFIG_WARNINGS; i++) {
    LOG("config: %s", g_config_warnings[i]);
  }
  if (g_config_warning_count > MAX_CONFIG_WARNINGS) {
    LOG("config: %d more problem(s) not shown",
        g_config_warning_count - MAX_CONFIG_WARNINGS);
  }

  {
    /* The config decides what runs in every app: with approvals enforced it has to be root-controlled. */
    const char* cfg = config_path != NULL ? config_path : "/opt/dynject/etc/dynjectd.conf";
    const char* why = g_config_untrusted_reason;
    if (g_config_trusted) {
      /* the file that was parsed is the one that passed the check */
    } else if (g_config.approval_enforce) {
      LOG("ERROR config %s isn't root-controlled (%s); dylib-approval:enforce refuses to start", cfg, why);
      return 1;
    } else {
      LOG("AUDIT config %s isn't root-controlled (%s)", cfg, why);
    }
  }

  for (i = 0; i < g_config.dylib_count; i++) {
    LOG("dylib[%d] %s (%s, %d override(s))", i, g_config.dylibs[i].path,
        g_config.dylibs[i].default_allow ? "allow-all" : "deny-all",
        g_config.dylibs[i].override_count);
  }
  {
    int approved = 0;
    for (i = 0; i < g_config.dylib_count; i++) approved += g_config.dylibs[i].has_approval;
    int unmatched = config_attach_approvals();
    LOG("approval: %s; %d of %d dylib(s) have a dylib-sha256 line%s", g_config.approval_enforce ? "enforce" : "audit",
        approved, g_config.dylib_count, g_config.approval_mode_invalid ? "; unknown dylib-approval value, enforcing" : "");
    if (g_config.malformed_approvals > 0) LOG("ignored %d malformed dylib-sha256 line(s)", g_config.malformed_approvals);
    if (unmatched > 0) LOG("%d dylib-sha256 line(s) name no configured dylib", unmatched);
  }

  warm_digest_cache();

  es_client = NULL;
  client_result = es_new_client(
      &es_client, ^(es_client_t* client, const es_message_t* message) {
        handle_auth_exec(client, message);
      });

  switch (client_result) {
    case ES_NEW_CLIENT_RESULT_SUCCESS:
      break;

    case ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED:
    case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED:
      fprintf(stderr, "ES not permitted\n");
      return 1;

    case ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED:
      fprintf(stderr, "error: must run as root\n");
      return 1;

    default:
      fprintf(stderr, "error: es_new_client failed: %d\n", (int)client_result);
      return 1;
  }

  if (watch_only_xpcproxy(es_client)) {
    LOG("events: only execs of %s are sent to the daemon", XPCPROXY_PATH);
  } else {
    LOG("events: every exec is sent to the daemon (narrowing them failed)");
  }

  events[0] = ES_EVENT_TYPE_AUTH_EXEC;
  subscribe_result = es_subscribe(es_client, events, 1);

  if (subscribe_result != ES_RETURN_SUCCESS) {
    fprintf(stderr, "error: es_subscribe failed: %d\n", (int)subscribe_result);
    es_delete_client(es_client);
    return 1;
  }

  install_stop_handler(es_client, SIGTERM);
  install_stop_handler(es_client, SIGINT);

  dispatch_main();

  es_unsubscribe_all(es_client);
  es_delete_client(es_client);

  return 0;
}
