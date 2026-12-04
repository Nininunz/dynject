#define main dynjectd_main
#include "../dynjectd.c"
#undef main

#include <assert.h>
#include <ctype.h>

/* dylib-sha256 approvals and dylib-approval:audit|enforce. Run from the repo root (make test): the fixtures go in
 * build/test-approval, whose parents must not be group- or other-writable (tweak_open_trusted checks every one). */

static char g_dir[PATH_MAX], g_conf[PATH_MAX], g_a[PATH_MAX], g_b[PATH_MAX], g_link[PATH_MAX];
static char g_hex_a[65], g_hex_b[65];

static void write_file(const char* path, const char* text) {
  FILE* f = fopen(path, "w");
  assert(f != NULL);
  fputs(text, f);
  fclose(f);
  assert(chmod(path, 0644) == 0);
}

/* Real libraries to approve: the engine also reads what an approved file links. A, B and C link only the system;
 * Dep links A by "@rpath/libA.dylib". Built once into build/test-approval-fixtures. */
static char g_fixtures[PATH_MAX];

static void build_fixtures(void) {
  char command[4 * PATH_MAX];
  assert(realpath("build", g_fixtures) != NULL);
  strlcat(g_fixtures, "/test-approval-fixtures", sizeof(g_fixtures));
  snprintf(command, sizeof(command),
           "rm -rf '%s' && mkdir -p '%s' && cd '%s' && "
           "for n in A B C; do echo \"int fixture_$n(void) { return '$n'; }\" > $n.c && "
           "clang -arch arm64e -dynamiclib -install_name @rpath/lib$n.dylib -o $n.dylib $n.c || exit 1; done && "
           "echo 'int fixture_A(void); int fixture_dep(void) { return fixture_A(); }' > Dep.c && "
           "clang -arch arm64e -dynamiclib -install_name @rpath/libDep.dylib -o Dep.dylib Dep.c A.dylib",
           g_fixtures, g_fixtures, g_fixtures);
  assert(system(command) == 0);
}

/* Puts fixture `name` at `path`, as an install would. */
static void put(const char* path, const char* name) {
  char command[3 * PATH_MAX];
  snprintf(command, sizeof(command), "cp '%s/%s.dylib' '%s' && chmod 644 '%s'", g_fixtures, name, path, path);
  assert(system(command) == 0);
}

static void hex_of(const char* path, char out[65]) {
  unsigned char digest[32];
  struct stat st;
  const char* why;
  int fd = open(path, O_RDONLY);
  assert(fd >= 0 && fstat(fd, &st) == 0 && tweak_hash_fd(fd, &st, digest, &why));
  close(fd);
  for (int i = 0; i < 32; i++) snprintf(out + i * 2, 3, "%02x", digest[i]);
}

/* Loads a config from text, with the digest cache cleared as at daemon start. */
static void load(const char* text) {
  write_file(g_conf, text);
  config_set_defaults();
  memset(g_digest_cache, 0, sizeof(g_digest_cache));
  config_load(g_conf);
}

static const char* value_for(const char* bundle) {
  static char v[4096];
  build_dyld_for_bundle(bundle, NULL, v, sizeof(v));
  return v;
}

static void expect(const char* want_suffix) {
  char want[4096];
  snprintf(want, sizeof(want), "DYLD_INSERT_LIBRARIES=%s", want_suffix);
  const char* got = value_for("com.example.app");
  if (strcmp(got, want) != 0) {
    fprintf(stderr, "want %s\n got %s\n", want, got);
    assert(0);
  }
}

struct job {
  const char* bundle;
  const char* want;
};

static void* run_job(void* arg) {
  struct job* j = arg;
  for (int i = 0; i < 2000; i++) {
    char v[4096];
    build_dyld_for_bundle(j->bundle, NULL, v, sizeof(v));
    assert(strcmp(v, j->want) == 0);
  }
  return NULL;
}

int main(void) {
  char both[2 * PATH_MAX + 2], text[8192];
  log_init("test_daemon_approval", "/dev/null", 0);

  assert(realpath("build", g_dir) != NULL);
  strlcat(g_dir, "/test-approval", sizeof(g_dir));
  char rm[PATH_MAX + 16];
  snprintf(rm, sizeof(rm), "rm -rf '%s'", g_dir);
  assert(system(rm) == 0);
  assert(mkdir(g_dir, 0755) == 0);
  snprintf(g_conf, sizeof(g_conf), "%s/dynjectd.conf", g_dir);
  snprintf(g_a, sizeof(g_a), "%s/libA.dylib", g_dir);
  snprintf(g_b, sizeof(g_b), "%s/libB.dylib", g_dir);
  snprintf(g_link, sizeof(g_link), "%s/libLink.dylib", g_dir);
  build_fixtures();
  put(g_a, "A");
  put(g_b, "B");
  hex_of(g_a, g_hex_a);
  hex_of(g_b, g_hex_b);
  snprintf(both, sizeof(both), "%s:%s", g_a, g_b);

  /* No approval lines and no mode: audit, so everything allowed is injected, as before approvals existed. */
  snprintf(text, sizeof(text), "dylib:%s:allow\ndylib:%s:allow\n", g_a, g_b);
  load(text);
  /* The config was read through the same checked open the dylibs get. */
  assert(g_config_trusted == 1);
  {
    /* Through a symlink the check fails. The file is still read by name, and
     * the daemon knows it wasn't the checked one (enforce then refuses to start). */
    char conf_link[PATH_MAX];
    snprintf(conf_link, sizeof(conf_link), "%s/conf-link", g_dir);
    unlink(conf_link);
    assert(symlink(g_conf, conf_link) == 0);
    config_set_defaults();
    config_load(conf_link);
    assert(g_config_trusted == 0 && g_config.dylib_count == 2);
    assert(strstr(g_config_untrusted_reason, "symlinked") != NULL);
    unlink(conf_link);
    /* A file others can write fails it too. */
    assert(chmod(g_conf, 0666) == 0);
    config_set_defaults();
    config_load(g_conf);
    assert(g_config_trusted == 0 && g_config.dylib_count == 2);
    assert(chmod(g_conf, 0644) == 0);
    load(text);
    assert(g_config_trusted == 1);
  }
  assert(!g_config.approval_enforce && g_config.dylibs[0].has_approval == 0);
  expect(both);

  /* Approvals before their dylib lines count (order-independent). */
  snprintf(text, sizeof(text), "dylib-approval:enforce\ndylib-sha256:%s:%s\ndylib-sha256:%s:%s\ndylib:%s:allow\ndylib:%s:allow\n",
           g_a, g_hex_a, g_b, g_hex_b, g_a, g_b);
  load(text);
  assert(g_config.approval_enforce && g_config.dylibs[0].has_approval && g_config.dylibs[1].has_approval);
  expect(both);

  /* Enforce: a missing approval skips just that dylib. */
  snprintf(text, sizeof(text), "dylib-approval:enforce\ndylib:%s:allow\ndylib-sha256:%s:%s\ndylib:%s:allow\n",
           g_a, g_a, g_hex_a, g_b);
  load(text);
  expect(g_a);

  /* Enforce: a mismatched approval (b approved with a's digest) skips it too. */
  snprintf(text, sizeof(text), "dylib-approval:enforce\ndylib:%s:allow\ndylib:%s:allow\ndylib-sha256:%s:%s\ndylib-sha256:%s:%s\n",
           g_a, g_b, g_a, g_hex_a, g_b, g_hex_a);
  load(text);
  expect(g_a);

  /* Audit: the same mismatch is logged, and both are injected. */
  snprintf(text, sizeof(text), "dylib-approval:audit\ndylib:%s:allow\ndylib:%s:allow\ndylib-sha256:%s:%s\ndylib-sha256:%s:%s\n",
           g_a, g_b, g_a, g_hex_a, g_b, g_hex_a);
  load(text);
  expect(both);

  /* Upper-case digests parse; a later line for the same path wins. */
  char upper[65];
  for (int i = 0; i < 65; i++) upper[i] = (char)toupper((unsigned char)g_hex_b[i]);
  snprintf(text, sizeof(text), "dylib-approval:enforce\ndylib:%s:allow\ndylib-sha256:%s:%s\ndylib-sha256:%s:%s\n",
           g_b, g_b, g_hex_a, g_b, upper);
  load(text);
  expect(g_b);

  /* Malformed lines are counted and ignored; an unknown mode enforces (a typo doesn't switch the check off). */
  snprintf(text, sizeof(text), "dylib-approval:strict\ndylib:%s:allow\ndylib-sha256:%s:zz\ndylib-sha256:%s\n"
                               "dylib-sha256:%s:%s0\ndylib-sha256:/nowhere/libX.dylib:%s\n",
           g_a, g_a, g_hex_a, g_a, g_hex_a, g_hex_a);
  load(text);
  assert(g_config.approval_enforce && g_config.approval_mode_invalid);
  assert(g_config.malformed_approvals == 3);
  assert(g_config.dylibs[0].has_approval == 0);
  assert(config_attach_approvals() == 1); /* the /nowhere line names no dylib */
  expect("");

  /* The digest is computed once per file and reused while it's unchanged; a rewrite (same size, new bytes) is
   * noticed at the next launch. */
  snprintf(text, sizeof(text), "dylib-approval:enforce\ndylib:%s:allow\ndylib:%s:allow\ndylib-sha256:%s:%s\ndylib-sha256:%s:%s\n",
           g_a, g_b, g_a, g_hex_a, g_b, g_hex_b);
  load(text);
  unsigned long before = g_digest_computations;
  for (int i = 0; i < 100; i++) expect(both);
  assert(g_digest_computations - before == 2);
  put(g_b, "C");
  expect(g_a);
  assert(g_digest_computations - before == 3);
  put(g_b, "B");
  expect(both);

  /* The path must be owner-controlled: a group-writable folder fails enforce, and audit still injects. */
  assert(chmod(g_dir, 0775) == 0);
  expect("");
  snprintf(text, sizeof(text), "dylib:%s:allow\ndylib:%s:allow\ndylib-sha256:%s:%s\ndylib-sha256:%s:%s\n",
           g_a, g_b, g_a, g_hex_a, g_b, g_hex_b);
  load(text);
  expect(both);
  assert(chmod(g_dir, 0755) == 0);

  /* An access control list that lets someone else write counts like a writable mode, on the folder or the file.
   * One that only denies changes nothing. */
  snprintf(text, sizeof(text), "dylib-approval:enforce\ndylib:%s:allow\ndylib:%s:allow\ndylib-sha256:%s:%s\ndylib-sha256:%s:%s\n",
           g_a, g_b, g_a, g_hex_a, g_b, g_hex_b);
  load(text);
  expect(both);
  char command[2 * PATH_MAX];
  snprintf(command, sizeof(command), "chmod +a 'everyone allow add_file' '%s'", g_dir);
  assert(system(command) == 0);
  expect("");
  snprintf(command, sizeof(command), "chmod -N '%s'", g_dir);
  assert(system(command) == 0);
  expect(both);
  snprintf(command, sizeof(command), "chmod +a 'everyone allow write' '%s'", g_b);
  assert(system(command) == 0);
  expect(g_a);
  snprintf(command, sizeof(command), "chmod -N '%s' && chmod +a 'everyone deny delete' '%s'", g_b, g_b);
  assert(system(command) == 0);
  expect(both);
  snprintf(command, sizeof(command), "chmod -N '%s'", g_b);
  assert(system(command) == 0);

  /* An approval is for one file. A library that links another one outside the system would bring unapproved
   * bytes with it: enforce skips it although its own hash is approved, audit logs it and injects. */
  {
    char dep[PATH_MAX], junk[PATH_MAX], hex_dep[65], hex_junk[65], offender[128];
    const char* why = "";
    snprintf(dep, sizeof(dep), "%s/libDep.dylib", g_dir);
    snprintf(junk, sizeof(junk), "%s/libJunk.dylib", g_dir);
    put(dep, "Dep");
    write_file(junk, "not a library");
    hex_of(dep, hex_dep);
    hex_of(junk, hex_junk);

    int fd = open(dep, O_RDONLY);
    assert(fd >= 0 && !tweak_links_only_system(fd, offender, sizeof(offender), &why));
    assert(strcmp(offender, "@rpath/libA.dylib") == 0);
    close(fd);
    fd = open(g_a, O_RDONLY);
    assert(fd >= 0 && tweak_links_only_system(fd, offender, sizeof(offender), &why) && offender[0] == '\0');
    close(fd);
    fd = open(junk, O_RDONLY);
    assert(fd >= 0 && !tweak_links_only_system(fd, offender, sizeof(offender), &why) && offender[0] == '\0');
    close(fd);

    snprintf(text, sizeof(text), "dylib-approval:enforce\ndylib:%s:allow\ndylib:%s:allow\ndylib:%s:allow\n"
                                 "dylib-sha256:%s:%s\ndylib-sha256:%s:%s\ndylib-sha256:%s:%s\n",
             g_a, dep, junk, g_a, g_hex_a, dep, hex_dep, junk, hex_junk);
    load(text);
    expect(g_a);
    const char* reason = "";
    char actual[65];
    assert(dylib_approval(1, &reason, actual) == APPROVAL_DEPENDENCY);
    assert(strcmp(reason, "links a library outside the system: @rpath/libA.dylib") == 0);
    assert(dylib_approval(1, &reason, actual) == APPROVAL_DEPENDENCY); /* from the cache, the same */
    assert(strstr(reason, "@rpath/libA.dylib") != NULL);
    assert(dylib_approval(2, &reason, actual) == APPROVAL_DEPENDENCY);
    assert(strstr(reason, "can't be read") != NULL);

    snprintf(text, sizeof(text), "dylib-approval:audit\ndylib:%s:allow\ndylib:%s:allow\ndylib-sha256:%s:%s\ndylib-sha256:%s:%s\n",
             g_a, dep, g_a, g_hex_a, dep, hex_dep);
    load(text);
    char a_and_dep[2 * PATH_MAX + 2];
    snprintf(a_and_dep, sizeof(a_and_dep), "%s:%s", g_a, dep);
    expect(a_and_dep);
    unlink(dep);
    unlink(junk);

    assert(tweak_is_system_library_path("/usr/lib/libobjc.A.dylib"));
    assert(tweak_is_system_library_path("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit"));
    assert(tweak_is_system_library_path("/usr/lib/swift/libswiftCore.dylib"));
    assert(!tweak_is_system_library_path("/usr/local/lib/libx.dylib"));
    assert(!tweak_is_system_library_path("@rpath/libswiftCore.dylib"));
    assert(!tweak_is_system_library_path("@loader_path/libx.dylib"));
    assert(!tweak_is_system_library_path("/usr/lib/../local/lib/libx.dylib"));
    assert(!tweak_is_system_library_path("/Library/Frameworks/X.framework/X"));
    assert(!tweak_is_system_library_path("libx.dylib"));
  }

  /* A symlink is refused even when it points at an approved file. */
  assert(symlink(g_a, g_link) == 0);
  snprintf(text, sizeof(text), "dylib-approval:enforce\ndylib:%s:allow\ndylib-sha256:%s:%s\n", g_link, g_link, g_hex_a);
  load(text);
  expect("");

  /* Two threads asking at once agree with one asking alone (the cache is shared). */
  snprintf(text, sizeof(text), "dylib-approval:enforce\ndylib:%s:allow\ndylib:%s:deny\ndylib-override:%s:allow:second\n"
                               "dylib-sha256:%s:%s\ndylib-sha256:%s:%s\n",
           g_a, g_b, g_b, g_a, g_hex_a, g_b, g_hex_b);
  load(text);
  char want_first[PATH_MAX + 32], want_second[2 * PATH_MAX + 32];
  snprintf(want_first, sizeof(want_first), "DYLD_INSERT_LIBRARIES=%s", g_a);
  snprintf(want_second, sizeof(want_second), "DYLD_INSERT_LIBRARIES=%s", both);
  struct job jobs[2] = {{"first", want_first}, {"second", want_second}};
  pthread_t threads[2];
  for (int t = 0; t < 2; t++) assert(pthread_create(&threads[t], NULL, run_job, &jobs[t]) == 0);
  for (int t = 0; t < 2; t++) assert(pthread_join(threads[t], NULL) == 0);

  puts("approvals: audit, enforce, order, malformed lines, digest cache, unsafe paths, linked libraries passed");
  return 0;
}
