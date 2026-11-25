#include "tweak_trust.h"

#include <CommonCrypto/CommonDigest.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int safe_owner(const struct stat* st, uid_t owner) {
  return (st->st_uid == 0 || st->st_uid == owner) &&
         (st->st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

int tweak_open_trusted(const char* path, uid_t owner, const char** reason) {
  int dir = -1, next = -1;
  struct stat st;
  const char* p;
  *reason = "invalid path";
  if (!path || path[0] != '/' || strlen(path) >= PATH_MAX) return -1;
  dir = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dir < 0 || fstat(dir, &st) != 0 || !S_ISDIR(st.st_mode) ||
      st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH))) {
    *reason = "unsafe root directory";
    if (dir >= 0) close(dir);
    return -1;
  }
  p = path + 1;
  for (;;) {
    char component[NAME_MAX + 1];
    const char* slash = strchr(p, '/');
    size_t len = slash ? (size_t)(slash - p) : strlen(p);
    int last = slash == NULL;
    if (len == 0 || len > NAME_MAX ||
        (len == 1 && p[0] == '.') ||
        (len == 2 && p[0] == '.' && p[1] == '.')) break;
    memcpy(component, p, len);
    component[len] = '\0';
    next = openat(dir, component, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC |
                  (last ? 0 : O_DIRECTORY));
    if (next < 0 || fstat(next, &st) != 0) {
      *reason = "missing, unreadable, or symlinked component";
      break;
    }
    if (!safe_owner(&st, owner) ||
        (last ? !S_ISREG(st.st_mode) : !S_ISDIR(st.st_mode))) {
      *reason = "file or directory is not owner-controlled";
      break;
    }
    close(dir);
    dir = next;
    next = -1;
    if (last) {
      *reason = "ok";
      return dir;
    }
    p = slash + 1;
  }
  if (next >= 0) close(next);
  close(dir);
  return -1;
}

int tweak_parse_sha256(const char* hex, unsigned char digest[32]) {
  if (!hex || strlen(hex) != 64) return 0;
  for (int i = 0; i < 32; i++) {
    int nibbles[2];
    for (int j = 0; j < 2; j++) {
      char c = hex[i * 2 + j];
      nibbles[j] = c >= '0' && c <= '9' ? c - '0' :
                   c >= 'a' && c <= 'f' ? c - 'a' + 10 :
                   c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
      if (nibbles[j] < 0) return 0;
    }
    digest[i] = (unsigned char)((nibbles[0] << 4) | nibbles[1]);
  }
  return 1;
}

int tweak_hash_fd(int fd, const struct stat* before, unsigned char digest[32],
                  const char** reason) {
  unsigned char buffer[65536];
  CC_SHA256_CTX ctx;
  struct stat after;
  ssize_t count;
  *reason = "file too large or unreadable";
  if (before->st_size < 0 || before->st_size > 256 * 1024 * 1024) return 0;
  if (lseek(fd, 0, SEEK_SET) != 0) return 0;
  CC_SHA256_Init(&ctx);
  while ((count = read(fd, buffer, sizeof(buffer))) > 0)
    CC_SHA256_Update(&ctx, buffer, (CC_LONG)count);
  *reason = "file changed during verification";
  if (count < 0 || fstat(fd, &after) != 0 ||
      before->st_size != after.st_size ||
      before->st_mtimespec.tv_sec != after.st_mtimespec.tv_sec ||
      before->st_mtimespec.tv_nsec != after.st_mtimespec.tv_nsec ||
      before->st_ctimespec.tv_sec != after.st_ctimespec.tv_sec ||
      before->st_ctimespec.tv_nsec != after.st_ctimespec.tv_nsec) return 0;
  CC_SHA256_Final(digest, &ctx);
  *reason = "ok";
  return 1;
}

int tweak_verify_sha256(const char* path, const char* expected_hex,
                        uid_t owner, const char** reason) {
  unsigned char expected[CC_SHA256_DIGEST_LENGTH], actual[CC_SHA256_DIGEST_LENGTH];
  struct stat before;
  int fd, ok;
  *reason = "invalid approval digest";
  if (!tweak_parse_sha256(expected_hex, expected)) return 0;
  fd = tweak_open_trusted(path, owner, reason);
  if (fd < 0) return 0;
  ok = fstat(fd, &before) == 0 && tweak_hash_fd(fd, &before, actual, reason);
  close(fd);
  if (!ok) return 0;
  *reason = "digest mismatch";
  if (memcmp(expected, actual, sizeof(actual)) != 0) return 0;
  *reason = "ok";
  return 1;
}
