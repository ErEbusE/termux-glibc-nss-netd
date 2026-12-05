#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <nss.h>
#include <stdalign.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#define DNSPROXYD_PATH "/dev/socket/dnsproxyd"
#define MAX_ADDRS 64
#define MAX_NAME_LEN 253
#define SOCK_TIMEOUT_SEC 5

/* Android Bionic EAI_* values returned by netd on 401 responses */
#define BIONIC_EAI_AGAIN 2
#define BIONIC_EAI_NODATA 7
#define BIONIC_EAI_NONAME 8

#define NSS_EXPORT __attribute__((visibility("default")))

struct netd_addr {
  int family;
  uint8_t addr[16];
  uint32_t scopeid;
};

struct netd_result {
  size_t count;
  struct netd_addr addrs[MAX_ADDRS];
  char canon[MAX_NAME_LEN + 1];
};

static bool valid_hostname(const char *name) {
  if (!name || name[0] == '\0')
    return false;
  size_t len = 0;
  for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
    if (*p <= 0x20 || *p >= 0x7f || *p == '^')
      return false;
    if (++len > MAX_NAME_LEN)
      return false;
  }
  return true;
}

static bool send_all(int fd, const void *buf, size_t len) {
  const uint8_t *p = (const uint8_t *)buf;
  while (len > 0) {
    ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      return false;
    }
    if (n == 0)
      return false;
    p += (size_t)n;
    len -= (size_t)n;
  }
  return true;
}

static bool recv_all(int fd, void *buf, size_t len) {
  uint8_t *p = (uint8_t *)buf;
  while (len > 0) {
    ssize_t n = recv(fd, p, len, 0);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      return false;
    }
    if (n == 0)
      return false;
    p += (size_t)n;
    len -= (size_t)n;
  }
  return true;
}

static bool skip_bytes(int fd, size_t len) {
  uint8_t sink[128];
  while (len > 0) {
    size_t chunk = len < sizeof(sink) ? len : sizeof(sink);
    if (!recv_all(fd, sink, chunk))
      return false;
    len -= chunk;
  }
  return true;
}

static bool recv_u32_be(int fd, uint32_t *out) {
  uint32_t v = 0;
  if (!recv_all(fd, &v, sizeof(v)))
    return false;
  *out = ntohl(v);
  return true;
}

static bool has_addr(const struct netd_result *res, int family,
                     const uint8_t *addr, uint32_t scopeid) {
  size_t alen = (family == AF_INET) ? 4 : 16;
  for (size_t i = 0; i < res->count; i++) {
    if (res->addrs[i].family == family &&
        res->addrs[i].scopeid == scopeid &&
        memcmp(res->addrs[i].addr, addr, alen) == 0)
      return true;
  }
  return false;
}

static enum nss_status query_netd(const char *name, int req_family,
                                  struct netd_result *out, int *errnop,
                                  int *h_errnop) {
  memset(out, 0, sizeof(*out));

  if (!valid_hostname(name)) {
    *errnop = 0;
    *h_errnop = HOST_NOT_FOUND;
    return NSS_STATUS_NOTFOUND;
  }

  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    *errnop = errno;
    *h_errnop = TRY_AGAIN;
    return NSS_STATUS_UNAVAIL;
  }

  struct timeval tv = {.tv_sec = SOCK_TIMEOUT_SEC, .tv_usec = 0};
  (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

  struct sockaddr_un sun;
  memset(&sun, 0, sizeof(sun));
  sun.sun_family = AF_UNIX;
  strncpy(sun.sun_path, DNSPROXYD_PATH, sizeof(sun.sun_path) - 1);

  int rc;
  do {
    rc = connect(fd, (struct sockaddr *)&sun, sizeof(sun));
  } while (rc < 0 && errno == EINTR);

  if (rc < 0) {
    int saved = errno;
    close(fd);
    *errnop = saved;
    *h_errnop = TRY_AGAIN;
    return NSS_STATUS_UNAVAIL;
  }

  char cmd[MAX_NAME_LEN + 64];
  int cmd_len = snprintf(cmd, sizeof(cmd), "getaddrinfo %s ^ 0 %d 1 6 0",
                         name, req_family);
  if (cmd_len <= 0 || (size_t)cmd_len >= sizeof(cmd)) {
    close(fd);
    *errnop = EINVAL;
    *h_errnop = HOST_NOT_FOUND;
    return NSS_STATUS_NOTFOUND;
  }

  if (!send_all(fd, cmd, (size_t)cmd_len + 1)) {
    int saved = errno;
    close(fd);
    *errnop = saved;
    *h_errnop = TRY_AGAIN;
    return NSS_STATUS_UNAVAIL;
  }

  /* Read NUL-terminated ASCII response code (e.g. "222\0" or "401\0") */
  char code[16];
  size_t cpos = 0;
  for (;;) {
    char ch = 0;
    if (!recv_all(fd, &ch, 1)) {
      int saved = errno;
      close(fd);
      *errnop = saved;
      *h_errnop = TRY_AGAIN;
      return NSS_STATUS_UNAVAIL;
    }
    if (ch == '\0') {
      code[cpos] = '\0';
      break;
    }
    if (cpos + 1 < sizeof(code))
      code[cpos++] = ch;
  }

  if (strcmp(code, "401") == 0) {
    uint32_t errlen = 0;
    int32_t b_eai = BIONIC_EAI_NONAME;
    if (recv_u32_be(fd, &errlen) && errlen == 4) {
      (void)recv_all(fd, &b_eai, sizeof(b_eai));
    }
    close(fd);
    *errnop = 0;
    if (b_eai == BIONIC_EAI_AGAIN) {
      *h_errnop = TRY_AGAIN;
      return NSS_STATUS_TRYAGAIN;
    }
    *h_errnop = (b_eai == BIONIC_EAI_NODATA) ? NO_DATA : HOST_NOT_FOUND;
    return NSS_STATUS_NOTFOUND;
  }

  if (strcmp(code, "222") != 0) {
    close(fd);
    *errnop = 0;
    *h_errnop = TRY_AGAIN;
    return NSS_STATUS_UNAVAIL;
  }

  for (;;) {
    uint32_t have = 0;
    if (!recv_u32_be(fd, &have)) {
      int saved = errno;
      close(fd);
      *errnop = saved;
      *h_errnop = TRY_AGAIN;
      return NSS_STATUS_UNAVAIL;
    }
    if (have == 0)
      break;

    uint32_t hdr[5];
    if (!recv_all(fd, hdr, sizeof(hdr))) {
      int saved = errno;
      close(fd);
      *errnop = saved;
      *h_errnop = TRY_AGAIN;
      return NSS_STATUS_UNAVAIL;
    }
    int fam = (int)ntohl(hdr[1]);
    uint32_t addrlen = ntohl(hdr[4]);

    uint8_t sa_buf[256];
    if (addrlen > sizeof(sa_buf)) {
      if (!skip_bytes(fd, addrlen)) {
        close(fd);
        *errnop = EIO;
        *h_errnop = TRY_AGAIN;
        return NSS_STATUS_UNAVAIL;
      }
    } else if (addrlen > 0 && !recv_all(fd, sa_buf, addrlen)) {
      int saved = errno;
      close(fd);
      *errnop = saved;
      *h_errnop = TRY_AGAIN;
      return NSS_STATUS_UNAVAIL;
    }

    uint32_t canonlen = 0;
    if (!recv_u32_be(fd, &canonlen)) {
      int saved = errno;
      close(fd);
      *errnop = saved;
      *h_errnop = TRY_AGAIN;
      return NSS_STATUS_UNAVAIL;
    }
    if (canonlen > 0) {
      if (out->canon[0] == '\0' && canonlen <= sizeof(out->canon)) {
        if (!recv_all(fd, out->canon, canonlen)) {
          close(fd);
          *errnop = EIO;
          *h_errnop = TRY_AGAIN;
          return NSS_STATUS_UNAVAIL;
        }
        out->canon[canonlen < sizeof(out->canon) ? canonlen : sizeof(out->canon) - 1] = '\0';
      } else if (!skip_bytes(fd, canonlen)) {
        close(fd);
        *errnop = EIO;
        *h_errnop = TRY_AGAIN;
        return NSS_STATUS_UNAVAIL;
      }
    }

    if (out->count >= MAX_ADDRS)
      continue;
    if (req_family != AF_UNSPEC && fam != req_family)
      continue;

    if (fam == AF_INET && addrlen >= sizeof(struct sockaddr_in)) {
      struct sockaddr_in sin;
      memcpy(&sin, sa_buf, sizeof(sin));
      uint8_t ip4[4];
      memcpy(ip4, &sin.sin_addr, 4);
      if (!has_addr(out, AF_INET, ip4, 0)) {
        out->addrs[out->count].family = AF_INET;
        memcpy(out->addrs[out->count].addr, ip4, 4);
        out->addrs[out->count].scopeid = 0;
        out->count++;
      }
    } else if (fam == AF_INET6 && addrlen >= sizeof(struct sockaddr_in6)) {
      struct sockaddr_in6 sin6;
      memcpy(&sin6, sa_buf, sizeof(sin6));
      uint8_t ip6[16];
      memcpy(ip6, &sin6.sin6_addr, 16);
      if (!has_addr(out, AF_INET6, ip6, sin6.sin6_scope_id)) {
        out->addrs[out->count].family = AF_INET6;
        memcpy(out->addrs[out->count].addr, ip6, 16);
        out->addrs[out->count].scopeid = sin6.sin6_scope_id;
        out->count++;
      }
    }
  }

  close(fd);

  if (out->count == 0) {
    *errnop = 0;
    *h_errnop = NO_DATA;
    return NSS_STATUS_NOTFOUND;
  }

  return NSS_STATUS_SUCCESS;
}

static size_t align_up(size_t offset, size_t alignment) {
  size_t rem = offset % alignment;
  return rem == 0 ? offset : offset + (alignment - rem);
}

NSS_EXPORT enum nss_status
_nss_netd_gethostbyname4_r(const char *name, struct gaih_addrtuple **pat,
                           char *buffer, size_t buflen, int *errnop,
                           int *h_errnop, int32_t *ttlp) {
  struct netd_result res;
  enum nss_status st = query_netd(name, AF_UNSPEC, &res, errnop, h_errnop);
  if (st != NSS_STATUS_SUCCESS)
    return st;

  const char *cname = res.canon[0] ? res.canon : name;
  size_t cname_len = strlen(cname) + 1;

  bool has_caller_first = (*pat != NULL);
  size_t extra_nodes = has_caller_first ? (res.count - 1) : res.count;

  size_t off = cname_len;
  size_t nodes_off = align_up(off, alignof(struct gaih_addrtuple));
  size_t total = nodes_off + extra_nodes * sizeof(struct gaih_addrtuple);
  if (total > buflen) {
    *errnop = ERANGE;
    *h_errnop = NETDB_INTERNAL;
    return NSS_STATUS_TRYAGAIN;
  }

  char *cname_dst = buffer;
  memcpy(cname_dst, cname, cname_len);

  struct gaih_addrtuple *pool =
      (struct gaih_addrtuple *)(buffer + nodes_off);
  struct gaih_addrtuple *prev = NULL;
  size_t pool_idx = 0;

  for (size_t i = 0; i < res.count; i++) {
    struct gaih_addrtuple *node;
    if (i == 0 && has_caller_first) {
      node = *pat;
    } else {
      node = &pool[pool_idx++];
      if (i == 0)
        *pat = node;
    }

    node->next = NULL;
    node->name = (i == 0) ? cname_dst : NULL;
    node->family = res.addrs[i].family;
    memset(node->addr, 0, sizeof(node->addr));
    memcpy(node->addr, res.addrs[i].addr,
           res.addrs[i].family == AF_INET ? 4 : 16);
    node->scopeid = res.addrs[i].scopeid;

    if (prev)
      prev->next = node;
    prev = node;
  }

  if (ttlp)
    *ttlp = 0;
  *errnop = 0;
  *h_errnop = NETDB_SUCCESS;
  return NSS_STATUS_SUCCESS;
}

NSS_EXPORT enum nss_status
_nss_netd_gethostbyname3_r(const char *name, int af, struct hostent *result,
                           char *buffer, size_t buflen, int *errnop,
                           int *h_errnop, int32_t *ttlp, char **canonp) {
  if (af != AF_INET && af != AF_INET6) {
    *errnop = EAFNOSUPPORT;
    *h_errnop = NO_DATA;
    return NSS_STATUS_UNAVAIL;
  }

  struct netd_result res;
  enum nss_status st = query_netd(name, af, &res, errnop, h_errnop);
  if (st != NSS_STATUS_SUCCESS)
    return st;

  const char *cname = res.canon[0] ? res.canon : name;
  size_t cname_len = strlen(cname) + 1;
  size_t alen = (af == AF_INET) ? 4 : 16;

  size_t off = cname_len;
  size_t aliases_off = align_up(off, alignof(char *));
  off = aliases_off + sizeof(char *); /* { NULL } */
  size_t addr_list_off = align_up(off, alignof(char *));
  off = addr_list_off + (res.count + 1) * sizeof(char *);
  size_t addrs_off = align_up(off, 4);
  size_t total = addrs_off + res.count * alen;

  if (total > buflen) {
    *errnop = ERANGE;
    *h_errnop = NETDB_INTERNAL;
    return NSS_STATUS_TRYAGAIN;
  }

  char *cname_dst = buffer;
  memcpy(cname_dst, cname, cname_len);

  char **aliases = (char **)(buffer + aliases_off);
  aliases[0] = NULL;

  char **addr_list = (char **)(buffer + addr_list_off);
  uint8_t *addr_data = (uint8_t *)(buffer + addrs_off);

  for (size_t i = 0; i < res.count; i++) {
    uint8_t *slot = addr_data + i * alen;
    memcpy(slot, res.addrs[i].addr, alen);
    addr_list[i] = (char *)slot;
  }
  addr_list[res.count] = NULL;

  result->h_name = cname_dst;
  result->h_aliases = aliases;
  result->h_addrtype = af;
  result->h_length = (int)alen;
  result->h_addr_list = addr_list;

  if (ttlp)
    *ttlp = 0;
  if (canonp)
    *canonp = cname_dst;
  *errnop = 0;
  *h_errnop = NETDB_SUCCESS;
  return NSS_STATUS_SUCCESS;
}

NSS_EXPORT enum nss_status
_nss_netd_gethostbyname2_r(const char *name, int af, struct hostent *result,
                           char *buffer, size_t buflen, int *errnop,
                           int *h_errnop) {
  return _nss_netd_gethostbyname3_r(name, af, result, buffer, buflen, errnop,
                                    h_errnop, NULL, NULL);
}

NSS_EXPORT enum nss_status
_nss_netd_gethostbyname_r(const char *name, struct hostent *result,
                          char *buffer, size_t buflen, int *errnop,
                          int *h_errnop) {
  return _nss_netd_gethostbyname3_r(name, AF_INET, result, buffer, buflen,
                                    errnop, h_errnop, NULL, NULL);
}
