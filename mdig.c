/* Define mdig version */
#define MDIG_VERSION "0.0.1e"

/* Target Windows Vista / Server 2008 or later for modern networking APIs (e.g., inet_ntop) */
#define _WIN32_WINNT 0x0600

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windns.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* On MinGW-w64 (MSYS2 UCRT64), TXT is defined as DNS_TYPE_TEXT */
#ifndef DNS_TYPE_TXT
#define DNS_TYPE_TXT DNS_TYPE_TEXT
#endif

#ifndef DNS_TYPE_SRV
#define DNS_TYPE_SRV 33
#endif

#ifndef DNS_TYPE_CAA
#define DNS_TYPE_CAA 257
#endif

#ifndef DNS_TYPE_DS
#define DNS_TYPE_DS 43
#endif

#ifndef DNS_TYPE_RRSIG
#define DNS_TYPE_RRSIG 46
#endif

#ifndef DNS_TYPE_DNSKEY
#define DNS_TYPE_DNSKEY 48
#endif

#ifndef DNS_TYPE_TSIG
#define DNS_TYPE_TSIG 250
#endif

typedef struct {
    const char *name;
    const char *ipv4;
    const char *ipv6;
} root_hint_t;

static const root_hint_t ROOT_HINTS[] = {
    { "a.root-servers.net", "198.41.0.4",     "2001:503:ba3e::2:30" },
    { "b.root-servers.net", "170.247.170.2",  "2801:1b8:10::b"      },
    { "c.root-servers.net", "192.33.4.12",    "2001:500:2::c"       },
    { "d.root-servers.net", "199.7.91.13",    "2001:500:2d::d"      },
    { "e.root-servers.net", "192.203.230.10", "2001:500:a8::e"      },
    { "f.root-servers.net", "192.5.5.241",    "2001:500:2f::f"      },
    { "g.root-servers.net", "192.112.36.4",   "2001:500:12::d0d"    },
    { "h.root-servers.net", "198.97.190.53",  "2001:500:1::53"      },
    { "i.root-servers.net", "192.36.148.17",  "2001:7fe::53"        },
    { "j.root-servers.net", "192.58.128.30",  "2001:503:c27::2:30"  },
    { "k.root-servers.net", "193.0.14.129",   "2001:7fd::1"         },
    { "l.root-servers.net", "199.7.83.42",    "2001:500:9f::42"     },
    { "m.root-servers.net", "202.12.27.33",   "2001:dc3::35"        }
};

#define ROOT_HINT_COUNT (sizeof(ROOT_HINTS) / sizeof(ROOT_HINTS[0]))

/* Forward declarations */
static int read_dns_name(
    const uint8_t *buf,
    size_t buf_len,
    size_t offset,
    char *out_name,
    size_t out_cap,
    size_t *next_offset_after_name
);

static int send_udp_dns(
    int af,
    const void *server_addr,
    uint16_t port,
    const uint8_t *req_buf,
    int req_len,
    uint8_t *resp_buf,
    int resp_cap,
    double *rtt_ms
);

static int send_tcp_dns(
    int af,
    const void *server_addr,
    uint16_t port,
    const uint8_t *req_buf,
    int req_len,
    uint8_t *resp_buf,
    int resp_cap,
    double *rtt_ms
);

static int parse_port(const char *s, uint16_t *out_port) {
    if (!s || *s == '\0') return 0;
    char *end = NULL;
    long val = strtol(s, &end, 10);
    if (*end != '\0' || val < 1 || val > 65535) return 0;
    *out_port = (uint16_t)val;
    return 1;
}

static size_t base64_encode(const uint8_t *src, size_t src_len, char *out, size_t out_cap) {
    static const char B64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t out_pos = 0;

    if (out_cap == 0) return 0;
    out[0] = '\0';

    for (size_t i = 0; i < src_len; i += 3) {
        size_t rem = src_len - i;
        uint32_t octet_a = src[i];
        uint32_t octet_b = (rem > 1) ? src[i + 1] : 0;
        uint32_t octet_c = (rem > 2) ? src[i + 2] : 0;
        uint32_t triple  = (octet_a << 16) | (octet_b << 8) | octet_c;

        size_t needed = (rem == 3) ? 4 : (rem == 2) ? 3 : 2;
        if (out_pos + 4 >= out_cap) break;

        out[out_pos++] = B64[(triple >> 18) & 0x3F];
        out[out_pos++] = B64[(triple >> 12) & 0x3F];
        out[out_pos++] = (needed > 2) ? B64[(triple >> 6) & 0x3F] : '=';
        out[out_pos++] = (needed > 3) ? B64[triple & 0x3F] : '=';
    }

    out[out_pos] = '\0';
    return out_pos;
}

static const char *tsig_error_name(uint16_t err, char *buf, size_t cap) {
    switch (err) {
        case 0:  return "NOERROR";
        case 16: return "BADSIG";
        case 17: return "BADKEY";
        case 18: return "BADTIME";
        case 19: return "BADTRUNC";
        case 22: return "BADCOOKIE";
        default:
            snprintf(buf, cap, "%u", (unsigned int)err);
            return buf;
    }
}

static const char *rrtype_label(uint16_t rtype, char *fallback_buf, size_t fallback_cap) {
    switch (rtype) {
        case DNS_TYPE_A:      return "A";
        case DNS_TYPE_AAAA:   return "AAAA";
        case DNS_TYPE_PTR:    return "PTR";
        case DNS_TYPE_MX:     return "MX";
        case DNS_TYPE_TXT:    return "TXT";
        case DNS_TYPE_NS:     return "NS";
        case DNS_TYPE_CNAME:  return "CNAME";
        case DNS_TYPE_SOA:    return "SOA";
        case DNS_TYPE_SRV:    return "SRV";
        case DNS_TYPE_CAA:    return "CAA";
        case DNS_TYPE_DS:     return "DS";
        case DNS_TYPE_RRSIG:  return "RRSIG";
        case DNS_TYPE_DNSKEY: return "DNSKEY";
        case DNS_TYPE_TSIG:   return "TSIG";
        default:
            snprintf(fallback_buf, fallback_cap, "TYPE%u", (unsigned int)rtype);
            return fallback_buf;
    }
}

/*
 * Retrieves the active DNS server from operational Windows adapters, preferring
 * IPv6 over IPv4 while skipping loopback interfaces and deprecated fec0::/10
 * site-local placeholders. Returns 1 on success and writes the address into
 * out_ip (setting *out_af to AF_INET6 or AF_INET if non-NULL), otherwise 0.
 */
static int get_preferred_dns_server(char *out_ip, size_t out_len, int *out_af) {
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_UNICAST;
    ULONG size = 0;

    if (GetAdaptersAddresses(AF_UNSPEC, flags, NULL, NULL, &size) != ERROR_BUFFER_OVERFLOW) {
        return 0;
    }

    PIP_ADAPTER_ADDRESSES adapters = (PIP_ADAPTER_ADDRESSES)malloc(size);
    if (!adapters) return 0;

    int found = 0;

    if (GetAdaptersAddresses(AF_UNSPEC, flags, NULL, adapters, &size) == NO_ERROR) {
        /* Pass 1: Prefer real IPv6 DNS server on non-loopback adapters */
        for (PIP_ADAPTER_ADDRESSES curr = adapters; curr != NULL; curr = curr->Next) {
            if (curr->OperStatus != IfOperStatusUp) continue;
            if (curr->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;

            for (PIP_ADAPTER_DNS_SERVER_ADDRESS dns = curr->FirstDnsServerAddress;
                 dns != NULL; dns = dns->Next) {
                if (dns->Address.lpSockaddr && dns->Address.lpSockaddr->sa_family == AF_INET6) {
                    struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)dns->Address.lpSockaddr;
                    if (IN6_IS_ADDR_LOOPBACK(&sa6->sin6_addr)) continue;
                    if (IN6_IS_ADDR_SITELOCAL(&sa6->sin6_addr)) continue;

                    char buf[INET6_ADDRSTRLEN];
                    if (inet_ntop(AF_INET6, &sa6->sin6_addr, buf, sizeof(buf))) {
                        char tmp[INET6_ADDRSTRLEN + 16];
                        int n;
                        if (IN6_IS_ADDR_LINKLOCAL(&sa6->sin6_addr) && sa6->sin6_scope_id != 0) {
                            n = snprintf(tmp, sizeof(tmp), "%s%%%lu", buf, (unsigned long)sa6->sin6_scope_id);
                        } else {
                            n = snprintf(tmp, sizeof(tmp), "%s", buf);
                        }
                        if (n > 0 && (size_t)n < sizeof(tmp) && (size_t)n < out_len) {
                            memcpy(out_ip, tmp, (size_t)n + 1);
                            if (out_af) *out_af = AF_INET6;
                            found = 1;
                            break;
                        }
                    }
                }
            }
            if (found) break;
        }

        /* Pass 2: Fallback to IPv4 DNS server on non-loopback adapters */
        if (!found) {
            for (PIP_ADAPTER_ADDRESSES curr = adapters; curr != NULL; curr = curr->Next) {
                if (curr->OperStatus != IfOperStatusUp) continue;
                if (curr->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;

                for (PIP_ADAPTER_DNS_SERVER_ADDRESS dns = curr->FirstDnsServerAddress;
                     dns != NULL; dns = dns->Next) {
                    if (dns->Address.lpSockaddr && dns->Address.lpSockaddr->sa_family == AF_INET) {
                        struct sockaddr_in *sa4 = (struct sockaddr_in *)dns->Address.lpSockaddr;
                        char buf[INET_ADDRSTRLEN];
                        if (inet_ntop(AF_INET, &sa4->sin_addr, buf, sizeof(buf))) {
                            if (strncmp(buf, "127.", 4) == 0 && dns->Next != NULL) continue;
                            snprintf(out_ip, out_len, "%s", buf);
                            if (out_af) *out_af = AF_INET;
                            found = 1;
                            break;
                        }
                    }
                }
                if (found) break;
            }
        }
    }

    free(adapters);
    return found;
}

/*
 * Converts an IPv4 or IPv6 address into its reverse PTR domain name
 * (*.in-addr.arpa for IPv4, *.ip6.arpa for IPv6).
 * Returns 1 on success, 0 if the address is invalid.
 */
static int build_ptr_name(const char *ip_str, char *out_ptr, size_t out_len) {
    struct in_addr v4;
    struct in6_addr v6;

    if (inet_pton(AF_INET, ip_str, &v4) == 1) {
        const unsigned char *b = (const unsigned char *)&v4.s_addr;
        int n = snprintf(out_ptr, out_len, "%u.%u.%u.%u.in-addr.arpa", b[3], b[2], b[1], b[0]);
        return (n > 0 && (size_t)n < out_len) ? 1 : 0;
    }

    if (inet_pton(AF_INET6, ip_str, &v6) == 1) {
        size_t pos = 0;
        for (int i = 15; i >= 0; i--) {
            unsigned char byte = v6.s6_addr[i];
            unsigned int low = byte & 0x0F;
            unsigned int high = (byte >> 4) & 0x0F;

            int written = snprintf(out_ptr + pos, out_len - pos, "%x.%x.", low, high);
            if (written < 0 || pos + (size_t)written >= out_len) {
                return 0;
            }
            pos += (size_t)written;
        }

        int tail = snprintf(out_ptr + pos, out_len - pos, "ip6.arpa");
        return (tail > 0 && pos + (size_t)tail < out_len) ? 1 : 0;
    }

    return 0;
}

/* Maps a record type string to its DNS_TYPE_* constant */
static WORD parse_qtype(const char *t) {
    if (!t) return DNS_TYPE_A;
    if (_stricmp(t, "A") == 0)     return DNS_TYPE_A;
    if (_stricmp(t, "AAAA") == 0)  return DNS_TYPE_AAAA;
    if (_stricmp(t, "PTR") == 0)   return DNS_TYPE_PTR;
    if (_stricmp(t, "MX") == 0)    return DNS_TYPE_MX;
    if (_stricmp(t, "TXT") == 0)   return DNS_TYPE_TXT;
    if (_stricmp(t, "NS") == 0)    return DNS_TYPE_NS;
    if (_stricmp(t, "CNAME") == 0) return DNS_TYPE_CNAME;
    if (_stricmp(t, "SOA") == 0)   return DNS_TYPE_SOA;
    if (_stricmp(t, "SRV") == 0)   return DNS_TYPE_SRV;
    if (_stricmp(t, "CAA") == 0)    return DNS_TYPE_CAA;
    if (_stricmp(t, "DS") == 0)     return DNS_TYPE_DS;
    if (_stricmp(t, "RRSIG") == 0)  return DNS_TYPE_RRSIG;
    if (_stricmp(t, "DNSKEY") == 0) return DNS_TYPE_DNSKEY;
    if (_stricmp(t, "TSIG") == 0)   return DNS_TYPE_TSIG;
    return DNS_TYPE_A;
}

static const char *opcode_name(uint8_t opcode) {
    switch (opcode) {
        case 0: return "QUERY";
        case 1: return "IQUERY";
        case 2: return "STATUS";
        case 4: return "NOTIFY";
        case 5: return "UPDATE";
        default: return "UNKNOWN";
    }
}

static const char *rcode_name(uint8_t rcode) {
    switch (rcode) {
        case 0:  return "NOERROR";
        case 1:  return "FORMERR";
        case 2:  return "SERVFAIL";
        case 3:  return "NXDOMAIN";
        case 4:  return "NOTIMP";
        case 5:  return "REFUSED";
        case 6:  return "YXDOMAIN";
        case 7:  return "YXRRSET";
        case 8:  return "NXRRSET";
        case 9:  return "NOTAUTH";
        case 10: return "NOTZONE";
        default: return "RCODE_ERR";
    }
}

static double elapsed_ms(LARGE_INTEGER start, LARGE_INTEGER end, LARGE_INTEGER freq) {
    if (freq.QuadPart <= 0) return 0.0;
    return ((double)(end.QuadPart - start.QuadPart) * 1000.0) / (double)freq.QuadPart;
}

/* Builds a DNS wire-format query packet with RD=1 (recursive=1) or RD=0 (iterative/trace=0) */
static int build_dns_query_packet_ex(
    const char *qname,
    WORD qtype,
    uint16_t tx_id,
    int recursion_desired,
    uint8_t *out_buf,
    size_t out_cap
) {
    if (out_cap < 17) return -1;

    memset(out_buf, 0, 12);
    out_buf[0] = (uint8_t)((tx_id >> 8) & 0xFF);
    out_buf[1] = (uint8_t)(tx_id & 0xFF);
    out_buf[2] = recursion_desired ? 0x01 : 0x00;
    out_buf[3] = 0x00;
    out_buf[4] = 0x00;
    out_buf[5] = 0x01;

    size_t pos = 12;
    const char *p = qname;

    while (*p) {
        if (*p == '.') {
            p++;
            continue;
        }
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        if (len == 0 || len > 63 || pos + 1 + len >= out_cap) {
            return -1;
        }
        out_buf[pos++] = (uint8_t)len;
        memcpy(out_buf + pos, p, len);
        pos += len;
        p = dot ? dot + 1 : p + len;
    }

    if (pos + 5 > out_cap) return -1;
    out_buf[pos++] = 0x00;
    out_buf[pos++] = (uint8_t)((qtype >> 8) & 0xFF);
    out_buf[pos++] = (uint8_t)(qtype & 0xFF);
    out_buf[pos++] = 0x00;
    out_buf[pos++] = 0x01;

    return (int)pos;
}

/* Reads a DNS domain name from a wire buffer, supporting RFC 1035 compression pointers */
static int read_dns_name(
    const uint8_t *buf,
    size_t buf_len,
    size_t offset,
    char *out_name,
    size_t out_cap,
    size_t *next_offset_after_name
) {
    size_t pos = offset;
    size_t out_pos = 0;
    int jumped = 0;
    int jumps = 0;

    if (out_cap == 0) return 0;
    out_name[0] = '\0';

    while (pos < buf_len) {
        if (++jumps > 128) return 0;

        uint8_t len = buf[pos];
        if ((len & 0xC0) == 0xC0) {
            if (pos + 1 >= buf_len) return 0;
            uint16_t ptr = (uint16_t)(((len & 0x3F) << 8) | buf[pos + 1]);
            if (!jumped && next_offset_after_name) {
                *next_offset_after_name = pos + 2;
            }
            jumped = 1;
            pos = ptr;
            continue;
        }

        if (len == 0) {
            if (!jumped && next_offset_after_name) {
                *next_offset_after_name = pos + 1;
            }
            if (out_pos == 0 && out_cap > 1) {
                out_name[0] = '.';
                out_name[1] = '\0';
            }
            return 1;
        }

        if ((len & 0xC0) != 0 || pos + 1 + len > buf_len) {
            return 0;
        }

        if (out_pos > 0) {
            if (out_pos + 1 >= out_cap) return 0;
            out_name[out_pos++] = '.';
        }
        if (out_pos + len >= out_cap) return 0;

        memcpy(out_name + out_pos, buf + pos + 1, len);
        out_pos += len;
        out_name[out_pos] = '\0';
        pos += 1 + len;
    }

    return 0;
}

static int send_udp_dns(
    int af,
    const void *server_addr,
    uint16_t port,
    const uint8_t *req_buf,
    int req_len,
    uint8_t *resp_buf,
    int resp_cap,
    double *rtt_ms
) {
    SOCKET sock = socket(af, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) {
        return -1;
    }

    DWORD timeout_ms = 3000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout_ms, sizeof(timeout_ms));

    struct sockaddr_storage dest;
    memset(&dest, 0, sizeof(dest));
    int dest_len = 0;

    if (af == AF_INET) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&dest;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        s4->sin_addr = *(const struct in_addr *)server_addr;
        dest_len = sizeof(*s4);
    } else if (af == AF_INET6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&dest;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        s6->sin6_addr = *(const struct in6_addr *)server_addr;
        dest_len = sizeof(*s6);
    } else {
        closesocket(sock);
        return -1;
    }

    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    int sent = sendto(sock, (const char *)req_buf, req_len, 0,
                      (const struct sockaddr *)&dest, dest_len);
    if (sent != req_len) {
        closesocket(sock);
        return -1;
    }

    int recv_len = recvfrom(sock, (char *)resp_buf, resp_cap, 0, NULL, NULL);
    QueryPerformanceCounter(&t1);
    closesocket(sock);

    if (recv_len > 0 && rtt_ms) {
        *rtt_ms = elapsed_ms(t0, t1, freq);
    }
    return recv_len;
}

static int send_tcp_dns(
    int af,
    const void *server_addr,
    uint16_t port,
    const uint8_t *req_buf,
    int req_len,
    uint8_t *resp_buf,
    int resp_cap,
    double *rtt_ms
) {
    if (req_len < 0 || req_len > 65535 || resp_cap < 12) return -1;

    SOCKET sock = socket(af, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) {
        return -1;
    }

    DWORD timeout_ms = 4000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout_ms, sizeof(timeout_ms));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout_ms, sizeof(timeout_ms));

    struct sockaddr_storage dest;
    memset(&dest, 0, sizeof(dest));
    int dest_len = 0;

    if (af == AF_INET) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&dest;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        s4->sin_addr = *(const struct in_addr *)server_addr;
        dest_len = sizeof(*s4);
    } else if (af == AF_INET6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&dest;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        s6->sin6_addr = *(const struct in6_addr *)server_addr;
        dest_len = sizeof(*s6);
    } else {
        closesocket(sock);
        return -1;
    }

    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    if (connect(sock, (const struct sockaddr *)&dest, dest_len) != 0) {
        closesocket(sock);
        return -1;
    }

    size_t tcp_req_len = (size_t)req_len + 2;
    uint8_t *tcp_req = (uint8_t *)malloc(tcp_req_len);
    if (!tcp_req) {
        closesocket(sock);
        return -1;
    }

    tcp_req[0] = (uint8_t)((req_len >> 8) & 0xFF);
    tcp_req[1] = (uint8_t)(req_len & 0xFF);
    memcpy(tcp_req + 2, req_buf, (size_t)req_len);

    int total_sent = 0;
    while (total_sent < (int)tcp_req_len) {
        int n = send(sock, (const char *)(tcp_req + total_sent), (int)tcp_req_len - total_sent, 0);
        if (n <= 0) {
            free(tcp_req);
            closesocket(sock);
            return -1;
        }
        total_sent += n;
    }

    free(tcp_req);

    uint8_t len_hdr[2];
    int hdr_read = 0;
    while (hdr_read < 2) {
        int n = recv(sock, (char *)(len_hdr + hdr_read), 2 - hdr_read, 0);
        if (n <= 0) {
            closesocket(sock);
            return -1;
        }
        hdr_read += n;
    }

    uint16_t msg_len = (uint16_t)((len_hdr[0] << 8) | len_hdr[1]);
    if (msg_len == 0 || (int)msg_len > resp_cap) {
        closesocket(sock);
        return -1;
    }

    int recvd = 0;
    while (recvd < (int)msg_len) {
        int n = recv(sock, (char *)(resp_buf + recvd), (int)msg_len - recvd, 0);
        if (n <= 0) {
            closesocket(sock);
            return -1;
        }
        recvd += n;
    }

    QueryPerformanceCounter(&t1);
    closesocket(sock);

    if (rtt_ms) {
        *rtt_ms = elapsed_ms(t0, t1, freq);
    }
    return recvd;
}

/* Prints a single RR either in +short mode or dig tabular mode */
static void print_formatted_rr(
    const char *owner_name,
    uint16_t rtype,
    uint32_t ttl,
    const uint8_t *resp,
    size_t resp_len,
    size_t rdata_pos,
    uint16_t rdlen,
    int short_mode
) {
    if (rtype == DNS_TYPE_A && rdlen == 4) {
        struct in_addr addr;
        memcpy(&addr.s_addr, resp + rdata_pos, 4);
        if (short_mode) {
            printf("%s\n", inet_ntoa(addr));
        } else {
            printf("%s.\t%u\tIN\tA\t%s\n", owner_name, (unsigned int)ttl, inet_ntoa(addr));
        }
    } else if (rtype == DNS_TYPE_AAAA && rdlen == 16) {
        struct in6_addr addr6;
        memcpy(&addr6.s6_addr, resp + rdata_pos, 16);
        char ip6_str[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &addr6, ip6_str, sizeof(ip6_str));
        if (short_mode) {
            printf("%s\n", ip6_str);
        } else {
            printf("%s.\t%u\tIN\tAAAA\t%s\n", owner_name, (unsigned int)ttl, ip6_str);
        }
    } else if (rtype == DNS_TYPE_PTR || rtype == DNS_TYPE_CNAME || rtype == DNS_TYPE_NS) {
        const char *tname = (rtype == DNS_TYPE_PTR) ? "PTR" :
                            (rtype == DNS_TYPE_CNAME) ? "CNAME" : "NS";
        char target_name[512];
        if (read_dns_name(resp, resp_len, rdata_pos, target_name, sizeof(target_name), NULL)) {
            if (short_mode) {
                printf("%s.\n", target_name);
            } else {
                printf("%s.\t%u\tIN\t%s\t%s.\n", owner_name, (unsigned int)ttl, tname, target_name);
            }
        } else {
            fprintf(stderr, "Warning: failed to parse %s rdata at offset %zu (rdlen=%u)\n",
                    tname, rdata_pos, (unsigned int)rdlen);
        }
    } else if (rtype == DNS_TYPE_MX && rdlen >= 3) {
        uint16_t pref = (uint16_t)((resp[rdata_pos] << 8) | resp[rdata_pos + 1]);
        char mx_host[512];
        if (read_dns_name(resp, resp_len, rdata_pos + 2, mx_host, sizeof(mx_host), NULL)) {
            if (short_mode) {
                printf("%u %s.\n", (unsigned int)pref, mx_host);
            } else {
                printf("%s.\t%u\tIN\tMX\t%u %s.\n", owner_name, (unsigned int)ttl, (unsigned int)pref, mx_host);
            }
        }
    } else if (rtype == DNS_TYPE_TXT) {
        if (!short_mode) {
            printf("%s.\t%u\tIN\tTXT\t", owner_name, (unsigned int)ttl);
        }
        size_t tpos = rdata_pos;
        size_t tend = rdata_pos + rdlen;
        while (tpos < tend) {
            uint8_t slen = resp[tpos++];
            if (tpos + slen > tend) break;
            printf("\"%.*s\"%s", (int)slen, (const char *)(resp + tpos), (tpos + slen < tend) ? " " : "");
            tpos += slen;
        }
        printf("\n");
    } else if (rtype == DNS_TYPE_SOA) {
        char mname[512], rname[512];
        size_t after_mname = rdata_pos, after_rname = 0;
        if (read_dns_name(resp, resp_len, rdata_pos, mname, sizeof(mname), &after_mname) &&
            read_dns_name(resp, resp_len, after_mname, rname, sizeof(rname), &after_rname) &&
            after_rname + 20 <= rdata_pos + rdlen) {
            const uint8_t *p = resp + after_rname;
            uint32_t serial  = ((uint32_t)p[0]  << 24) | ((uint32_t)p[1]  << 16) | ((uint32_t)p[2]  << 8) | p[3];
            uint32_t refresh = ((uint32_t)p[4]  << 24) | ((uint32_t)p[5]  << 16) | ((uint32_t)p[6]  << 8) | p[7];
            uint32_t retry   = ((uint32_t)p[8]  << 24) | ((uint32_t)p[9]  << 16) | ((uint32_t)p[10] << 8) | p[11];
            uint32_t expire  = ((uint32_t)p[12] << 24) | ((uint32_t)p[13] << 16) | ((uint32_t)p[14] << 8) | p[15];
            uint32_t minimum = ((uint32_t)p[16] << 24) | ((uint32_t)p[17] << 16) | ((uint32_t)p[18] << 8) | p[19];
            if (short_mode) {
                printf("%s. %s. %u %u %u %u %u\n",
                       mname, rname,
                       (unsigned int)serial, (unsigned int)refresh, (unsigned int)retry,
                       (unsigned int)expire, (unsigned int)minimum);
            } else {
                printf("%s.\t%u\tIN\tSOA\t%s. %s. %u %u %u %u %u\n",
                       owner_name, (unsigned int)ttl, mname, rname,
                       (unsigned int)serial, (unsigned int)refresh, (unsigned int)retry,
                       (unsigned int)expire, (unsigned int)minimum);
            }
        }
    } else if (rtype == DNS_TYPE_SRV && rdlen >= 7) {
        uint16_t prio   = (uint16_t)((resp[rdata_pos] << 8) | resp[rdata_pos + 1]);
        uint16_t weight = (uint16_t)((resp[rdata_pos + 2] << 8) | resp[rdata_pos + 3]);
        uint16_t srv_port = (uint16_t)((resp[rdata_pos + 4] << 8) | resp[rdata_pos + 5]);
        char target_host[512];
        if (read_dns_name(resp, resp_len, rdata_pos + 6, target_host, sizeof(target_host), NULL)) {
            if (short_mode) {
                printf("%u %u %u %s.\n",
                       (unsigned int)prio, (unsigned int)weight, (unsigned int)srv_port, target_host);
            } else {
                printf("%s.\t%u\tIN\tSRV\t%u %u %u %s.\n",
                       owner_name, (unsigned int)ttl,
                       (unsigned int)prio, (unsigned int)weight, (unsigned int)srv_port, target_host);
            }
        }
    } else if (rtype == DNS_TYPE_CAA && rdlen >= 2) {
        uint8_t flags = resp[rdata_pos];
        uint8_t tag_len = resp[rdata_pos + 1];
        if ((size_t)2 + (size_t)tag_len <= (size_t)rdlen) {
            const char *tag_ptr = (const char *)(resp + rdata_pos + 2);
            size_t val_offset = rdata_pos + 2 + tag_len;
            size_t val_len = (size_t)rdlen - 2 - (size_t)tag_len;
            const char *val_ptr = (const char *)(resp + val_offset);
            if (short_mode) {
                printf("%u %.*s \"%.*s\"\n",
                       (unsigned int)flags, (int)tag_len, tag_ptr, (int)val_len, val_ptr);
            } else {
                printf("%s.\t%u\tIN\tCAA\t%u %.*s \"%.*s\"\n",
                       owner_name, (unsigned int)ttl,
                       (unsigned int)flags, (int)tag_len, tag_ptr, (int)val_len, val_ptr);
            }
        }
    } else if (rtype == DNS_TYPE_DS && rdlen >= 5) {
        uint16_t key_tag     = (uint16_t)((resp[rdata_pos] << 8) | resp[rdata_pos + 1]);
        uint8_t  algorithm   = resp[rdata_pos + 2];
        uint8_t  digest_type = resp[rdata_pos + 3];
        size_t   digest_len  = (size_t)rdlen - 4;
        const uint8_t *dig   = resp + rdata_pos + 4;

        if (!short_mode) {
            printf("%s.\t%u\tIN\tDS\t", owner_name, (unsigned int)ttl);
        }
        printf("%u %u %u ",
               (unsigned int)key_tag, (unsigned int)algorithm, (unsigned int)digest_type);
        for (size_t i = 0; i < digest_len; i++) {
            printf("%02X", (unsigned int)dig[i]);
        }
        printf("\n");
    } else if (rtype == DNS_TYPE_RRSIG && rdlen >= 19) {
        size_t rdata_end = rdata_pos + (size_t)rdlen;
        uint16_t type_covered = (uint16_t)((resp[rdata_pos] << 8) | resp[rdata_pos + 1]);
        uint8_t  algorithm    = resp[rdata_pos + 2];
        uint8_t  labels       = resp[rdata_pos + 3];
        uint32_t orig_ttl     = ((uint32_t)resp[rdata_pos + 4]  << 24) |
                                ((uint32_t)resp[rdata_pos + 5]  << 16) |
                                ((uint32_t)resp[rdata_pos + 6]  << 8)  |
                                (uint32_t)resp[rdata_pos + 7];
        uint32_t sig_exp      = ((uint32_t)resp[rdata_pos + 8]  << 24) |
                                ((uint32_t)resp[rdata_pos + 9]  << 16) |
                                ((uint32_t)resp[rdata_pos + 10] << 8)  |
                                (uint32_t)resp[rdata_pos + 11];
        uint32_t sig_inc      = ((uint32_t)resp[rdata_pos + 12] << 24) |
                                ((uint32_t)resp[rdata_pos + 13] << 16) |
                                ((uint32_t)resp[rdata_pos + 14] << 8)  |
                                (uint32_t)resp[rdata_pos + 15];
        uint16_t key_tag      = (uint16_t)((resp[rdata_pos + 16] << 8) | resp[rdata_pos + 17]);

        char signer_name[512];
        size_t after_signer = rdata_pos + 18;
        if (read_dns_name(resp, resp_len, rdata_pos + 18, signer_name, sizeof(signer_name), &after_signer) &&
            after_signer < rdata_end) {
            size_t sig_len = rdata_end - after_signer;
            size_t b64_cap = ((sig_len + 2) / 3) * 4 + 1;
            char *sig_b64  = (char *)malloc(b64_cap);
            char cov_buf[32];
            const char *cov_label = rrtype_label(type_covered, cov_buf, sizeof(cov_buf));
            if (sig_b64) {
                base64_encode(resp + after_signer, sig_len, sig_b64, b64_cap);
                if (short_mode) {
                    printf("%s %u %u %u %u %u %u %s. %s\n",
                           cov_label,
                           (unsigned int)algorithm,
                           (unsigned int)labels,
                           (unsigned int)orig_ttl,
                           (unsigned int)sig_exp,
                           (unsigned int)sig_inc,
                           (unsigned int)key_tag,
                           signer_name,
                           sig_b64);
                } else {
                    printf("%s.\t%u\tIN\tRRSIG\t%s %u %u %u %u %u %u %s. %s\n",
                           owner_name,
                           (unsigned int)ttl,
                           cov_label,
                           (unsigned int)algorithm,
                           (unsigned int)labels,
                           (unsigned int)orig_ttl,
                           (unsigned int)sig_exp,
                           (unsigned int)sig_inc,
                           (unsigned int)key_tag,
                           signer_name,
                           sig_b64);
                }
                free(sig_b64);
            }
        }
    } else if (rtype == DNS_TYPE_DNSKEY && rdlen >= 5) {
        uint16_t flags     = (uint16_t)((resp[rdata_pos] << 8) | resp[rdata_pos + 1]);
        uint8_t  protocol  = resp[rdata_pos + 2];
        uint8_t  algorithm = resp[rdata_pos + 3];
        size_t   key_len   = (size_t)rdlen - 4;
        size_t   b64_cap   = ((key_len + 2) / 3) * 4 + 1;
        char    *key_b64   = (char *)malloc(b64_cap);

        if (key_b64) {
            base64_encode(resp + rdata_pos + 4, key_len, key_b64, b64_cap);
            if (short_mode) {
                printf("%u %u %u %s\n",
                       (unsigned int)flags, (unsigned int)protocol, (unsigned int)algorithm, key_b64);
            } else {
                printf("%s.\t%u\tIN\tDNSKEY\t%u %u %u %s\n",
                       owner_name, (unsigned int)ttl,
                       (unsigned int)flags, (unsigned int)protocol, (unsigned int)algorithm, key_b64);
            }
            free(key_b64);
        }
    } else if (rtype == DNS_TYPE_TSIG && rdlen >= 11) {
        size_t rdata_end = rdata_pos + (size_t)rdlen;
        char alg_name[512];
        size_t pos = rdata_pos;

        if (read_dns_name(resp, resp_len, rdata_pos, alg_name, sizeof(alg_name), &pos) &&
            pos + 10 <= rdata_end) {
            uint64_t time_signed =
                ((uint64_t)resp[pos]     << 40) |
                ((uint64_t)resp[pos + 1] << 32) |
                ((uint64_t)resp[pos + 2] << 24) |
                ((uint64_t)resp[pos + 3] << 16) |
                ((uint64_t)resp[pos + 4] << 8)  |
                (uint64_t)resp[pos + 5];
            uint16_t fudge    = (uint16_t)((resp[pos + 6] << 8) | resp[pos + 7]);
            uint16_t mac_size = (uint16_t)((resp[pos + 8] << 8) | resp[pos + 9]);
            pos += 10;

            if (pos + (size_t)mac_size + 6 <= rdata_end) {
                const uint8_t *mac_ptr = resp + pos;
                pos += (size_t)mac_size;

                uint16_t orig_id    = (uint16_t)((resp[pos] << 8) | resp[pos + 1]);
                uint16_t tsig_err   = (uint16_t)((resp[pos + 2] << 8) | resp[pos + 3]);
                uint16_t other_len  = (uint16_t)((resp[pos + 4] << 8) | resp[pos + 5]);
                pos += 6;

                size_t mac_b64_cap = (((size_t)mac_size + 2) / 3) * 4 + 1;
                char *mac_b64 = (char *)malloc(mac_b64_cap);
                char err_buf[16];
                const char *err_str = tsig_error_name(tsig_err, err_buf, sizeof(err_buf));

                if (mac_b64) {
                    base64_encode(mac_ptr, (size_t)mac_size, mac_b64, mac_b64_cap);
                    if (short_mode) {
                        printf("%s. %llu %u %u %s %u %s %u\n",
                               alg_name,
                               (unsigned long long)time_signed,
                               (unsigned int)fudge,
                               (unsigned int)mac_size,
                               mac_b64,
                               (unsigned int)orig_id,
                               err_str,
                               (unsigned int)other_len);
                    } else {
                        printf("%s.\t%u\tANY\tTSIG\t%s. %llu %u %u %s %u %s %u",
                               owner_name,
                               (unsigned int)ttl,
                               alg_name,
                               (unsigned long long)time_signed,
                               (unsigned int)fudge,
                               (unsigned int)mac_size,
                               mac_b64,
                               (unsigned int)orig_id,
                               err_str,
                               (unsigned int)other_len);
                        if (other_len > 0 && pos + (size_t)other_len <= rdata_end) {
                            printf(" ");
                            for (uint16_t oi = 0; oi < other_len; oi++) {
                                printf("%02X", (unsigned int)resp[pos + oi]);
                            }
                        }
                        printf("\n");
                    }
                    free(mac_b64);
                }
            }
        }
    } else {
        if (short_mode) {
            printf("TYPE%u\n", (unsigned int)rtype);
        } else {
            printf("%s.\t%u\tIN\tTYPE%u\n", owner_name, (unsigned int)ttl, (unsigned int)rtype);
        }
    }
}

/* Skips past the question section and returns byte offset of answer section */
static size_t skip_question_section(const uint8_t *resp, size_t resp_len, uint16_t qdcount) {
    size_t pos = 12;
    char q_name[512];
    for (uint16_t i = 0; i < qdcount; i++) {
        size_t next_pos = pos;
        if (!read_dns_name(resp, resp_len, pos, q_name, sizeof(q_name), &next_pos)) {
            break;
        }
        if (next_pos + 4 > resp_len) {
            break;
        }
        pos = next_pos + 4;
    }
    return pos;
}

static size_t print_wire_section_records(
    const uint8_t *resp,
    size_t resp_len,
    size_t start_offset,
    uint16_t count,
    const char *section_title,
    int short_mode
) {
    size_t pos = start_offset;
    if (!short_mode && count > 0 && section_title) {
        printf("%s\n", section_title);
    }

    char name_buf[512];
    for (uint16_t i = 0; i < count; i++) {
        size_t next_pos = pos;
        if (!read_dns_name(resp, resp_len, pos, name_buf, sizeof(name_buf), &next_pos)) {
            break;
        }
        if (next_pos + 10 > resp_len) {
            break;
        }

        uint16_t rtype = (uint16_t)((resp[next_pos] << 8) | resp[next_pos + 1]);
        uint32_t ttl   = ((uint32_t)resp[next_pos + 4] << 24) |
                         ((uint32_t)resp[next_pos + 5] << 16) |
                         ((uint32_t)resp[next_pos + 6] << 8)  |
                         (uint32_t)resp[next_pos + 7];
        uint16_t rdlen = (uint16_t)((resp[next_pos + 8] << 8) | resp[next_pos + 9]);
        size_t rdata_pos = next_pos + 10;

        if (rdata_pos + rdlen > resp_len) {
            break;
        }

        print_formatted_rr(name_buf, rtype, ttl, resp, resp_len, rdata_pos, rdlen, short_mode);
        pos = rdata_pos + rdlen;
    }

    if (!short_mode && count > 0 && section_title) {
        printf("\n");
    }
    return pos;
}

/* Looks up an IPv4 (or fallback IPv6) address for ns_name from additional records or fallback resolver */
static int resolve_ns_addr(
    const char *ns_name,
    const uint8_t *resp,
    size_t resp_len,
    size_t auth_start,
    uint16_t nscount,
    uint16_t arcount,
    const char *fallback_resolver_ip,
    uint16_t port,
    int tcp_mode,
    char *out_ip,
    size_t out_len
) {
    size_t pos = auth_start;
    char name_buf[512];
    char fallback_v6[INET6_ADDRSTRLEN] = {0};

    for (uint16_t i = 0; i < nscount; i++) {
        size_t next_pos = pos;
        if (!read_dns_name(resp, resp_len, pos, name_buf, sizeof(name_buf), &next_pos)) return 0;
        if (next_pos + 10 > resp_len) return 0;
        uint16_t rdlen = (uint16_t)((resp[next_pos + 8] << 8) | resp[next_pos + 9]);
        if (next_pos + 10 + rdlen > resp_len) return 0;
        pos = next_pos + 10 + rdlen;
    }

    for (uint16_t i = 0; i < arcount; i++) {
        size_t next_pos = pos;
        if (!read_dns_name(resp, resp_len, pos, name_buf, sizeof(name_buf), &next_pos)) break;
        if (next_pos + 10 > resp_len) break;
        uint16_t rtype = (uint16_t)((resp[next_pos] << 8) | resp[next_pos + 1]);
        uint16_t rdlen = (uint16_t)((resp[next_pos + 8] << 8) | resp[next_pos + 9]);
        size_t rdata_pos = next_pos + 10;
        if (rdata_pos + rdlen > resp_len) break;

        if (_stricmp(name_buf, ns_name) == 0) {
            if (rtype == DNS_TYPE_A && rdlen == 4) {
                struct in_addr addr;
                memcpy(&addr.s_addr, resp + rdata_pos, 4);
                snprintf(out_ip, out_len, "%s", inet_ntoa(addr));
                return 1;
            }
            if (rtype == DNS_TYPE_AAAA && rdlen == 16 && fallback_v6[0] == '\0') {
                struct in6_addr addr6;
                memcpy(&addr6.s6_addr, resp + rdata_pos, 16);
                inet_ntop(AF_INET6, &addr6, fallback_v6, sizeof(fallback_v6));
            }
        }
        pos = rdata_pos + rdlen;
    }

    if (fallback_resolver_ip && fallback_resolver_ip[0] != '\0') {
        char clean_ip[INET6_ADDRSTRLEN];
        snprintf(clean_ip, sizeof(clean_ip), "%s", fallback_resolver_ip);
        char *pct = strchr(clean_ip, '%');
        if (pct) *pct = '\0';

        int raf = AF_UNSPEC;
        struct in_addr raddr4;
        struct in6_addr raddr6;
        const void *raddr_ptr = NULL;

        if (inet_pton(AF_INET, clean_ip, &raddr4) == 1) {
            raf = AF_INET;
            raddr_ptr = &raddr4;
        } else if (inet_pton(AF_INET6, clean_ip, &raddr6) == 1) {
            raf = AF_INET6;
            raddr_ptr = &raddr6;
        }

        if (raddr_ptr) {
            const WORD qtypes[2] = { DNS_TYPE_A, DNS_TYPE_AAAA };
            for (int qi = 0; qi < 2; qi++) {
                uint8_t qpkt[512], rbuf[2048];
                int qlen = build_dns_query_packet_ex(ns_name, qtypes[qi], 0xBEEF, 1, qpkt, sizeof(qpkt));
                if (qlen <= 0) continue;

                int rlen = -1;
                if (tcp_mode) {
                    rlen = send_tcp_dns(raf, raddr_ptr, port, qpkt, qlen, rbuf, sizeof(rbuf), NULL);
                } else {
                    rlen = send_udp_dns(raf, raddr_ptr, port, qpkt, qlen, rbuf, sizeof(rbuf), NULL);
                    if (rlen >= 12 && (rbuf[2] & 0x02)) {
                        int tlen = send_tcp_dns(raf, raddr_ptr, port, qpkt, qlen, rbuf, sizeof(rbuf), NULL);
                        if (tlen >= 12) rlen = tlen;
                    }
                }

                if (rlen >= 12) {
                    uint16_t qdc = (uint16_t)((rbuf[4] << 8) | rbuf[5]);
                    uint16_t anc = (uint16_t)((rbuf[6] << 8) | rbuf[7]);
                    size_t p = skip_question_section(rbuf, (size_t)rlen, qdc);
                    for (uint16_t i = 0; i < anc; i++) {
                        size_t np = p;
                        if (!read_dns_name(rbuf, (size_t)rlen, p, name_buf, sizeof(name_buf), &np)) break;
                        if (np + 10 > (size_t)rlen) break;
                        uint16_t rt = (uint16_t)((rbuf[np] << 8) | rbuf[np + 1]);
                        uint16_t rl = (uint16_t)((rbuf[np + 8] << 8) | rbuf[np + 9]);
                        size_t dp = np + 10;
                        if (dp + rl > (size_t)rlen) break;
                        if (rt == DNS_TYPE_A && rl == 4) {
                            struct in_addr addr;
                            memcpy(&addr.s_addr, rbuf + dp, 4);
                            snprintf(out_ip, out_len, "%s", inet_ntoa(addr));
                            return 1;
                        }
                        if (rt == DNS_TYPE_AAAA && rl == 16 && fallback_v6[0] == '\0') {
                            struct in6_addr addr6;
                            memcpy(&addr6.s6_addr, rbuf + dp, 16);
                            inet_ntop(AF_INET6, &addr6, fallback_v6, sizeof(fallback_v6));
                        }
                        p = dp + rl;
                    }
                }
            }
        }
    }

    if (fallback_v6[0] != '\0') {
        snprintf(out_ip, out_len, "%s", fallback_v6);
        return 1;
    }

    return 0;
}

/* Performs iterative +trace resolution starting from root servers */
static int run_trace_query(
    const char *qname,
    WORD qtype,
    const char *qtype_label,
    const char *fallback_resolver_ip,
    uint16_t port,
    int short_mode,
    int tcp_mode
) {
    char current_server_name[256];
    char current_server_ip[INET6_ADDRSTRLEN];
    int current_af = AF_INET;
    struct in_addr addr4;
    struct in6_addr addr6;

    snprintf(current_server_name, sizeof(current_server_name), "%s", ROOT_HINTS[0].name);
    snprintf(current_server_ip, sizeof(current_server_ip), "%s", ROOT_HINTS[0].ipv4);

    if (!short_mode) {
        printf("\n; <<>> mdig %s +trace <<>> %s %s\n", MDIG_VERSION, qname, qtype_label);
        printf(";; global options: +cmd +trace\n");
    }

    for (int hop = 0; hop < 16; hop++) {
        const void *saddr_ptr = NULL;
        if (inet_pton(AF_INET, current_server_ip, &addr4) == 1) {
            current_af = AF_INET;
            saddr_ptr = &addr4;
        } else if (inet_pton(AF_INET6, current_server_ip, &addr6) == 1) {
            current_af = AF_INET6;
            saddr_ptr = &addr6;
        } else {
            break;
        }

        uint8_t req[512], resp[65535];
        double rtt_ms = 0.0;
        const char *proto_used = tcp_mode ? "TCP" : "UDP";
        uint16_t tx_id = (uint16_t)((GetTickCount() + (DWORD)hop) & 0xFFFF);
        int req_len = build_dns_query_packet_ex(qname, qtype, tx_id, 0, req, sizeof(req));
        if (req_len <= 0) return 1;

        int recv_len = -1;
        if (tcp_mode) {
            recv_len = send_tcp_dns(current_af, saddr_ptr, port, req, req_len, resp, sizeof(resp), &rtt_ms);
        } else {
            recv_len = send_udp_dns(current_af, saddr_ptr, port, req, req_len, resp, sizeof(resp), &rtt_ms);
            if (recv_len >= 12 && (resp[2] & 0x02)) {
                int tcp_len = send_tcp_dns(current_af, saddr_ptr, port, req, req_len, resp, sizeof(resp), &rtt_ms);
                if (tcp_len >= 12) {
                    recv_len = tcp_len;
                    proto_used = "TCP";
                }
            }
        }

        if (recv_len < 12) {
            if (!short_mode) {
                printf(";; timed out waiting for response from %s(%s)\n",
                       current_server_name, current_server_ip);
            }
            return 1;
        }

        uint16_t qdcount = (uint16_t)((resp[4] << 8) | resp[5]);
        uint16_t ancount = (uint16_t)((resp[6] << 8) | resp[7]);
        uint16_t nscount = (uint16_t)((resp[8] << 8) | resp[9]);
        uint16_t arcount = (uint16_t)((resp[10] << 8) | resp[11]);

        size_t ans_pos = skip_question_section(resp, (size_t)recv_len, qdcount);
        size_t after_ans = ans_pos;
        char name_buf[512];

        for (uint16_t i = 0; i < ancount; i++) {
            size_t np = after_ans;
            if (!read_dns_name(resp, (size_t)recv_len, after_ans, name_buf, sizeof(name_buf), &np)) break;
            if (np + 10 > (size_t)recv_len) break;
            uint16_t rl = (uint16_t)((resp[np + 8] << 8) | resp[np + 9]);
            if (np + 10 + rl > (size_t)recv_len) break;
            after_ans = np + 10 + rl;
        }

        size_t auth_start = after_ans;
        size_t after_auth = auth_start;
        char next_ns_name[512] = {0};

        for (uint16_t i = 0; i < nscount; i++) {
            size_t np = after_auth;
            if (!read_dns_name(resp, (size_t)recv_len, after_auth, name_buf, sizeof(name_buf), &np)) break;
            if (np + 10 > (size_t)recv_len) break;
            uint16_t rt = (uint16_t)((resp[np] << 8) | resp[np + 1]);
            uint16_t rl = (uint16_t)((resp[np + 8] << 8) | resp[np + 9]);
            size_t dp = np + 10;
            if (dp + rl > (size_t)recv_len) break;

            if (rt == DNS_TYPE_NS && next_ns_name[0] == '\0') {
                read_dns_name(resp, (size_t)recv_len, dp, next_ns_name, sizeof(next_ns_name), NULL);
            }
            after_auth = dp + rl;
        }

        if (!short_mode) {
            if (ancount > 0) {
                print_wire_section_records(resp, (size_t)recv_len, ans_pos, ancount, NULL, 0);
            } else if (nscount > 0) {
                print_wire_section_records(resp, (size_t)recv_len, auth_start, nscount, NULL, 0);
            }
            printf(";; Received %d bytes from %s(%s) in %.0f ms (%s)\n\n",
                   recv_len, current_server_ip, current_server_name, rtt_ms, proto_used);
        } else if (ancount > 0) {
            print_wire_section_records(resp, (size_t)recv_len, ans_pos, ancount, NULL, 1);
        }

        if (ancount > 0) {
            return 0;
        }

        if (next_ns_name[0] == '\0') {
            break;
        }

        char next_ip[INET6_ADDRSTRLEN] = {0};
        if (!resolve_ns_addr(next_ns_name, resp, (size_t)recv_len, auth_start,
                             nscount, arcount, fallback_resolver_ip, port, tcp_mode,
                             next_ip, sizeof(next_ip))) {
            break;
        }

        snprintf(current_server_name, sizeof(current_server_name), "%s", next_ns_name);
        snprintf(current_server_ip, sizeof(current_server_ip), "%s", next_ip);
    }

    return 1;
}

static int run_dig_query(
    int af,
    const void *server_addr,
    const char *server_str,
    int is_auto_server,
    uint16_t port,
    const char *qname,
    WORD qtype,
    const char *qtype_label,
    int short_mode,
    int tcp_mode
) {
    uint8_t req_buf[512];
    uint16_t tx_id = (uint16_t)(GetTickCount() & 0xFFFF);
    int req_len = build_dns_query_packet_ex(qname, qtype, tx_id, 1, req_buf, sizeof(req_buf));
    if (req_len <= 0) {
        fprintf(stderr, "Failed to build DNS query packet.\n");
        return 1;
    }

    uint8_t resp[65535];
    double rtt_ms = 0.0;
    const char *proto_used = tcp_mode ? "TCP" : "UDP";
    int recv_len = -1;

    if (tcp_mode) {
        recv_len = send_tcp_dns(af, server_addr, port, req_buf, req_len, resp, sizeof(resp), &rtt_ms);
    } else {
        recv_len = send_udp_dns(af, server_addr, port, req_buf, req_len, resp, sizeof(resp), &rtt_ms);
        if (recv_len >= 12 && (resp[2] & 0x02)) {
            int tcp_len = send_tcp_dns(af, server_addr, port, req_buf, req_len, resp, sizeof(resp), &rtt_ms);
            if (tcp_len >= 12) {
                recv_len = tcp_len;
                proto_used = "TCP";
            }
        }
    }

    if (recv_len < 12) {
        fprintf(stderr, "Error: connection timed out or server %s#%u could not be reached.\n",
                server_str, (unsigned int)port);
        return 1;
    }

    uint8_t rcode = (uint8_t)(resp[3] & 0x0F);
    uint16_t qdcount = (uint16_t)((resp[4] << 8) | resp[5]);
    uint16_t ancount = (uint16_t)((resp[6] << 8) | resp[7]);
    uint16_t nscount = (uint16_t)((resp[8] << 8) | resp[9]);
    uint16_t arcount = (uint16_t)((resp[10] << 8) | resp[11]);

    size_t pos = skip_question_section(resp, (size_t)recv_len, qdcount);

    if (short_mode) {
        print_wire_section_records(resp, (size_t)recv_len, pos, ancount, NULL, 1);
        return (rcode == 0) ? 0 : 1;
    }

    uint16_t resp_id = (uint16_t)((resp[0] << 8) | resp[1]);
    uint8_t qr       = (uint8_t)((resp[2] >> 7) & 0x01);
    uint8_t opcode   = (uint8_t)((resp[2] >> 3) & 0x0F);
    uint8_t aa       = (uint8_t)((resp[2] >> 2) & 0x01);
    uint8_t tc       = (uint8_t)((resp[2] >> 1) & 0x01);
    uint8_t rd       = (uint8_t)(resp[2] & 0x01);
    uint8_t ra       = (uint8_t)((resp[3] >> 7) & 0x01);
    uint8_t z_bit    = (uint8_t)((resp[3] >> 6) & 0x01);
    uint8_t ad       = (uint8_t)((resp[3] >> 5) & 0x01);
    uint8_t cd       = (uint8_t)((resp[3] >> 4) & 0x01);

    char flags_buf[128] = {0};
    if (qr)    strncat(flags_buf, "qr ", sizeof(flags_buf) - strlen(flags_buf) - 1);
    if (aa)    strncat(flags_buf, "aa ", sizeof(flags_buf) - strlen(flags_buf) - 1);
    if (tc)    strncat(flags_buf, "tc ", sizeof(flags_buf) - strlen(flags_buf) - 1);
    if (rd)    strncat(flags_buf, "rd ", sizeof(flags_buf) - strlen(flags_buf) - 1);
    if (ra)    strncat(flags_buf, "ra ", sizeof(flags_buf) - strlen(flags_buf) - 1);
    if (z_bit) strncat(flags_buf, "z ",  sizeof(flags_buf) - strlen(flags_buf) - 1);
    if (ad)    strncat(flags_buf, "ad ", sizeof(flags_buf) - strlen(flags_buf) - 1);
    if (cd)    strncat(flags_buf, "cd ", sizeof(flags_buf) - strlen(flags_buf) - 1);
    size_t flen = strlen(flags_buf);
    if (flen > 0 && flags_buf[flen - 1] == ' ') flags_buf[flen - 1] = '\0';

    time_t now = time(NULL);
    struct tm tm_local;
    char when_buf[64] = "unknown";
    if (localtime_s(&tm_local, &now) == 0) {
        strftime(when_buf, sizeof(when_buf), "%a %b %d %H:%M:%S %Y", &tm_local);
    }

    printf("\n; <<>> mdig %s <<>> %s %s\n", MDIG_VERSION, qname, qtype_label);
    printf(";; global options: +cmd\n");
    printf(";; Got answer:\n");
    printf(";; ->>HEADER<<- opcode: %s, status: %s, id: %u\n",
           opcode_name(opcode), rcode_name(rcode), (unsigned int)resp_id);
    printf(";; flags: %s; QUERY: %u, ANSWER: %u, AUTHORITY: %u, ADDITIONAL: %u\n\n",
           flags_buf,
           (unsigned int)qdcount,
           (unsigned int)ancount,
           (unsigned int)nscount,
           (unsigned int)arcount);

    if (qdcount > 0) {
        printf(";; QUESTION SECTION:\n");
        printf(";%s.\t\t\tIN\t%s\n\n", qname, qtype_label);
    }

    pos = print_wire_section_records(resp, (size_t)recv_len, pos, ancount, ";; ANSWER SECTION:", 0);
    pos = print_wire_section_records(resp, (size_t)recv_len, pos, nscount, ";; AUTHORITY SECTION:", 0);
    (void)print_wire_section_records(resp, (size_t)recv_len, pos, arcount, ";; ADDITIONAL SECTION:", 0);

    printf(";; Query time: %.1f msec\n", rtt_ms);
    printf(";; SERVER: %s#%u(%s%s) (%s)\n",
           server_str, (unsigned int)port, server_str, is_auto_server ? ", auto" : "", proto_used);
    printf(";; WHEN: %s\n", when_buf);
    printf(";; MSG SIZE  rcvd: %d\n\n", recv_len);

    return (rcode == 0) ? 0 : 1;
}

static void print_version(void) {
    printf("mdig %s\n\n", MDIG_VERSION);
    printf("Hard-coded Root Hint Servers (%zu):\n", (size_t)ROOT_HINT_COUNT);
    for (size_t i = 0; i < ROOT_HINT_COUNT; i++) {
        printf("  %-20s  IPv4: %-15s  IPv6: %s\n",
               ROOT_HINTS[i].name, ROOT_HINTS[i].ipv4, ROOT_HINTS[i].ipv6);
    }
}

static void print_help(const char *prog) {
    printf(
        "A dig-like DNS lookup utility for MSYS2 / Windows.\n"
        "mdig %s\n\n"
        "Usage: %s [@server] [-p <port>] [+short] [+tcp] [+trace] [-x <ipv4|ipv6> | <name> [TYPE]]\n"
        "       %s -h | --help | -v | --version\n\n"
        "Arguments & Options:\n"
        "  @server          Query a specific DNS server (IPv4 or IPv6). Defaults to\n"
        "                   an active DNS server from Windows adapters (IPv6 preferred).\n"
        "  -p <port>        Destination UDP/TCP port (default: 53).\n"
        "  -x <ipv4|ipv6>   Reverse DNS lookup (builds *.in-addr.arpa or *.ip6.arpa PTR).\n"
        "  <name>           Domain or host name to query.\n"
        "  [TYPE]           Query record type (default: A).\n"
        "  +short           Print concise answer values only (one per line).\n"
        "  +tcp             Use TCP transport directly instead of UDP.\n"
        "  +trace           Trace delegation iteratively from root servers.\n"
        "  -h, --help       Show this help message and exit.\n"
        "  -v, --version    Print version information and hard-coded root hint servers, then exit.\n\n"
        "Supported Record Types:\n"
        "  A, AAAA, PTR, MX, TXT, NS, CNAME, SOA, SRV, CAA, DS, RRSIG, DNSKEY, TSIG\n\n"
        "Examples:\n"
        "  %s example.com\n"
        "  %s example.com SOA\n"
        "  %s @1.1.1.1 example.com MX +short\n"
        "  %s @1.1.1.1 example.com A +tcp\n"
        "  %s @127.0.0.1 -p 5353 example.com A\n"
        "  %s @2606:4700:4700::1111 example.com AAAA\n"
        "  %s -x 8.8.8.8\n"
        "  %s example.com NS +trace\n",
        MDIG_VERSION,
        prog, prog,
        prog, prog, prog, prog, prog, prog, prog, prog
    );
}

int main(int argc, char **argv) {
    char server_str[INET6_ADDRSTRLEN] = {0};
    int has_server = 0;
    int detected_af = AF_UNSPEC;
    uint16_t port = 53;
    int reverse_mode = 0;
    int short_mode = 0;
    int tcp_mode = 0;
    int trace_mode = 0;
    const char *target = NULL;
    const char *qtype_str = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_help(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--version") == 0) {
            print_version();
            return 0;
        } else if (strcmp(argv[i], "+short") == 0) {
            short_mode = 1;
        } else if (strcmp(argv[i], "+tcp") == 0) {
            tcp_mode = 1;
        } else if (strcmp(argv[i], "+trace") == 0) {
            trace_mode = 1;
        } else if (strcmp(argv[i], "-p") == 0) {
            if (i + 1 >= argc || !parse_port(argv[++i], &port)) {
                fprintf(stderr, "Invalid port number.\n");
                return 1;
            }
        } else if (argv[i][0] == '@') {
            snprintf(server_str, sizeof(server_str), "%s", argv[i] + 1);
            has_server = 1;
        } else if (strcmp(argv[i], "-x") == 0) {
            reverse_mode = 1;
            if (i + 1 < argc) {
                target = argv[++i];
            }
        } else if (!target) {
            target = argv[i];
        } else if (!qtype_str) {
            qtype_str = argv[i];
        }
    }

    if (!target) {
        print_help(argv[0]);
        return 1;
    }

    if (!has_server) {
        if (!get_preferred_dns_server(server_str, sizeof(server_str), &detected_af)) {
            fprintf(stderr, "Error: no active IPv6 or IPv4 DNS server found on Windows adapters.\n");
            return 1;
        }
    } else if (server_str[0] == '\0') {
        fprintf(stderr, "Error: no DNS server specified after '@'.\n");
        return 1;
    }

    char qname[512];
    WORD qtype;
    const char *qtype_label;

    if (reverse_mode) {
        if (!build_ptr_name(target, qname, sizeof(qname))) {
            fprintf(stderr, "Invalid IPv4 or IPv6 address for -x: %s\n", target);
            return 1;
        }
        qtype = DNS_TYPE_PTR;
        qtype_label = "PTR";
    } else {
        snprintf(qname, sizeof(qname), "%s", target);
        qtype = parse_qtype(qtype_str);
        qtype_label = qtype_str ? qtype_str : "A";
    }

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed.\n");
        return 1;
    }

    int exit_code = 1;

    if (trace_mode) {
        exit_code = run_trace_query(qname, qtype, qtype_label, server_str, port, short_mode, tcp_mode);
    } else {
        char clean_ip[INET6_ADDRSTRLEN];
        snprintf(clean_ip, sizeof(clean_ip), "%s", server_str);
        char *pct = strchr(clean_ip, '%');
        if (pct) *pct = '\0';

        struct in_addr saddr4;
        struct in6_addr saddr6;

        if ((detected_af == AF_INET6 || has_server) && inet_pton(AF_INET6, clean_ip, &saddr6) == 1) {
            exit_code = run_dig_query(AF_INET6, &saddr6, server_str, !has_server, port,
                                      qname, qtype, qtype_label, short_mode, tcp_mode);
        } else if (inet_pton(AF_INET, clean_ip, &saddr4) == 1) {
            exit_code = run_dig_query(AF_INET, &saddr4, server_str, !has_server, port,
                                      qname, qtype, qtype_label, short_mode, tcp_mode);
        } else {
            fprintf(stderr, "Error: invalid DNS server address '%s'.\n", server_str);
            exit_code = 1;
        }
    }

    WSACleanup();
    return exit_code;
}
