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
#include <ctype.h>

/* On MinGW-w64 (MSYS2 UCRT64), the TXT record type is defined as DNS_TYPE_TEXT */
#ifndef DNS_TYPE_TXT
#define DNS_TYPE_TXT DNS_TYPE_TEXT
#endif

/*
 * Retrieves the first active IPv4 DNS server configured on an operational network adapter.
 * Returns 1 on success and writes the IP string into out_ip, otherwise returns 0.
 */
static int get_active_dns_ipv4(char *out_ip, size_t out_len) {
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_UNICAST;
    ULONG size = 0;

    if (GetAdaptersAddresses(AF_INET, flags, NULL, NULL, &size) != ERROR_BUFFER_OVERFLOW) {
        return 0;
    }

    PIP_ADAPTER_ADDRESSES adapters = (PIP_ADAPTER_ADDRESSES)malloc(size);
    if (!adapters) return 0;

    int found = 0;
    if (GetAdaptersAddresses(AF_INET, flags, NULL, adapters, &size) == NO_ERROR) {
        for (PIP_ADAPTER_ADDRESSES curr = adapters; curr != NULL; curr = curr->Next) {
            if (curr->OperStatus != IfOperStatusUp) continue;

            for (PIP_ADAPTER_DNS_SERVER_ADDRESS dns = curr->FirstDnsServerAddress;
                 dns != NULL; dns = dns->Next) {
                if (dns->Address.lpSockaddr && dns->Address.lpSockaddr->sa_family == AF_INET) {
                    struct sockaddr_in *sa = (struct sockaddr_in *)dns->Address.lpSockaddr;
                    char buf[INET_ADDRSTRLEN];
                    if (inet_ntop(AF_INET, &sa->sin_addr, buf, sizeof(buf))) {
                        /* Skip loopback 127.x.x.x if a subsequent DNS server is available */
                        if (strncmp(buf, "127.", 4) == 0 && dns->Next != NULL) continue;
                        snprintf(out_ip, out_len, "%s", buf);
                        found = 1;
                        break;
                    }
                }
            }
            if (found) break;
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

    /* IPv4 -> d.c.b.a.in-addr.arpa */
    if (inet_pton(AF_INET, ip_str, &v4) == 1) {
        const unsigned char *b = (const unsigned char *)&v4.s_addr;
        int n = snprintf(out_ptr, out_len, "%u.%u.%u.%u.in-addr.arpa", b[3], b[2], b[1], b[0]);
        return (n > 0 && (size_t)n < out_len) ? 1 : 0;
    }

    /* IPv6 -> 32 reversed hex nibbles + .ip6.arpa */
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

/* Maps a record type string (e.g., "A", "AAAA", "PTR") to its DNS_TYPE_* constant */
static WORD parse_qtype(const char *t) {
    if (!t) return DNS_TYPE_A;
    if (_stricmp(t, "A") == 0) return DNS_TYPE_A;
    if (_stricmp(t, "AAAA") == 0) return DNS_TYPE_AAAA;
    if (_stricmp(t, "PTR") == 0) return DNS_TYPE_PTR;
    if (_stricmp(t, "MX") == 0) return DNS_TYPE_MX;
    if (_stricmp(t, "TXT") == 0) return DNS_TYPE_TXT;
    if (_stricmp(t, "NS") == 0) return DNS_TYPE_NS;
    if (_stricmp(t, "CNAME") == 0) return DNS_TYPE_CNAME;
    if (_stricmp(t, "SOA") == 0) return DNS_TYPE_SOA;
    return DNS_TYPE_A;
}

/* Prints DNS records returned by DnsQuery_A in a compact tabular format */
static void print_records(PDNS_RECORD rec) {
    for (PDNS_RECORD r = rec; r != NULL; r = r->pNext) {
        switch (r->wType) {
            case DNS_TYPE_A: {
                struct in_addr addr;
                addr.s_addr = r->Data.A.IpAddress;
                printf("%s\t%lu\tIN\tA\t%s\n", r->pName, (unsigned long)r->dwTtl, inet_ntoa(addr));
                break;
            }
            case DNS_TYPE_AAAA: {
                char ip6[INET6_ADDRSTRLEN];
                inet_ntop(AF_INET6, &r->Data.AAAA.Ip6Address, ip6, sizeof(ip6));
                printf("%s\t%lu\tIN\tAAAA\t%s\n", r->pName, (unsigned long)r->dwTtl, ip6);
                break;
            }
            case DNS_TYPE_PTR:
                printf("%s\t%lu\tIN\tPTR\t%s\n", r->pName, (unsigned long)r->dwTtl, r->Data.PTR.pNameHost);
                break;
            case DNS_TYPE_CNAME:
                printf("%s\t%lu\tIN\tCNAME\t%s\n", r->pName, (unsigned long)r->dwTtl, r->Data.CNAME.pNameHost);
                break;
            case DNS_TYPE_NS:
                printf("%s\t%lu\tIN\tNS\t%s\n", r->pName, (unsigned long)r->dwTtl, r->Data.NS.pNameHost);
                break;
            case DNS_TYPE_MX:
                printf("%s\t%lu\tIN\tMX\t%u %s\n", r->pName, (unsigned long)r->dwTtl, r->Data.MX.wPreference, r->Data.MX.pNameExchange);
                break;
            case DNS_TYPE_TXT:
                printf("%s\t%lu\tIN\tTXT\t", r->pName, (unsigned long)r->dwTtl);
                for (DWORD i = 0; i < r->Data.TXT.dwStringCount; i++) {
                    printf("\"%s\" ", r->Data.TXT.pStringArray[i]);
                }
                printf("\n");
                break;
            case DNS_TYPE_SOA:
                printf("%s\t%lu\tIN\tSOA\t%s %s %lu %lu %lu %lu %lu\n",
                       r->pName,
                       (unsigned long)r->dwTtl,
                       r->Data.SOA.pNamePrimaryServer,
                       r->Data.SOA.pNameAdministrator,
                       (unsigned long)r->Data.SOA.dwSerialNo,
                       (unsigned long)r->Data.SOA.dwRefresh,
                       (unsigned long)r->Data.SOA.dwRetry,
                       (unsigned long)r->Data.SOA.dwExpire,
                       (unsigned long)r->Data.SOA.dwDefaultTtl);
                break;
            default:
                printf("%s\t%lu\tIN\tTYPE%u\n", r->pName, (unsigned long)r->dwTtl, r->wType);
                break;
        }
    }
}

/* Builds a DNS wire-format query packet into out_buf; returns length or -1 on error */
static int build_dns_query_packet(
    const char *qname,
    WORD qtype,
    uint16_t tx_id,
    uint8_t *out_buf,
    size_t out_cap
) {
    if (out_cap < 17) return -1;

    memset(out_buf, 0, 12);
    out_buf[0] = (uint8_t)((tx_id >> 8) & 0xFF);
    out_buf[1] = (uint8_t)(tx_id & 0xFF);
    /* Standard query with Recursion Desired (RD = 1) */
    out_buf[2] = 0x01;
    out_buf[3] = 0x00;
    /* QDCOUNT = 1 */
    out_buf[4] = 0x00;
    out_buf[5] = 0x01;

    size_t pos = 12;
    const char *p = qname;

    /* Encode domain labels: <len><label>...<0> */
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
    out_buf[pos++] = 0x00; /* Root terminator */

    /* QTYPE (big-endian) */
    out_buf[pos++] = (uint8_t)((qtype >> 8) & 0xFF);
    out_buf[pos++] = (uint8_t)(qtype & 0xFF);

    /* QCLASS = IN (1) */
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
        if (++jumps > 32) return 0;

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

/* Sends a DNS query over UDP IPv6 to [server_ip6]:53 and prints answer records */
static int query_dns_ipv6_udp(
    const char *qname,
    WORD qtype,
    const char *qtype_label,
    const struct in6_addr *server_ip6,
    const char *server_str
) {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup fallita.\n");
        return 1;
    }

    SOCKET sock = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) {
        fprintf(stderr, "Impossibile creare socket UDP IPv6.\n");
        WSACleanup();
        return 1;
    }

    /* 3000 ms receive timeout */
    DWORD timeout_ms = 3000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout_ms, sizeof(timeout_ms));

    struct sockaddr_in6 dest;
    memset(&dest, 0, sizeof(dest));
    dest.sin6_family = AF_INET6;
    dest.sin6_port = htons(53);
    dest.sin6_addr = *server_ip6;

    uint8_t req_buf[512];
    uint16_t tx_id = (uint16_t)(GetTickCount() & 0xFFFF);
    int req_len = build_dns_query_packet(qname, qtype, tx_id, req_buf, sizeof(req_buf));
    if (req_len <= 0) {
        fprintf(stderr, "Errore nella costruzione del pacchetto DNS.\n");
        closesocket(sock);
        WSACleanup();
        return 1;
    }

    int sent = sendto(sock, (const char *)req_buf, req_len, 0,
                      (const struct sockaddr *)&dest, sizeof(dest));
    if (sent != req_len) {
        fprintf(stderr, "Invio pacchetto UDP IPv6 fallito (errore Winsock %d).\n", WSAGetLastError());
        closesocket(sock);
        WSACleanup();
        return 1;
    }

    uint8_t resp[4096];
    int recv_len = recvfrom(sock, (char *)resp, sizeof(resp), 0, NULL, NULL);
    closesocket(sock);

    printf(";; SERVER: %s\n", server_str);
    printf(";; QUESTION: %s IN %s\n\n", qname, qtype_label);

    if (recv_len < 12) {
        printf(";; Query failed or timed out over IPv6 UDP.\n");
        WSACleanup();
        return 1;
    }

    uint16_t qdcount = (uint16_t)((resp[4] << 8) | resp[5]);
    uint16_t ancount = (uint16_t)((resp[6] << 8) | resp[7]);
    uint16_t rcode = (uint16_t)(resp[3] & 0x0F);

    if (rcode != 0) {
        printf(";; Query failed with DNS RCODE: %u\n", (unsigned int)rcode);
        WSACleanup();
        return 1;
    }

    size_t pos = 12;
    char name_buf[512];

    /* Skip question section */
    for (uint16_t i = 0; i < qdcount; i++) {
        size_t next_pos = pos;
        if (!read_dns_name(resp, (size_t)recv_len, pos, name_buf, sizeof(name_buf), &next_pos)) {
            WSACleanup();
            return 1;
        }
        if (next_pos + 4 > (size_t)recv_len) {
            WSACleanup();
            return 1;
        }
        pos = next_pos + 4;
    }

    /* Parse answer section */
    for (uint16_t i = 0; i < ancount; i++) {
        size_t next_pos = pos;
        if (!read_dns_name(resp, (size_t)recv_len, pos, name_buf, sizeof(name_buf), &next_pos)) {
            break;
        }
        if (next_pos + 10 > (size_t)recv_len) {
            break;
        }

        uint16_t rtype = (uint16_t)((resp[next_pos] << 8) | resp[next_pos + 1]);
        uint32_t ttl = (uint32_t)((resp[next_pos + 4] << 24) |
                                  (resp[next_pos + 5] << 16) |
                                  (resp[next_pos + 6] << 8)  |
                                  resp[next_pos + 7]);
        uint16_t rdlen = (uint16_t)((resp[next_pos + 8] << 8) | resp[next_pos + 9]);
        size_t rdata_pos = next_pos + 10;

        if (rdata_pos + rdlen > (size_t)recv_len) {
            break;
        }

        if (rtype == DNS_TYPE_A && rdlen == 4) {
            struct in_addr addr;
            memcpy(&addr.s_addr, resp + rdata_pos, 4);
            printf("%s\t%u\tIN\tA\t%s\n", name_buf, (unsigned int)ttl, inet_ntoa(addr));
        } else if (rtype == DNS_TYPE_AAAA && rdlen == 16) {
            struct in6_addr addr6;
            memcpy(&addr6.s6_addr, resp + rdata_pos, 16);
            char ip6_str[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, &addr6, ip6_str, sizeof(ip6_str));
            printf("%s\t%u\tIN\tAAAA\t%s\n", name_buf, (unsigned int)ttl, ip6_str);
        } else if (rtype == DNS_TYPE_PTR || rtype == DNS_TYPE_CNAME || rtype == DNS_TYPE_NS) {
            const char *tname = (rtype == DNS_TYPE_PTR) ? "PTR" :
                                (rtype == DNS_TYPE_CNAME) ? "CNAME" : "NS";
            char target_name[512];
            if (read_dns_name(resp, (size_t)recv_len, rdata_pos, target_name, sizeof(target_name), NULL)) {
                printf("%s\t%u\tIN\t%s\t%s\n", name_buf, (unsigned int)ttl, tname, target_name);
            }
        } else if (rtype == DNS_TYPE_MX && rdlen >= 3) {
            uint16_t pref = (uint16_t)((resp[rdata_pos] << 8) | resp[rdata_pos + 1]);
            char mx_host[512];
            if (read_dns_name(resp, (size_t)recv_len, rdata_pos + 2, mx_host, sizeof(mx_host), NULL)) {
                printf("%s\t%u\tIN\tMX\t%u %s\n", name_buf, (unsigned int)ttl, (unsigned int)pref, mx_host);
            }
        } else if (rtype == DNS_TYPE_TXT) {
            printf("%s\t%u\tIN\tTXT\t", name_buf, (unsigned int)ttl);
            size_t tpos = rdata_pos;
            size_t tend = rdata_pos + rdlen;
            while (tpos < tend) {
                uint8_t slen = resp[tpos++];
                if (tpos + slen > tend) break;
                printf("\"%.*s\" ", (int)slen, (const char *)(resp + tpos));
                tpos += slen;
            }
            printf("\n");
        } else if (rtype == DNS_TYPE_SOA) {
            char mname[512], rname[512];
            size_t after_mname = rdata_pos, after_rname = 0;
            if (read_dns_name(resp, (size_t)recv_len, rdata_pos, mname, sizeof(mname), &after_mname) &&
                read_dns_name(resp, (size_t)recv_len, after_mname, rname, sizeof(rname), &after_rname) &&
                after_rname + 20 <= rdata_pos + rdlen) {
                const uint8_t *p = resp + after_rname;
                uint32_t serial  = ((uint32_t)p[0]  << 24) | ((uint32_t)p[1]  << 16) | ((uint32_t)p[2]  << 8) | p[3];
                uint32_t refresh = ((uint32_t)p[4]  << 24) | ((uint32_t)p[5]  << 16) | ((uint32_t)p[6]  << 8) | p[7];
                uint32_t retry   = ((uint32_t)p[8]  << 24) | ((uint32_t)p[9]  << 16) | ((uint32_t)p[10] << 8) | p[11];
                uint32_t expire  = ((uint32_t)p[12] << 24) | ((uint32_t)p[13] << 16) | ((uint32_t)p[14] << 8) | p[15];
                uint32_t minimum = ((uint32_t)p[16] << 24) | ((uint32_t)p[17] << 16) | ((uint32_t)p[18] << 8) | p[19];
                printf("%s\t%u\tIN\tSOA\t%s %s %u %u %u %u %u\n",
                       name_buf, (unsigned int)ttl, mname, rname,
                       (unsigned int)serial, (unsigned int)refresh, (unsigned int)retry,
                       (unsigned int)expire, (unsigned int)minimum);
            }
        } else {
            printf("%s\t%u\tIN\tTYPE%u\n", name_buf, (unsigned int)ttl, (unsigned int)rtype);
        }

        pos = rdata_pos + rdlen;
    }

    WSACleanup();
    return 0;
}

int main(int argc, char **argv) {
    char server_str[INET6_ADDRSTRLEN] = {0};
    int has_server = 0;
    int reverse_mode = 0;
    const char *target = NULL;
    const char *qtype_str = NULL;

    for (int i = 1; i < argc; i++) {
        if (argv[i][0] == '@') {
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
        fprintf(stderr, "Usage: mdig [@server] [-x <ipv4|ipv6> | <name> [TYPE]]\n");
        return 1;
    }

    if (!has_server) {
        if (!get_active_dns_ipv4(server_str, sizeof(server_str))) {
            fprintf(stderr, "Cannot detect an active IPv4 DNS server.\n");
            return 1;
        }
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

    struct in_addr saddr4;
    struct in6_addr saddr6;

    if (has_server && inet_pton(AF_INET6, server_str, &saddr6) == 1) {
        return query_dns_ipv6_udp(qname, qtype, qtype_label, &saddr6, server_str);
    }

    PIP4_ARRAY dns_servers = NULL;
    if (has_server) {
        if (inet_pton(AF_INET, server_str, &saddr4) != 1) {
            fprintf(stderr, "Invalid DNS server: %s\n", server_str);
            return 1;
        }
        dns_servers = (PIP4_ARRAY)malloc(sizeof(IP4_ARRAY));
        if (!dns_servers) return 1;
        dns_servers->AddrCount = 1;
        dns_servers->AddrArray[0] = saddr4.s_addr;
    }

    PDNS_RECORD results = NULL;
    DNS_STATUS status = DnsQuery_A(
        qname,
        qtype,
        DNS_QUERY_BYPASS_CACHE,
        dns_servers,
        &results,
        NULL
    );

    printf(";; SERVER: %s%s\n", server_str, has_server ? "" : " (Windows auto/DHCP)");
    printf(";; QUESTION: %s IN %s\n\n", qname, qtype_label);

    if (status == ERROR_SUCCESS && results) {
        print_records(results);
        DnsRecordListFree(results, DnsFreeRecordList);
    } else {
        printf(";; Query failed with status: %ld\n", (long)status);
    }

    free(dns_servers);
    return (status == ERROR_SUCCESS) ? 0 : 1;
}
