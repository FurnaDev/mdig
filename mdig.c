#define _WIN32_WINNT 0x0600
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windns.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#ifndef DNS_TYPE_TXT
#define DNS_TYPE_TXT DNS_TYPE_TEXT
#endif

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
                        /* Salta loopback se c'e' un DNS reale disponibile */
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

static int build_ptr_name(const char *ip_str, char *out_ptr, size_t out_len) {
    unsigned int a, b, c, d;
    char extra;
    if (sscanf(ip_str, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4) {
        return 0;
    }
    if (a > 255 || b > 255 || c > 255 || d > 255) {
        return 0;
    }
    snprintf(out_ptr, out_len, "%u.%u.%u.%u.in-addr.arpa", d, c, b, a);
    return 1;
}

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
                printf("%s\t%lu\tIN\tMX\t%u %s\n", r->pName, (unsigned long)r->dwTtl,
                       r->Data.MX.wPreference, r->Data.MX.pNameExchange);
                break;
            case DNS_TYPE_TXT:
                printf("%s\t%lu\tIN\tTXT\t", r->pName, (unsigned long)r->dwTtl);
                for (DWORD i = 0; i < r->Data.TXT.dwStringCount; i++) {
                    printf("\"%s\" ", r->Data.TXT.pStringArray[i]);
                }
                printf("\n");
                break;
            default:
                printf("%s\t%lu\tIN\tTYPE%u\n", r->pName, (unsigned long)r->dwTtl, r->wType);
                break;
        }
    }
}

int main(int argc, char **argv) {
    char server_ip[INET_ADDRSTRLEN] = {0};
    int has_server = 0;
    int reverse_mode = 0;
    const char *target = NULL;
    const char *qtype_str = NULL;

    for (int i = 1; i < argc; i++) {
        if (argv[i][0] == '@') {
            snprintf(server_ip, sizeof(server_ip), "%s", argv[i] + 1);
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
        fprintf(stderr, "Uso: mdig [@server] [-x <ipv4> | <nome> [TIPO]]\n");
        return 1;
    }

    if (!has_server) {
        if (!get_active_dns_ipv4(server_ip, sizeof(server_ip))) {
            fprintf(stderr, "Impossibile rilevare un server DNS IPv4 attivo.\n");
            return 1;
        }
    }

    char qname[512];
    WORD qtype;

    if (reverse_mode) {
        if (!build_ptr_name(target, qname, sizeof(qname))) {
            fprintf(stderr, "Indirizzo IPv4 non valido per -x: %s\n", target);
            return 1;
        }
        qtype = DNS_TYPE_PTR;
    } else {
        snprintf(qname, sizeof(qname), "%s", target);
        qtype = parse_qtype(qtype_str);
    }

    PIP4_ARRAY dns_servers = NULL;
    if (has_server) {
        struct in_addr saddr;
        if (inet_pton(AF_INET, server_ip, &saddr) != 1) {
            fprintf(stderr, "Server DNS non valido: %s\n", server_ip);
            return 1;
        }
        dns_servers = (PIP4_ARRAY)malloc(sizeof(IP4_ARRAY));
        dns_servers->AddrCount = 1;
        dns_servers->AddrArray[0] = saddr.s_addr;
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

    printf(";; SERVER: %s%s\n", server_ip, has_server ? "" : " (Windows auto/DHCP)");
    printf(";; QUESTION: %s IN %s\n\n", qname, reverse_mode ? "PTR" : (qtype_str ? qtype_str : "A"));

    if (status == ERROR_SUCCESS && results) {
        print_records(results);
        DnsRecordListFree(results, DnsFreeRecordList);
    } else {
        printf(";; Query failed with status: %ld\n", (long)status);
    }

    free(dns_servers);
    return (status == ERROR_SUCCESS) ? 0 : 1;
}
