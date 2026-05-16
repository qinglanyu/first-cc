#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <ws2tcpip.h>


#define MAX_IP        254
#define PING_TIMEOUT  200
#define MAX_THREADS   64
#define NB_TIMEOUT_MS 500

/* ── per-IP scan state ─────────────────────────────────────────────── */
typedef struct {
    DWORD ip;
    int   online;           /* 1 = responded to ping */
    char  name[256];        /* resolved hostname, empty if none */
    BYTE  mac[6];           /* MAC address */
    int   has_mac;
} HostEntry;

static HostEntry g_hosts[MAX_IP];
static int       g_host_count = 0;
static volatile LONG g_next = 0;
static HANDLE    g_hIcmp = NULL;

/* ── NetBIOS name encoding ────────────────────────────────────────────
   Each input char → 2 output bytes.  Input is padded to 16 chars with
   spaces.  Used for NetBIOS Node Status queries (port 137).
   ──────────────────────────────────────────────────────────────────── */
static void nb_encode_name(const char *src, unsigned char *dst) {
    int i;
    for (i = 0; i < 16; i++) {
        unsigned char c = (i < (int)strlen(src)) ? (unsigned char)src[i]
                                                  : (unsigned char)' ';
        dst[i * 2]     = 'A' + ((c >> 4) & 0x0F);
        dst[i * 2 + 1] = 'A' + (c & 0x0F);
    }
}

/* ── Send NetBIOS Node Status query, parse the hostname from reply ─── */
static int nb_query_name(DWORD ip, char *out_name, int out_len) {
    SOCKET sock = INVALID_SOCKET;
    struct sockaddr_in target;
    unsigned char send_buf[50];
    unsigned char recv_buf[1024];
    int ret = 0;
    int slen;

    sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) return 0;

    /* set receive timeout */
    int timeout = NB_TIMEOUT_MS;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO,
               (const char*)&timeout, sizeof(timeout));

    /* build Node Status Request for name "*" */
    memset(send_buf, 0, sizeof(send_buf));
    send_buf[0] = 0xAA;  /* transaction id */
    send_buf[1] = 0xAA;
    /* flags = 0x0000 (request) */
    /* questions  = 1 */
    send_buf[5] = 0x01;
    /* answer/authority/additional RRs all 0 */
    /* encode the wildcard name "*" */
    unsigned char encoded[32];
    nb_encode_name("*", encoded);
    send_buf[12] = 32;   /* length byte for NB name label */
    memcpy(&send_buf[13], encoded, 32);
    send_buf[45] = 0x00;  /* null terminator for domain name */
    send_buf[46] = 0x00;  /* type NBSTAT (0x0021) */
    send_buf[47] = 0x21;
    send_buf[48] = 0x00;  /* class IN (0x0001) */
    send_buf[49] = 0x01;

    target.sin_family = AF_INET;
    target.sin_port   = htons(137);
    target.sin_addr.s_addr = ip;

    slen = sendto(sock, (const char*)send_buf, 50, 0,
                  (struct sockaddr*)&target, sizeof(target));
    if (slen == SOCKET_ERROR) goto done;

    struct sockaddr_in from;
    int from_len = sizeof(from);
    int rlen = recvfrom(sock, (char*)recv_buf, sizeof(recv_buf), 0,
                        (struct sockaddr*)&from, &from_len);
    if (rlen < 0) goto done;

    /* response must be at least header (12) + question (4) + answer */
    if (rlen < 12 + 4 + 2) goto done;

    /* check flags: response bit (bit 15) must be set */
    if ((recv_buf[2] & 0x80) == 0) goto done;

    /* check answer count */
    int ancount = (recv_buf[6] << 8) | recv_buf[7];
    if (ancount == 0) goto done;

    /* check error code in lower 4 bits of flags */
    if ((recv_buf[3] & 0x0F) != 0) goto done;

    /* NODE STATUS RESPONSE layout (RFC 1001):
       offset 57 (+ answer header offset) → name entries.
       Each entry = 16 bytes name (ASCII, space padded) + 2 bytes type
       + 2 bytes flags.
       We are looking for the unique registered name (type 0x00,
       flags bit 7 = group flag off, i.e. flags < 0x8000).
    */
    int names_offset = 12 /* header */
                     + 4  /* question section (encoded name ptr) */
                     + 2  /* answer type */
                     + 2  /* answer class */
                     + 4  /* ttl */
                     + 2  /* rdlength */
                     + 1; /* number_of_names byte */
    if (names_offset + 18 > rlen) goto done;

    int num_names = recv_buf[names_offset - 1];
    unsigned char *entries = &recv_buf[names_offset];

    for (int i = 0; i < num_names; i++) {
        unsigned char *entry = entries + i * 18;
        if (entry + 18 > recv_buf + rlen) break;
        unsigned short flags = (entry[16] << 8) | entry[17];
        unsigned short ntype = (entry[14] << 8) | entry[15];
        /* skip group names (flags bit 15 set), pick unique names */
        if (ntype == 0x00 && (flags & 0x8000) == 0) {
            /* trim trailing spaces */
            char nb_name[17];
            memcpy(nb_name, entry, 16);
            nb_name[16] = '\0';
            int len = 15;
            while (len >= 0 && nb_name[len] == ' ') nb_name[len--] = '\0';
            /* also trim any non-printable garbage sometimes padding */
            for (int k = len; k >= 0; k--) {
                if (nb_name[k] <= 32 || nb_name[k] > 126) nb_name[k] = '\0';
                else break;
            }
            if ((int)strlen(nb_name) > 0) {
                strncpy(out_name, nb_name, out_len - 1);
                out_name[out_len - 1] = '\0';
                ret = 1;
                break;
            }
        }
    }

done:
    closesocket(sock);
    return ret;
}

/* ── ICMP ping worker ──────────────────────────────────────────────── */
DWORD WINAPI ping_thread(LPVOID unused) {
    (void)unused;
    unsigned char reply_buf[sizeof(ICMP_ECHO_REPLY) + 8];
    DWORD reply_size = sizeof(reply_buf);

    while (1) {
        DWORD idx = InterlockedIncrement(&g_next) - 1;
        if (idx >= (DWORD)g_host_count) break;

        DWORD ip = g_hosts[idx].ip;
        DWORD ret = IcmpSendEcho(g_hIcmp, ip, NULL, 0, NULL,
                                 reply_buf, reply_size, PING_TIMEOUT);
        g_hosts[idx].online = (ret != 0) ? 1 : 0;

        /* get MAC via ARP (filled by the OS after ICMP) */
        if (g_hosts[idx].online) {
            ULONG mac_len = 6;
            SendARP(ip, 0, g_hosts[idx].mac, &mac_len);
            g_hosts[idx].has_mac = (mac_len == 6) ? 1 : 0;
        }
    }
    return 0;
}

/* ── main ──────────────────────────────────────────────────────────── */
int main(void) {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }

    g_hIcmp = IcmpCreateFile();
    if (g_hIcmp == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "IcmpCreateFile failed (run as admin)\n");
        WSACleanup();
        return 1;
    }

    printf("=== LAN Scanner ===\n\n");

    /* ── get adapter info ──────────────────────────────────────── */
    ULONG buf_len = 0;
    GetAdaptersInfo(NULL, &buf_len);
    PIP_ADAPTER_INFO adapters = (PIP_ADAPTER_INFO)malloc(buf_len);
    if (!adapters) {
        fprintf(stderr, "malloc failed\n");
        goto cleanup;
    }
    if (GetAdaptersInfo(adapters, &buf_len) != ERROR_SUCCESS) {
        fprintf(stderr, "GetAdaptersInfo failed\n");
        free(adapters);
        goto cleanup;
    }

    for (PIP_ADAPTER_INFO a = adapters; a != NULL; a = a->Next) {
        char* ip_str   = a->IpAddressList.IpAddress.String;
        char* mask_str = a->IpAddressList.IpMask.String;

        if (strcmp(ip_str, "0.0.0.0") == 0) continue;
        if (strstr(ip_str, "127.") == ip_str) continue;

        DWORD local_ip    = inet_addr(ip_str);
        DWORD subnet_mask = inet_addr(mask_str);
        DWORD network     = local_ip & subnet_mask;
        DWORD broadcast   = network | (~subnet_mask);

        struct in_addr tmp;
        tmp.s_addr = network;
        printf("Interface: %s\n", a->Description);
        printf("  IP:    %s\n", ip_str);
        printf("  Mask:  %s\n", mask_str);
        printf("  Range: %s - ", inet_ntoa(tmp));
        tmp.s_addr = broadcast;
        printf("%s\n\n", inet_ntoa(tmp));

        /* build scan list (skip .0, .255, and self) */
        g_host_count = 0;
        for (DWORD i = 1; i <= 254; i++) {
            DWORD target = network | htonl(i);
            if (target == local_ip) continue;
            if (target == network) continue;       /* .0 */
            if (target == broadcast) continue;      /* .255 */
            memset(&g_hosts[g_host_count], 0, sizeof(HostEntry));
            g_hosts[g_host_count].ip = target;
            g_host_count++;
        }

        /* ── ICMP ping sweep (multi-threaded) ─────────────────── */
        g_next = 0;
        SYSTEM_INFO si;
        GetSystemInfo(&si);
        DWORD tc = si.dwNumberOfProcessors * 4;
        if (tc > MAX_THREADS) tc = MAX_THREADS;
        if (tc > (DWORD)g_host_count) tc = (DWORD)g_host_count;

        HANDLE threads[MAX_THREADS];
        for (DWORD t = 0; t < tc; t++)
            threads[t] = CreateThread(NULL, 0, ping_thread, NULL, 0, NULL);
        WaitForMultipleObjects(tc, threads, TRUE, INFINITE);
        for (DWORD t = 0; t < tc; t++) CloseHandle(threads[t]);

        /* ── resolve names ─────────────────────────────────────── */
        int alive = 0;
        printf("  %-16s  %-20s  %-17s  %s\n",
               "IP", "Hostname", "MAC", "Source");
        printf("  %-16s  %-20s  %-17s  %s\n",
               "──", "────────", "───", "──────");

        for (int i = 0; i < g_host_count; i++) {
            if (!g_hosts[i].online) continue;
            alive++;

            struct in_addr addr;
            addr.s_addr = g_hosts[i].ip;
            const char *source = "─";

            /* 1st: DNS reverse lookup */
            struct hostent *h = gethostbyaddr(
                (char*)&g_hosts[i].ip, 4, AF_INET);
            if (h) {
                strncpy(g_hosts[i].name, h->h_name,
                        sizeof(g_hosts[i].name) - 1);
                source = "DNS";
            }

            /* 2nd: NetBIOS Node Status if DNS failed */
            if (g_hosts[i].name[0] == '\0') {
                if (nb_query_name(g_hosts[i].ip,
                                  g_hosts[i].name,
                                  sizeof(g_hosts[i].name))) {
                    source = "NetBIOS";
                }
            }

            /* print line */
            char mac_str[18] = "─";
            if (g_hosts[i].has_mac) {
                snprintf(mac_str, sizeof(mac_str),
                         "%02X:%02X:%02X:%02X:%02X:%02X",
                         g_hosts[i].mac[0], g_hosts[i].mac[1],
                         g_hosts[i].mac[2], g_hosts[i].mac[3],
                         g_hosts[i].mac[4], g_hosts[i].mac[5]);
            }

            printf("  %-16s  %-20s  %-17s  %s\n",
                   inet_ntoa(addr),
                   g_hosts[i].name[0] ? g_hosts[i].name : "─",
                   mac_str,
                   source);
        }

        if (alive == 0)
            printf("  (none found)\n");

        printf("\n  Found %d active device(s) in this subnet.\n\n", alive);
    }

    free(adapters);

cleanup:
    IcmpCloseHandle(g_hIcmp);
    WSACleanup();
    printf("Scan complete. Press Enter to exit...");
    getchar();
    return 0;
}
