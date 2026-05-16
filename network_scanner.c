#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <ws2tcpip.h>

#define MAX_IP 254
#define PING_TIMEOUT 200
#define MAX_THREADS 64

typedef struct {
    DWORD ip;
    int status;  /* 0=pending, 1=alive, -1=dead */
} IpEntry;

static IpEntry g_hosts[MAX_IP];
static int g_host_count = 0;
static volatile LONG g_next = 0;
static HANDLE g_hIcmp = NULL;

DWORD WINAPI ping_thread(LPVOID unused) {
    (void)unused;
    DWORD index;
    unsigned char reply_buf[sizeof(ICMP_ECHO_REPLY) + 8];
    DWORD reply_size = sizeof(reply_buf);

    while (1) {
        index = InterlockedIncrement(&g_next) - 1;
        if (index >= (DWORD)g_host_count) break;

        DWORD ip = g_hosts[index].ip;
        DWORD ret = IcmpSendEcho(g_hIcmp, ip, NULL, 0, NULL,
                                 reply_buf, reply_size, PING_TIMEOUT);
        g_hosts[index].status = (ret != 0) ? 1 : -1;
    }
    return 0;
}

int main(void) {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }

    g_hIcmp = IcmpCreateFile();
    if (g_hIcmp == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "IcmpCreateFile failed\n");
        WSACleanup();
        return 1;
    }

    printf("=== LAN Scanner ===\n\n");

    /* Get adapter info to find local IP / subnet */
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
        char* ip_str = a->IpAddressList.IpAddress.String;
        char* mask_str = a->IpAddressList.IpMask.String;

        if (strcmp(ip_str, "0.0.0.0") == 0) continue;
        if (strstr(ip_str, "127.") == ip_str) continue;

        DWORD local_ip = inet_addr(ip_str);
        DWORD subnet_mask = inet_addr(mask_str);
        DWORD network = local_ip & subnet_mask;

        struct in_addr net_addr;
        net_addr.s_addr = network;
        printf("Interface: %s\n", a->Description);
        printf("  IP:    %s\n", ip_str);
        printf("  Mask:  %s\n", mask_str);
        printf("  Range: %s - ", inet_ntoa(net_addr));
        net_addr.s_addr = network | (~subnet_mask);
        printf("%s\n", inet_ntoa(net_addr));

        /* Build scan list for this interface */
        g_host_count = 0;
        for (DWORD i = 1; i <= 254; i++) {
            DWORD target = network | htonl(i);
            if (target == local_ip) continue;
            g_hosts[g_host_count].ip = target;
            g_hosts[g_host_count].status = 0;
            g_host_count++;
        }

        /* Launch worker threads */
        g_next = 0;
        SYSTEM_INFO si;
        GetSystemInfo(&si);
        DWORD thread_count = si.dwNumberOfProcessors * 4;
        if (thread_count > MAX_THREADS) thread_count = MAX_THREADS;
        if (thread_count > (DWORD)g_host_count) thread_count = (DWORD)g_host_count;

        HANDLE threads[MAX_THREADS];
        for (DWORD t = 0; t < thread_count; t++) {
            threads[t] = CreateThread(NULL, 0, ping_thread, NULL, 0, NULL);
        }
        WaitForMultipleObjects(thread_count, threads, TRUE, INFINITE);
        for (DWORD t = 0; t < thread_count; t++) {
            CloseHandle(threads[t]);
        }

        /* Print results */
        int alive = 0;
        printf("\n  Active devices:\n");
        for (int i = 0; i < g_host_count; i++) {
            if (g_hosts[i].status == 1) {
                struct in_addr a;
                a.s_addr = g_hosts[i].ip;
                printf("    %-16s", inet_ntoa(a));

                /* Try DNS reverse lookup */
                struct hostent* host = gethostbyaddr((char*)&g_hosts[i].ip, 4, AF_INET);
                if (host) printf(" (%s)", host->h_name);
                printf("\n");
                alive++;
            }
        }
        if (alive == 0) {
            printf("    (none found)\n");
        }
        printf("  Found %d active device(s) in this subnet.\n\n", alive);
    }

    free(adapters);

cleanup:
    IcmpCloseHandle(g_hIcmp);
    WSACleanup();
    printf("Scan complete. Press Enter to exit...");
    getchar();
    return 0;
}
