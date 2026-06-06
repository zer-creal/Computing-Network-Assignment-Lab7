#include <stdio.h>
#include <stdlib.h>
#include<stdint.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#pragma comment(lib, "ws2_32.lib")

#define BUF_SIZE 8192
#define LISTEN_BACKLOG 128


static void socks5_send_reply(SOCKET fd, uint8_t rep) {
    uint8_t reply[10] = { 0x05, rep, 0x00, 0x01, 0x00,0x00,0x00,0x00, 0x00,0x00 };
    send(fd, (char*)reply, sizeof(reply), 0);
}

// ---------- SOCKS5 握手 ----------
static int socks5_handshake(SOCKET fd) {
    uint8_t ver, nmethods;
    if (recv(fd, (char*)&ver, 1, 0) != 1) return -1;
    if (ver != 0x05) return -1;
    if (recv(fd, (char*)&nmethods, 1, 0) != 1) return -1;
    if (nmethods == 0 || nmethods > 255) return -1;

    uint8_t methods[255];
    if (recv(fd, (char*)methods, nmethods, 0) != nmethods) return -1;

    uint8_t response[2] = { 0x05, 0x00 };
    if (send(fd, (char*)response, 2, 0) != 2) return -1;
    return 0;
}

// ---------- SOCKS5 请求解析 ----------
static int socks5_parse_request(SOCKET fd, char* out_addr, int addr_len, uint16_t* out_port) {
    uint8_t ver, cmd, rsv, atyp;
    if (recv(fd, (char*)&ver, 1, 0) != 1) return -1;
    if (ver != 0x05) return -1;
    if (recv(fd, (char*)&cmd, 1, 0) != 1) return -1;
    if (cmd != 0x01) {
        socks5_send_reply(fd, 0x07);
        return -1;
    }
    if (recv(fd, (char*)&rsv, 1, 0) != 1) return -1;
    if (recv(fd, (char*)&atyp, 1, 0) != 1) return -1;

    if (atyp == 0x01) {  // IPv4
        uint32_t ip;
        if (recv(fd, (char*)&ip, 4, 0) != 4) return -1;
        inet_ntop(AF_INET, &ip, out_addr, addr_len);
    }
    else if (atyp == 0x03) { // 域名
        uint8_t len;
        if (recv(fd, (char*)&len, 1, 0) != 1) return -1;
        if (len == 0 || len > 255) return -1;
        if (recv(fd, out_addr, len, 0) != len) return -1;
        out_addr[len] = '\0';
    }
    else {
        socks5_send_reply(fd, 0x08);
        return -1;
    }

    uint16_t port_net;
    if (recv(fd, (char*)&port_net, 2, 0) != 2) return -1;
    *out_port = ntohs(port_net);
    return 0;
}

// ---------- 连接到目标服务器 ----------
static SOCKET connect_to_target(const char* addr, uint16_t port) {
    SOCKET remote = INVALID_SOCKET;
    struct addrinfo hints, * result = NULL, * ptr = NULL;
    char port_str[8];
    int ret;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;      // 只使用 IPv4
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    sprintf_s(port_str, sizeof(port_str), "%d", port);

    // 尝试解析地址：如果 addr 是 IP 字符串，也会成功
    ret = getaddrinfo(addr, port_str, &hints, &result);
    if (ret != 0) {
        return INVALID_SOCKET;
    }

    // 尝试连接第一个可用的地址
    for (ptr = result; ptr != NULL; ptr = ptr->ai_next) {
        remote = socket(ptr->ai_family, ptr->ai_socktype, ptr->ai_protocol);
        if (remote == INVALID_SOCKET) continue;

        if (connect(remote, ptr->ai_addr, (int)ptr->ai_addrlen) != SOCKET_ERROR) {
            // 连接成功
            break;
        }
        closesocket(remote);
        remote = INVALID_SOCKET;
    }

    freeaddrinfo(result);
    return remote;
}

// ---------- 双向转发 ----------
typedef struct {
    SOCKET src;
    SOCKET dst;
} ForwardArgs;

static DWORD WINAPI forward_one_way(LPVOID arg) {
    ForwardArgs* fa = (ForwardArgs*)arg;
    char buf[BUF_SIZE];
    int n;
    while ((n = recv(fa->src, buf, BUF_SIZE, 0)) > 0) {
        if (send(fa->dst, buf, n, 0) <= 0) break;
    }
    shutdown(fa->dst, SD_SEND);
    return 0;
}

static void bidirectional_forward(SOCKET a, SOCKET b) {
    ForwardArgs args1 = { a, b };
    ForwardArgs args2 = { b, a };
    HANDLE h1 = CreateThread(NULL, 0, forward_one_way, &args1, 0, NULL);
    HANDLE h2 = CreateThread(NULL, 0, forward_one_way, &args2, 0, NULL);
    WaitForSingleObject(h1, INFINITE);
    WaitForSingleObject(h2, INFINITE);
    CloseHandle(h1);
    CloseHandle(h2);
}

// ---------- SOCKS5 主处理 ----------
static void handle_socks5(SOCKET client_fd) {
    if (socks5_handshake(client_fd) != 0) {
        closesocket(client_fd);
        return;
    }

    char target_addr[256];
    uint16_t target_port;
    if (socks5_parse_request(client_fd, target_addr, sizeof(target_addr), &target_port) != 0) {
        closesocket(client_fd);
        return;
    }

    SOCKET remote_fd = connect_to_target(target_addr, target_port);
    if (remote_fd == INVALID_SOCKET) {
        socks5_send_reply(client_fd, 0x05);
        closesocket(client_fd);
        return;
    }

    socks5_send_reply(client_fd, 0x00);
    bidirectional_forward(client_fd, remote_fd);

    closesocket(remote_fd);
    closesocket(client_fd);
}

static void handle_socks4(SOCKET client_fd) {
    uint8_t vn, cd;
    uint16_t dst_port;
    uint32_t dst_ip;
    char userid[256];
    int i;
    SOCKET remote_fd;
    struct sockaddr_in target;
    uint8_t reply[8];

    i = 0;

    // 读取 头
    if (recv(client_fd, (char*)&vn, 1, 0) != 1 || vn != 0x04) goto cleanup;
    if (recv(client_fd, (char*)&cd, 1, 0) != 1 || cd != 0x01) goto cleanup;
    if (recv(client_fd, (char*)&dst_port, 2, 0) != 2) goto cleanup;
    if (recv(client_fd, (char*)&dst_ip, 4, 0) != 4) goto cleanup;
    dst_port = ntohs(dst_port);

    // 读取 user_id
    while (i < (int)sizeof(userid) - 1) {
        if (recv(client_fd, &userid[i], 1, 0) != 1) goto cleanup;
        if (userid[i] == '\0') break;
        i++;
    }
    userid[i] = '\0';

    target.sin_family = AF_INET;
    target.sin_addr.s_addr = dst_ip;
    target.sin_port = htons(dst_port);

    remote_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (remote_fd == INVALID_SOCKET) goto send_reject;

    if (connect(remote_fd, (struct sockaddr*)&target, sizeof(target)) == SOCKET_ERROR) {
        closesocket(remote_fd);
        goto send_reject;
    }

    // 成功响应 - 然后的记录
    reply[0] = 0x00;
    reply[1] = 0x5A;
    reply[2] = (dst_port >> 8) & 0xFF;
    reply[3] = dst_port & 0xFF;
    reply[4] = (dst_ip >> 24) & 0xFF;
    reply[5] = (dst_ip >> 16) & 0xFF;
    reply[6] = (dst_ip >> 8) & 0xFF;
    reply[7] = dst_ip & 0xFF;
    send(client_fd, (char*)reply, sizeof(reply), 0);

    bidirectional_forward(client_fd, remote_fd);
    closesocket(remote_fd);
    closesocket(client_fd);
    return;

send_reject:
    reply[0] = 0x00;
    reply[1] = 0x5B;
    reply[2] = 0; reply[3] = 0; reply[4] = 0; reply[5] = 0; reply[6] = 0; reply[7] = 0;
    send(client_fd, (char*)reply, sizeof(reply), 0);
cleanup:
    closesocket(client_fd);
}

// ---------- 多线程入口 ----------
static DWORD WINAPI handle_client_thread(LPVOID arg) {
    SOCKET client_fd = (SOCKET)(intptr_t)arg;
    uint8_t ver;

    if (recv(client_fd, (char*)&ver, 1, MSG_PEEK) != 1) {
        closesocket(client_fd);
        return 0;
    }

    if (ver == 0x05) {
        handle_socks5(client_fd);
    }
    else if (ver == 0x04) {
        handle_socks4(client_fd);
    }
    else {
        closesocket(client_fd);
    }
    return 0;
}


// 用来测试的代码
int main(int argc, char* argv[]) {
    int port = 1080;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-n") == 0 && i + 1 < argc) {
            port = atoi(argv[i + 1]);
        }
    }

    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        printf("WSAStartup failed\n");
        return 1;
    }

    SOCKET listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd == INVALID_SOCKET) {
        printf("socket error\n");
        WSACleanup();
        return 1;
    }

    int opt = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, (char*)&opt, sizeof(opt));

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port);

    if (bind(listen_fd, (struct sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        printf("bind failed: %d\n", WSAGetLastError());
        closesocket(listen_fd);
        WSACleanup();
        return 1;
    }

    if (listen(listen_fd, LISTEN_BACKLOG) == SOCKET_ERROR) {
        printf("listen failed\n");
        closesocket(listen_fd);
        WSACleanup();
        return 1;
    }

    printf("SOCKS4/SOCKS5 proxy server listening on port %d\n", port);

    while (1) {
        SOCKET client_fd = accept(listen_fd, NULL, NULL);
        if (client_fd == INVALID_SOCKET) {
            printf("accept error\n");
            continue;
        }
        CreateThread(NULL, 0, handle_client_thread, (LPVOID)(intptr_t)client_fd, 0, NULL);
    }

    closesocket(listen_fd);
    WSACleanup();
    return 0;
}