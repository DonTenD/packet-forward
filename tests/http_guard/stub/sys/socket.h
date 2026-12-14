#pragma once
// Phase B.4 测试替身：把 socket 相关调用重定向到 mock（不产生真实网络连接）
#include <winsock2.h>
#include <ws2tcpip.h>

extern "C" {
int pf_mock_socket(int domain, int type, int protocol);
int pf_mock_connect(int fd, const struct sockaddr* addr, int addrlen);
long long pf_mock_send(int fd, const void* buf, size_t len, int flags);
long long pf_mock_recv(int fd, void* buf, size_t len, int flags);
int pf_mock_setsockopt(int fd, int level, int optname, const void* optval, int optlen);
}

#define socket pf_mock_socket
#define connect pf_mock_connect
#define send pf_mock_send
#define recv pf_mock_recv
#define setsockopt pf_mock_setsockopt
