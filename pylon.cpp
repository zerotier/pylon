// (c) 2020-2023 ZeroTier, Inc. -- see LICENSE (MPL-2.0).

// HACK! Will eventually use epoll() or something in Phy<> instead of select().
// Also be sure to change ulimit -n and fs.file-max in /etc/sysctl.conf on relays.
#if defined(__linux__) || defined(__LINUX__) || defined(__LINUX) || defined(LINUX)
#include <bits/types.h>
#include <linux/posix_types.h>
#undef __FD_SETSIZE
#define __FD_SETSIZE 1048576
#undef FD_SETSIZE
#define FD_SETSIZE 1048576
#endif

#include "Phy.hpp"

#define ZT_TCP_PROXY_CONNECTION_TIMEOUT_SECONDS 300
#define ZT_TCP_PROXY_TCP_PORT                   443
#define INVALID_SOCKET_FD                       -1

#include "ZeroTierSockets.h"
#include "ext/libzt/ext/ZeroTierOne/node/Mutex.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cstdio>
#include <errno.h>
#include <fcntl.h>
#include <map>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <set>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <vector>

#define SOCKS_OPEN         0x00
#define SOCKS_CONNECT_INIT 0x01
#define SOCKS_CONNECT_IPV4 0x02
#define SOCKS_UDP          0x03
#define SOCKS_COMPLETE     0x04
#define CONNECTION_TIMEOUT 0x05

#define SOCKS_IDX_VERSION 0x00
#define IDX_COMMAND       0x01
#define IDX_METHOD        0x01
#define IDX_FRAG          0x01
#define IDX_ERROR_CODE    0x01
#define IDX_NMETHODS      0x01
#define IDX_METHODS       0x02   // Supported methods
#define IDX_ATYP          0x03
#define IDX_DST_ADDR      0x04

#define THIS_PROXY_VERSION 0x5

// SOCKS5 authentication methods (RFC 1928, section 3)
#define SOCKS_METHOD_NO_AUTH     0x00
#define SOCKS_METHOD_NO_ACCEPTED 0xFF
// SOCKS5 reply codes (RFC 1928, section 6)
#define SOCKS_REP_SUCCEEDED       0x00
#define SOCKS_REP_GENERAL_FAILURE 0x01
#define SOCKS_REP_NET_UNREACHABLE 0x03
#define SOCKS_REP_HOST_UNREACH    0x04
#define SOCKS_REP_CONN_REFUSED    0x05
#define SOCKS_REP_CMD_UNSUPPORTED 0x07
#define SOCKS_REP_ATYP_UNSUPPORTD 0x08

#define REPLY_LEN              10
#define CONNECT_TIMEOUT_S      10
#define HANDSHAKE_TIMEOUT_S    10    // A client must finish the SOCKS handshake in this time
#define DEFAULT_IDLE_TIMEOUT_S 300   // Close a proxied connection after this much idle time (0 = never)
#define MAX_ADDR_LEN           32
#define PORT_LEN               2
#define LISTEN_BACKLOG         32
#define MAX_PROXY_CONNECTIONS  256
#define BUF_SIZE               (16 * 1024)
#define SLEEP_INTERVAL         5000
#define POLL_TIMEOUT_MS        (500)
#define DRAIN_TIMEOUT_MS       5000   // At close, the time limit to send data that is still in the socketpair

#define ZT_FILENAME (strrchr(__FILE__, '/') ? strrchr(__FILE__, '/') + 1 : __FILE__)

#define ZT_RED   "\x1B[31m"
#define ZT_GRN   "\x1B[32m"
#define ZT_YEL   "\x1B[33m"
#define ZT_BLU   "\x1B[34m"
#define ZT_MAG   "\x1B[35m"
#define ZT_CYN   "\x1B[36m"
#define ZT_WHT   "\x1B[37m"
#define ZT_RESET "\x1B[0m"

#define LOG_INFO(fmt, args...)  fprintf(stderr, ZT_WHT "%17s:%06d:%25s: " fmt "\n" ZT_RESET, ZT_FILENAME, __LINE__, __FUNCTION__, ##args)
#define LOG_WARN(fmt, args...)  fprintf(stderr, ZT_YEL "%17s:%06d:%25s: " fmt "\n" ZT_RESET, ZT_FILENAME, __LINE__, __FUNCTION__, ##args)
#define LOG_ERROR(fmt, args...) fprintf(stderr, ZT_RED "%17s:%06d:%25s: " fmt "\n" ZT_RESET, ZT_FILENAME, __LINE__, __FUNCTION__, ##args)

#ifdef PYLON_DEBUG
#define LOG_DEBUG(fmt, args...) fprintf(stderr, ZT_WHT "%17s:%06d:%25s: " fmt "\n" ZT_RESET, ZT_FILENAME, __LINE__, __FUNCTION__, ##args)
#else
#if defined(_WIN32)
#define LOG_DEBUG(...)
#else
#define LOG_DEBUG(fmt, args...)
#endif
#endif

ZeroTier::Mutex conn_m;

// Idle time (seconds) after which pylon closes a proxied connection. 0 means no limit.
// Set with ZT_PYLON_IDLE_TIMEOUT_S.
static unsigned long idle_timeout_s = DEFAULT_IDLE_TIMEOUT_S;

void* handle_proxy_conn(void* conn_ptr);

enum ConnectDirection { ToZeroTierNetwork, ToLocalAreaNetwork };

struct proxy_connection {
    bool in_use;   // The slot holds a live connection. conn_m guards this field.
    int state;

    pthread_t handler;
    ConnectDirection direction;

    bool io_started;   // The tx/rx helper threads run and the handler must join them
    pthread_t tx_thread;
    pthread_t rx_thread;

    std::atomic<bool> fused_closed;   // The fused socket is closed
    std::atomic<bool> shouldStop;     // The handler tells the helper threads to stop
    std::atomic<bool> rx_done;        // The rx helper sent all data from the socketpair to the libzt socket

    int fd_lan;
    int fd_zan;   // end of socketpair that OS can read and write to (data on this socket is forwarded to and from the ZAN)
    int fd_zts;   // libzt non-OS socket
    int fd_int;   // end of socketpair that helper will read and write to
};

struct proxy_connection connections[MAX_PROXY_CONNECTIONS];

// Write all bytes to an OS socket. Return 0 on success and -1 on error.
static int write_all(int fd, const char* buf, ssize_t len)
{
    while (len > 0) {
        ssize_t w = write(fd, buf, len);
        if (w < 0 && errno == EINTR) {
            continue;
        }
        if (w <= 0) {
            return -1;
        }
        buf += w;
        len -= w;
    }
    return 0;
}

// Write all bytes to a libzt socket. Return 0 on success and -1 on error.
static int zts_write_all(int fd, const char* buf, ssize_t len)
{
    while (len > 0) {
        ssize_t w = zts_write(fd, buf, len);
        if (w <= 0) {
            return -1;
        }
        buf += w;
        len -= w;
    }
    return 0;
}

// Mark the fused socket as closed. The handler then reads EOF on fd_zan.
static void fused_close(struct proxy_connection* conn)
{
    if (! conn->fused_closed.exchange(true)) {
        shutdown(conn->fd_int, SHUT_RDWR);
    }
}

// Retrieve data from libzt

void* fused_socket_tx_helper(void* ptr)
{
    struct proxy_connection* conn = (struct proxy_connection*)ptr;
    char rx_from_zt_buf[BUF_SIZE];
    while (! conn->shouldStop && ! conn->fused_closed) {
        LOG_DEBUG("0x%p A <--- Z: (%2d, %2d, %2d): polling", conn, conn->fd_zan, conn->fd_int, conn->fd_zts);
        struct zts_pollfd fds[1];
        memset(fds, 0, sizeof(fds));
        fds[0].fd = conn->fd_zts;
        fds[0].events = ZTS_POLLIN;

        int rc = zts_bsd_poll(fds, 1, POLL_TIMEOUT_MS);
        if (rc < 0) {
            LOG_ERROR("0x%p A <--- Z: poll() failed", conn);
            fused_close(conn);
            break;
        }
        if (rc == 0 || fds[0].revents == 0) {
            continue;
        }
        // Read on POLLIN, and also on POLLHUP or POLLERR, so that EOF and errors close the socket
        ssize_t r = zts_read(conn->fd_zts, rx_from_zt_buf, sizeof(rx_from_zt_buf));
        if (r == 0) {
            // The ZeroTier side sent all its data. Pass the EOF to the handler. The other direction stays open.
            LOG_DEBUG("0x%p A <--- Z: EOF from zt socket", conn);
            shutdown(conn->fd_int, SHUT_WR);
            break;
        }
        if (r < 0) {
            LOG_DEBUG("0x%p A <--- Z: fused zt socket closed (%d)", conn, (int)r);
            fused_close(conn);
            break;
        }
        if (write_all(conn->fd_int, rx_from_zt_buf, r) < 0) {
            LOG_DEBUG("0x%p A <--- Z: write to socketpair failed", conn);
            fused_close(conn);
            break;
        }
        LOG_DEBUG("0x%p A <--- Z: wrote %d", conn, (int)r);
    }
    LOG_DEBUG("0x%p A <--- Z: (%2d, %2d, %2d): stopping thread", conn, conn->fd_zan, conn->fd_int, conn->fd_zts);
    return NULL;
}

// Feed data into libzt

void* fused_socket_rx_helper(void* ptr)
{
    struct proxy_connection* conn = (struct proxy_connection*)ptr;
    char rx_from_client_buf[BUF_SIZE];
    while (! conn->shouldStop && ! conn->fused_closed) {
        LOG_DEBUG("0x%p A ---> Z: (%2d, %2d, %2d): polling", conn, conn->fd_zan, conn->fd_int, conn->fd_zts);
        struct pollfd fds[1];
        memset(fds, 0, sizeof(fds));
        fds[0].fd = conn->fd_int;
        fds[0].events = POLLIN;

        int rc = poll(fds, 1, POLL_TIMEOUT_MS);
        if (rc < 0 && errno == EINTR) {
            continue;
        }
        if (rc < 0) {
            LOG_ERROR("0x%p A ---> Z: poll() failed", conn);
            fused_close(conn);
            break;
        }
        if (rc == 0 || fds[0].revents == 0) {
            continue;
        }
        ssize_t r = read(conn->fd_int, rx_from_client_buf, sizeof(rx_from_client_buf));
        if (r == 0) {
            // The handler sent all its data. Pass the EOF to the ZeroTier side. The other direction stays open.
            LOG_DEBUG("0x%p A ---> Z: EOF from socketpair", conn);
            zts_shutdown_wr(conn->fd_zts);
            break;
        }
        if (r < 0) {
            LOG_DEBUG("0x%p A ---> Z: socketpair closed (%d)", conn, (int)r);
            fused_close(conn);
            break;
        }
        if (zts_write_all(conn->fd_zts, rx_from_client_buf, r) < 0) {
            LOG_DEBUG("0x%p A ---> Z: write to zt socket failed", conn);
            fused_close(conn);
            break;
        }
        LOG_DEBUG("0x%p A ---> Z: wrote %d", conn, (int)r);
    }
    conn->rx_done = true;
    LOG_DEBUG("0x%p A ---> Z: (%2d, %2d, %2d): stopping thread", conn, conn->fd_zan, conn->fd_int, conn->fd_zts);
    return NULL;
}

// Join a libzt socket to an OS socketpair. Two helper threads copy data between them.
// The handler then uses conn->fd_zan as a normal OS socket. Return 0 on success.
int zts_fused_socket(int fd_pre_existing, struct proxy_connection* conn)
{
    if (! conn) {
        LOG_ERROR("invalid connection object provided");
        return -1;
    }

    int fd_zts = INVALID_SOCKET_FD;

    if (fd_pre_existing >= 0) {
        fd_zts = fd_pre_existing;
    }
    else {
        fd_zts = zts_socket(ZTS_AF_INET, ZTS_SOCK_STREAM, 0);
    }
    // Create zt socket
    if (fd_zts < 0) {
        LOG_ERROR("Failed to create zt socket");
        return -1;
    }
    conn->fd_zts = fd_zts;
    // Create socket pair
    int sockets[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) < 0) {
        LOG_ERROR("Failed to create socket pair");
        return -1;
    }
    conn->fd_zan = sockets[0];
    conn->fd_int = sockets[1];
    conn->fused_closed = false;
    conn->rx_done = false;

    LOG_DEBUG("fused socket (%d) : [%d:%d <---> %d]", conn->fd_zan, conn->fd_zan, conn->fd_int, conn->fd_zts);

    if (pthread_create(&conn->tx_thread, NULL, fused_socket_tx_helper, (void*)conn) != 0) {
        LOG_ERROR("Failed to start tx helper thread");
        return -1;
    }
    if (pthread_create(&conn->rx_thread, NULL, fused_socket_rx_helper, (void*)conn) != 0) {
        LOG_ERROR("Failed to start rx helper thread");
        conn->shouldStop = true;
        pthread_join(conn->tx_thread, NULL);
        return -1;
    }
    conn->io_started = true;
    return 0;
}

void* get_in_addr(struct sockaddr* sa)
{
    if (sa->sa_family == AF_INET) {
        return &(((struct sockaddr_in*)sa)->sin_addr);
    }
    return &(((struct sockaddr_in6*)sa)->sin6_addr);
}

// Put a new client connection in an empty slot and start its handler thread.
// For ToZeroTierNetwork, fd_socks_client is an OS socket. For ToLocalAreaNetwork, it is a libzt socket.
// Return 0 on success. On failure the caller must close fd_socks_client.
int add_proxy_client_conn(int fd_socks_client, ConnectDirection dir)
{
    conn_m.lock();
    // Find empty connection slot for new proxied connection
    int empty_slot = -1;
    for (int i = 0; i < MAX_PROXY_CONNECTIONS; i++) {
        if (! connections[i].in_use) {
            empty_slot = i;
            break;
        }
    }
    if (empty_slot < 0) {
        conn_m.unlock();
        LOG_ERROR("Max number of proxied connections reached.");
        return -1;
    }
    struct proxy_connection* conn = &connections[empty_slot];
    LOG_INFO("0x%p New connection added to slot %d", (void*)conn, empty_slot);
    conn->in_use = true;
    conn->state = SOCKS_OPEN;
    conn->direction = dir;
    conn->io_started = false;
    conn->shouldStop = false;
    conn->fused_closed = false;
    conn->rx_done = false;
    conn->fd_lan = INVALID_SOCKET_FD;
    conn->fd_zan = INVALID_SOCKET_FD;
    conn->fd_int = INVALID_SOCKET_FD;
    conn->fd_zts = INVALID_SOCKET_FD;
    if (dir == ConnectDirection::ToZeroTierNetwork) {
        conn->fd_lan = fd_socks_client;
    }
    if (dir == ConnectDirection::ToLocalAreaNetwork) {
        conn->fd_zts = fd_socks_client;
    }
    if (pthread_create(&conn->handler, NULL, handle_proxy_conn, (void*)conn) != 0) {
        LOG_ERROR("Failed to start connection handler thread");
        conn->in_use = false;
        conn_m.unlock();
        return -1;
    }
    pthread_detach(conn->handler);
    conn_m.unlock();
    return 0;
}

// Accept connections from the ZeroTier network. This runs in its own thread.
void* zt_accept_loop(void* arg)
{
    int fd_zt_listen = *(int*)arg;
    while (1) {
        struct zts_pollfd fds[1];
        memset(fds, 0, sizeof(fds));
        fds[0].fd = fd_zt_listen;
        fds[0].events = ZTS_POLLIN;
        int rc = zts_bsd_poll(fds, 1, POLL_TIMEOUT_MS);
        if (rc < 0) {
            LOG_ERROR("poll() on ZeroTier listen socket failed (zts_errno=%d)", zts_errno);
            usleep(POLL_TIMEOUT_MS * 1000);
            continue;
        }
        if (rc == 0) {
            continue;
        }
        char remote_ipstr[ZTS_INET6_ADDRSTRLEN] = { 0 };
        unsigned short port = 0;
        int fd_zt_accept = zts_accept(fd_zt_listen, remote_ipstr, ZTS_INET6_ADDRSTRLEN, &port);
        if (fd_zt_accept < 0) {
            continue;
        }
        // The listen socket is non-blocking. The proxy code expects a blocking socket.
        zts_set_blocking(fd_zt_accept, true);
        LOG_INFO("Accepted connection via ZeroTier from %s:%d", remote_ipstr, port);
        if (add_proxy_client_conn(fd_zt_accept, ConnectDirection::ToLocalAreaNetwork) < 0) {
            zts_close(fd_zt_accept);
        }
    }
    return NULL;
}

int proxy_server(char* listen_addr, unsigned short listen_port)
{
    int fd_lan_listen = INVALID_SOCKET_FD;
    int fd_lan_accept;
    struct addrinfo hints, *servinfo, *p;
    struct sockaddr_storage client_addr;
    socklen_t sin_size;
    char s[INET6_ADDRSTRLEN];
    int yes = 1;
    int err;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    char port_str[8] = { 0 };
    snprintf(port_str, sizeof(port_str), "%d", listen_port);
    if ((err = getaddrinfo(listen_addr, port_str, &hints, &servinfo)) != 0) {
        LOG_ERROR("getaddrinfo: %s", gai_strerror(err));
        exit(1);
    }
    for (p = servinfo; p != NULL; p = p->ai_next) {
        if ((fd_lan_listen = socket(p->ai_family, p->ai_socktype, p->ai_protocol)) == -1) {
            perror("socket");
            continue;
        }
        if (setsockopt(fd_lan_listen, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(int)) == -1) {
            perror("setsockopt");
            exit(1);
        }
        if (bind(fd_lan_listen, p->ai_addr, p->ai_addrlen) == -1) {
            close(fd_lan_listen);
            perror("bind");
            continue;
        }
        break;
    }

    freeaddrinfo(servinfo);

    if (p == NULL) {
        LOG_ERROR("Failed to bind to %s:%d", listen_addr, listen_port);
        exit(1);
    }

    if (listen(fd_lan_listen, LISTEN_BACKLOG) < 0) {
        perror("listen");
        exit(1);
    }

    char* zt_listen_addr = (char*)"0.0.0.0";

    LOG_INFO("Listening for connections via LAN on %s:%d", listen_addr, listen_port);
    LOG_INFO("Listening for connections via ZeroTier network on %s:%d", zt_listen_addr, listen_port);

    // Start listening on ZeroTier network using libzt

    static int fd_zt_listen;

    LOG_DEBUG("Creating socket...\n");
    if ((fd_zt_listen = zts_socket(ZTS_AF_INET, ZTS_SOCK_STREAM, 0)) < 0) {
        LOG_ERROR("Error (fd=%d, zts_errno=%d). Exiting.\n", fd_zt_listen, zts_errno);
        exit(1);
    }
    LOG_DEBUG("Binding...\n");
    if ((err = zts_bind(fd_zt_listen, zt_listen_addr, listen_port)) < 0) {
        LOG_ERROR("Error (fd=%d, ret=%d, zts_errno=%d). Exiting.\n", fd_zt_listen, err, zts_errno);
        exit(1);
    }
    LOG_DEBUG("Listening...\n");
    if ((err = zts_listen(fd_zt_listen, LISTEN_BACKLOG)) < 0) {
        LOG_ERROR("Error (fd=%d, ret=%d, zts_errno=%d). Exiting.\n", fd_zt_listen, err, zts_errno);
        exit(1);
    }
    zts_set_blocking(fd_zt_listen, false);

    // Accept ZeroTier network connections in a different thread

    pthread_t zt_accept_thread;
    if (pthread_create(&zt_accept_thread, NULL, zt_accept_loop, (void*)&fd_zt_listen) != 0) {
        LOG_ERROR("Failed to start ZeroTier accept thread. Exiting.");
        exit(1);
    }

    // Accept LAN connections. accept() blocks until a client connects.

    while (1) {
        sin_size = sizeof(client_addr);
        fd_lan_accept = accept(fd_lan_listen, (struct sockaddr*)&client_addr, &sin_size);
        if (fd_lan_accept == -1) {
            if (errno != EINTR) {
                perror("accept");
                usleep(POLL_TIMEOUT_MS * 1000);   // For example EMFILE: do not spin
            }
            continue;
        }
        inet_ntop(client_addr.ss_family, get_in_addr((struct sockaddr*)&client_addr), s, sizeof(s));
        LOG_INFO("Accepted connection via LAN from %s", s);
        if (add_proxy_client_conn(fd_lan_accept, ConnectDirection::ToZeroTierNetwork) < 0) {
            close(fd_lan_accept);
        }
    }
    return 0;
}

// The OS socket that faces the SOCKS client
static int client_fd(struct proxy_connection* conn)
{
    return conn->direction == ConnectDirection::ToZeroTierNetwork ? conn->fd_lan : conn->fd_zan;
}

// The OS socket that faces the resource that the client connects to
static int resource_fd(struct proxy_connection* conn)
{
    return conn->direction == ConnectDirection::ToZeroTierNetwork ? conn->fd_zan : conn->fd_lan;
}

/*
  SOCKS reply:
  +----+-----+-------+------+----------+----------+
  |VER | REP |  RSV  | ATYP | BND.ADDR | BND.PORT |
  +----+-----+-------+------+----------+----------+
  | 1  |  1  | X'00' |  1   | Variable |    2     |
  +----+-----+-------+------+----------+----------+
  addr_n and port_n are in network byte order.
*/
static int socks_reply(struct proxy_connection* conn, char rep, uint32_t addr_n, uint16_t port_n)
{
    char replybuf[REPLY_LEN] = { 0 };
    replybuf[0] = THIS_PROXY_VERSION;   // ver
    replybuf[1] = rep;                  // rep
    replybuf[2] = 0;                    // rsv
    replybuf[3] = 1;                    // address type (IPv4)
    memcpy(&replybuf[4], &addr_n, 4);
    memcpy(&replybuf[8], &port_n, 2);
    return write_all(client_fd(conn), replybuf, REPLY_LEN);
}

static char socks_rep_from_errno(int e)
{
    if (e == ECONNREFUSED) {
        return SOCKS_REP_CONN_REFUSED;
    }
    if (e == ENETUNREACH) {
        return SOCKS_REP_NET_UNREACHABLE;
    }
    if (e == EHOSTUNREACH || e == ETIMEDOUT || e == EINPROGRESS || e == EAGAIN) {
        return SOCKS_REP_HOST_UNREACH;
    }
    return SOCKS_REP_GENERAL_FAILURE;
}

static char socks_rep_from_zts_errno(int e)
{
    // lwIP reports a refused connection (RST as the answer to SYN) as ECONNRESET
    if (e == ZTS_ECONNREFUSED || e == ZTS_ECONNRESET) {
        return SOCKS_REP_CONN_REFUSED;
    }
    if (e == ZTS_ENETUNREACH) {
        return SOCKS_REP_NET_UNREACHABLE;
    }
    if (e == ZTS_EHOSTUNREACH || e == ZTS_ETIMEDOUT || e == ZTS_ECONNABORTED) {
        return SOCKS_REP_HOST_UNREACH;
    }
    return SOCKS_REP_GENERAL_FAILURE;
}

// Connect a new libzt socket to addr_n:port_n (network byte order) in timeout_ms or less.
// The socket goes into conn->fd_zts. Return 0 on success. On failure, return -1 and put a zts_errno value in *zerr.
//
// zts_connect() from libzt is not used here: each of its attempts can block for much longer than its timeout.
// The first packets to a peer can fail while ZeroTier finds a path to it. Thus a fast failure
// that is not "connection refused" starts a new attempt, until the time limit.
static int zts_connect_timeout(struct proxy_connection* conn, uint32_t addr_n, uint16_t port_n, long timeout_ms, int* zerr)
{
    struct zts_sockaddr_in in4;
    memset(&in4, 0, sizeof(in4));
    in4.sin_family = ZTS_AF_INET;
    in4.sin_addr.s_addr = addr_n;
    in4.sin_port = port_n;

    struct timeval start, now;
    gettimeofday(&start, NULL);
    *zerr = ZTS_ETIMEDOUT;

    while (! conn->shouldStop) {
        gettimeofday(&now, NULL);
        long remaining_ms = timeout_ms - ((now.tv_sec - start.tv_sec) * 1000 + (now.tv_usec - start.tv_usec) / 1000);
        if (remaining_ms <= 0) {
            break;
        }
        // Each attempt uses a new socket
        if (conn->fd_zts >= 0) {
            zts_close(conn->fd_zts);
            conn->fd_zts = INVALID_SOCKET_FD;
        }
        int fd = zts_socket(ZTS_AF_INET, ZTS_SOCK_STREAM, 0);
        if (fd < 0) {
            *zerr = zts_errno;
            return -1;
        }
        conn->fd_zts = fd;
        zts_set_blocking(fd, false);

        int attempt_err = 0;
        if (zts_bsd_connect(fd, (struct zts_sockaddr*)&in4, sizeof(in4)) < 0) {
            attempt_err = zts_errno ? zts_errno : ZTS_ECONNABORTED;
        }
        if (attempt_err == ZTS_EINPROGRESS) {
            struct zts_pollfd pfd;
            memset(&pfd, 0, sizeof(pfd));
            pfd.fd = fd;
            pfd.events = ZTS_POLLOUT;
            int rc = zts_bsd_poll(&pfd, 1, remaining_ms);
            if (rc == 0) {
                *zerr = ZTS_ETIMEDOUT;
                return -1;
            }
            attempt_err = 0;
            zts_socklen_t len = sizeof(attempt_err);
            if (rc < 0 || zts_bsd_getsockopt(fd, ZTS_SOL_SOCKET, ZTS_SO_ERROR, &attempt_err, &len) < 0) {
                attempt_err = ZTS_ECONNABORTED;
            }
            if (attempt_err == 0 && (pfd.revents & ZTS_POLLERR)) {
                attempt_err = ZTS_ECONNABORTED;
            }
        }
        if (attempt_err == 0) {
            zts_set_blocking(fd, true);
            return 0;
        }
        *zerr = attempt_err;
        if (attempt_err == ZTS_ECONNREFUSED || attempt_err == ZTS_ECONNRESET) {
            return -1;
        }
        usleep(250 * 1000);
    }
    return -1;
}

// Process the method selection message (RFC 1928, section 3).
// +----+----------+----------+
// |VER | NMETHODS | METHODS  |
// +----+----------+----------+
// | 1  |    1     | 1 to 255 |
// +----+----------+----------+
// Return 0 to continue, or -1 to close the connection.
static int socks_greeting(struct proxy_connection* conn, const char* buf, ssize_t len)
{
    if (len < 2 || (unsigned char)buf[SOCKS_IDX_VERSION] != THIS_PROXY_VERSION) {
        LOG_WARN("0x%p not a SOCKS5 client", conn);
        return -1;
    }
    int nmethods = (unsigned char)buf[IDX_NMETHODS];
    if (len < IDX_METHODS + nmethods) {
        LOG_WARN("0x%p incomplete SOCKS5 greeting", conn);
        return -1;
    }
    // Pylon supports only "no authentication required"
    unsigned char method = SOCKS_METHOD_NO_ACCEPTED;
    for (int i = 0; i < nmethods; i++) {
        if ((unsigned char)buf[IDX_METHODS + i] == SOCKS_METHOD_NO_AUTH) {
            method = SOCKS_METHOD_NO_AUTH;
        }
    }
    LOG_DEBUG("0x%p  <nmethods=%d, method=%d>", conn, nmethods, method);

    // Send METHOD selection msg
    // +----+--------+
    // |VER | METHOD |
    // +----+--------+
    // | 1  |   1    |
    // +----+--------+
    char reply[2];
    reply[SOCKS_IDX_VERSION] = THIS_PROXY_VERSION;
    reply[IDX_METHOD] = (char)method;
    if (write_all(client_fd(conn), reply, sizeof(reply)) < 0) {
        return -1;
    }
    if (method == SOCKS_METHOD_NO_ACCEPTED) {
        LOG_WARN("0x%p client does not offer the \"no authentication\" method", conn);
        return -1;
    }
    conn->state = SOCKS_CONNECT_INIT;
    return 0;
}

// Process the CONNECT request (RFC 1928, section 4). Pylon supports only IPv4 addresses.
// +----+-----+-------+------+----------+----------+
// |VER | CMD |  RSV  | ATYP | DST.ADDR | DST.PORT |
// +----+-----+-------+------+----------+----------+
// | 1  |  1  | X'00' |  1   | Variable |    2     |
// +----+-----+-------+------+----------+----------+
// Return 0 to continue, or -1 to close the connection.
static int socks_connect(struct proxy_connection* conn, const char* buf, ssize_t len)
{
    if (len < 4 || (unsigned char)buf[SOCKS_IDX_VERSION] != THIS_PROXY_VERSION) {
        LOG_WARN("0x%p bad SOCKS5 request", conn);
        return -1;
    }
    int cmd = buf[IDX_COMMAND];
    int addr_type = buf[IDX_ATYP];
    LOG_DEBUG("0x%p  <cmd=%d, typ=%d>", conn, cmd, addr_type);
    if (cmd != 1) {
        socks_reply(conn, SOCKS_REP_CMD_UNSUPPORTED, 0, 0);
        return -1;
    }
    if (addr_type != 1) {
        socks_reply(conn, SOCKS_REP_ATYP_UNSUPPORTD, 0, 0);
        return -1;
    }
    // 4(meta) + 4(ipv4) + 2(port) = 10
    if (len < REPLY_LEN) {
        LOG_WARN("0x%p incomplete SOCKS5 request", conn);
        return -1;
    }
    uint32_t addr_n;
    uint16_t port_n;
    memcpy(&addr_n, &buf[4], 4);
    memcpy(&port_n, &buf[8], 2);
    char ipstr[INET_ADDRSTRLEN] = { 0 };
    inet_ntop(AF_INET, &addr_n, ipstr, sizeof(ipstr));

    int err = -1;
    char rep = SOCKS_REP_GENERAL_FAILURE;

    // Connect to resource on ZeroTier network

    if (conn->direction == ConnectDirection::ToZeroTierNetwork) {
        LOG_DEBUG("0x%p connecting via zt to: %s:%d", conn, ipstr, ntohs(port_n));
        int zerr = 0;
        err = zts_connect_timeout(conn, addr_n, port_n, CONNECT_TIMEOUT_S * 1000, &zerr);
        if (err < 0) {
            rep = socks_rep_from_zts_errno(zerr);
        }
        else if (zts_fused_socket(conn->fd_zts, conn) < 0) {
            // The helper threads start only for a connected socket
            socks_reply(conn, SOCKS_REP_GENERAL_FAILURE, 0, 0);
            return -1;
        }
    }

    // Connect to resource on LAN

    if (conn->direction == ConnectDirection::ToLocalAreaNetwork) {
        LOG_DEBUG("0x%p connecting via lan to: %s:%d", conn, ipstr, ntohs(port_n));
        conn->fd_lan = socket(AF_INET, SOCK_STREAM, 0);
        if (conn->fd_lan < 0) {
            socks_reply(conn, SOCKS_REP_GENERAL_FAILURE, 0, 0);
            return -1;
        }
        // Limit the time that connect() can block
        struct timeval tv;
        tv.tv_sec = CONNECT_TIMEOUT_S;
        tv.tv_usec = 0;
        setsockopt(conn->fd_lan, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        struct sockaddr_in in4;
        memset(&in4, 0, sizeof(in4));
        in4.sin_family = AF_INET;
        in4.sin_addr.s_addr = addr_n;
        in4.sin_port = port_n;
        err = connect(conn->fd_lan, (struct sockaddr*)&in4, sizeof(in4));
        if (err < 0) {
            rep = socks_rep_from_errno(errno);
        }
        // Remove the timeout, so that later writes block until done
        tv.tv_sec = 0;
        setsockopt(conn->fd_lan, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }

    if (err < 0) {
        LOG_ERROR("0x%p error establishing connection to %s:%d (SOCKS reply %d)", conn, ipstr, ntohs(port_n), rep);
        // Tell the client that the connection failed, then close it
        socks_reply(conn, rep, 0, 0);
        return -1;
    }

    conn->state = SOCKS_COMPLETE;
    if (socks_reply(conn, SOCKS_REP_SUCCEEDED, addr_n, port_n) < 0) {
        return -1;
    }
    // Forward data that the client sent after the request
    if (len > REPLY_LEN && write_all(resource_fd(conn), buf + REPLY_LEN, len - REPLY_LEN) < 0) {
        return -1;
    }
    return 0;
}

void* handle_proxy_conn(void* conn_ptr)
{
    struct proxy_connection* conn = (struct proxy_connection*)conn_ptr;
    if (! conn_ptr) {
        LOG_DEBUG("invalid connection object");
        return NULL;
    }

    bool _run = true;

    if (conn->direction == ConnectDirection::ToZeroTierNetwork) {
        LOG_INFO("0x%p Connection request from LAN to ZeroTier network", (void*)conn);
    }
    if (conn->direction == ConnectDirection::ToLocalAreaNetwork) {
        LOG_INFO("0x%p Connection request from ZeroTier network to LAN", (void*)conn);
        if (zts_fused_socket(conn->fd_zts, conn) < 0) {
            _run = false;
        }
    }

    char rx_from_client_buf[BUF_SIZE];
    char rx_from_resource_buf[BUF_SIZE];
    time_t last_activity = time(NULL);
    // Each direction closes independently (TCP half-close). The connection ends when the two are closed.
    bool client_open = true;
    bool resource_open = true;

    while (_run && ! conn->shouldStop) {
        // Poll the client socket and, after the SOCKS handshake, the resource socket
        struct pollfd fds[2];
        int nfds = 0;
        int ci = -1;
        int ri = -1;
        memset(fds, 0, sizeof(fds));
        if (client_open) {
            ci = nfds++;
            fds[ci].fd = client_fd(conn);
            fds[ci].events = POLLIN;
        }
        if (conn->state == SOCKS_COMPLETE && resource_open) {
            ri = nfds++;
            fds[ri].fd = resource_fd(conn);
            fds[ri].events = POLLIN;
        }
        if (nfds == 0) {
            break;
        }
        int rc = poll(fds, nfds, POLL_TIMEOUT_MS);
        if (rc < 0 && errno == EINTR) {
            continue;
        }
        if (rc < 0) {
            LOG_ERROR("0x%p poll failed", conn);
            break;
        }
        if (rc == 0) {
            // No data. Close the connection only if it stays idle for too long.
            time_t idle = time(NULL) - last_activity;
            if (conn->state != SOCKS_COMPLETE && idle >= HANDSHAKE_TIMEOUT_S) {
                LOG_WARN("0x%p SOCKS handshake timed out", conn);
                break;
            }
            if (conn->state == SOCKS_COMPLETE && idle_timeout_s > 0 && (unsigned long)idle >= idle_timeout_s) {
                LOG_INFO("0x%p idle for %ld s, closing", conn, (long)idle);
                break;
            }
            continue;
        }
        last_activity = time(NULL);

        // Forward data from the resource to the client

        if (ri >= 0 && fds[ri].revents != 0) {
            ssize_t r = read(resource_fd(conn), rx_from_resource_buf, sizeof(rx_from_resource_buf));
            if (r < 0) {
                LOG_DEBUG("0x%p RX read (%d) from resource", conn, (int)r);
                break;
            }
            if (r == 0) {
                // The resource sent all its data. Pass the EOF to the client.
                LOG_DEBUG("0x%p EOF from resource", conn);
                resource_open = false;
                shutdown(client_fd(conn), SHUT_WR);
            }
            else if (write_all(client_fd(conn), rx_from_resource_buf, r) < 0) {
                LOG_DEBUG("0x%p TX write to client failed", conn);
                break;
            }
        }

        if (ci < 0 || fds[ci].revents == 0) {
            continue;
        }

        // Read data from the client

        ssize_t r = read(client_fd(conn), rx_from_client_buf, sizeof(rx_from_client_buf));
        if (r < 0 || (r == 0 && conn->state != SOCKS_COMPLETE)) {
            LOG_DEBUG("0x%p RX read (%d) from client", conn, (int)r);
            break;
        }
        if (r == 0) {
            // The client sent all its data. Pass the EOF to the resource.
            LOG_DEBUG("0x%p EOF from client", conn);
            client_open = false;
            shutdown(resource_fd(conn), SHUT_WR);
            continue;
        }
        LOG_DEBUG("0x%p RX read (%d) from client", conn, (int)r);

        if (conn->state == SOCKS_COMPLETE) {
            if (write_all(resource_fd(conn), rx_from_client_buf, r) < 0) {
                LOG_DEBUG("0x%p TX write to resource failed", conn);
                break;
            }
        }
        else if (conn->state == SOCKS_OPEN) {
            if (socks_greeting(conn, rx_from_client_buf, r) < 0) {
                break;
            }
        }
        else if (conn->state == SOCKS_CONNECT_INIT) {
            if (socks_connect(conn, rx_from_client_buf, r) < 0) {
                break;
            }
        }
    }

    LOG_INFO("0x%p Closing connection", conn);
    if (conn->io_started) {
        // Data can still be in the socketpair. Send EOF, then let the rx helper move the data to the libzt socket.
        shutdown(conn->fd_zan, SHUT_WR);
        for (int waited_ms = 0; ! conn->rx_done && ! conn->fused_closed && waited_ms < DRAIN_TIMEOUT_MS; waited_ms += 5) {
            usleep(5000);
        }
    }
    conn->shouldStop = true;
    // Wake up the helper threads if a read or a write blocks them
    if (conn->fd_zan >= 0) {
        shutdown(conn->fd_zan, SHUT_RDWR);
    }
    if (conn->fd_zts >= 0) {
        zts_shutdown_rdwr(conn->fd_zts);
    }
    if (conn->io_started) {
        pthread_join(conn->tx_thread, NULL);
        pthread_join(conn->rx_thread, NULL);
    }
    if (conn->fd_lan >= 0) {
        close(conn->fd_lan);
    }
    if (conn->fd_zan >= 0) {
        close(conn->fd_zan);
    }
    if (conn->fd_int >= 0) {
        close(conn->fd_int);
    }
    if (conn->fd_zts >= 0) {
        zts_close(conn->fd_zts);
    }
    conn_m.lock();
    conn->in_use = false;
    conn_m.unlock();
    return NULL;
}

void on_zts_event(void* msgPtr)
{
    zts_event_msg_t* msg = (zts_event_msg_t*)msgPtr;
    if (msg->event_code == ZTS_EVENT_NODE_ONLINE) {
        LOG_DEBUG("ZTS_EVENT_NODE_ONLINE: %lx", msg->node->node_id);
    }
    if (msg->event_code == ZTS_EVENT_NODE_OFFLINE) {
        LOG_DEBUG("ZTS_EVENT_NODE_OFFLINE");
    }
    if (msg->event_code == ZTS_EVENT_NETWORK_NOT_FOUND) {
        LOG_DEBUG("ZTS_EVENT_NETWORK_NOT_FOUND: %lx", msg->network->net_id);
    }
    if (msg->event_code == ZTS_EVENT_NETWORK_ACCESS_DENIED) {
        LOG_DEBUG("ZTS_EVENT_NETWORK_ACCESS_DENIED: %lx", msg->network->net_id);
    }
    if (msg->event_code == ZTS_EVENT_ADDR_ADDED_IP4) {
        char ipstr[ZTS_INET6_ADDRSTRLEN] = { 0 };
        struct zts_sockaddr_in* in = (struct zts_sockaddr_in*)&(msg->addr->addr);
        zts_inet_ntop(ZTS_AF_INET, &(in->sin_addr), ipstr, ZTS_INET6_ADDRSTRLEN);
        LOG_DEBUG("ZTS_EVENT_ADDR_NEW_IP: %s", ipstr);
    }
}

using namespace ZeroTier;

/*
 * ZeroTier TCP Proxy Server
 *
 * This implements a simple packet encapsulation that is designed to look like
 * a TLS connection. It's not a TLS connection, but it sends TLS format record
 * headers. It could be extended in the future to implement a fake TLS
 * handshake.
 *
 * At the moment, each packet is just made to look like TLS application data:
 *   <[1] TLS content type> - currently 0x17 for "application data"
 *   <[1] TLS major version> - currently 0x03 for TLS 1.2
 *   <[1] TLS minor version> - currently 0x03 for TLS 1.2
 *   <[2] payload length> - 16-bit length of payload in bytes
 *   <[...] payload> - Message payload
 *
 * TCP is inherently inefficient for encapsulating Ethernet, since TCP and TCP
 * like protocols over TCP lead to double-ACKs. So this transport is only used
 * to enable access when UDP or other datagram protocols are not available.
 *
 * Clients send a greeting, which is a four-byte message that contains:
 *   <[1] ZeroTier major version>
 *   <[1] minor version>
 *   <[2] revision>
 *
 * If a client has sent a greeting, it uses the new version of this protocol
 * in which every encapsulated ZT packet is prepended by an IP address where
 * it should be forwarded (or where it came from for replies). This causes
 * this proxy to act as a remote UDP socket similar to a socks proxy, which
 * will allow us to move this function off the rootservers and onto dedicated
 * proxy nodes.
 *
 * Older ZT clients that do not send this message get their packets relayed
 * to/from 127.0.0.1:9993, which will allow them to talk to and relay via
 * the ZT node on the same machine as the proxy. We'll only support this for
 * as long as such nodes appear to be in the wild.
 */

struct TcpProxyService;

struct TcpProxyService {
    Phy<TcpProxyService*>* phy;
    int udpPortCounter;
    struct Client {
        char tcpReadBuf[131072];
        char tcpWriteBuf[131072];
        unsigned long tcpWritePtr;
        unsigned long tcpReadPtr;
        PhySocket* tcp;
        PhySocket* udp;
        time_t lastActivity;
        bool newVersion;
    };
    std::map<PhySocket*, Client> clients;

    PhySocket* getUnusedUdp(void* uptr)
    {
        for (int i = 0; i < 65535; ++i) {
            ++udpPortCounter;
            if (udpPortCounter > 0xfffe) {
                udpPortCounter = 1024;
            }
            struct sockaddr_in laddr;
            memset(&laddr, 0, sizeof(struct sockaddr_in));
            laddr.sin_family = AF_INET;
            laddr.sin_port = htons((uint16_t)udpPortCounter);
            PhySocket* udp = phy->udpBind(reinterpret_cast<struct sockaddr*>(&laddr), uptr);
            if (udp) {
                return udp;
            }
        }
        return (PhySocket*)0;
    }

    void phyOnDatagram(PhySocket* sock, void** uptr, const struct sockaddr* localAddr, const struct sockaddr* from, void* data, unsigned long len)
    {
        if (! *uptr) {
            return;
        }
        if ((from->sa_family == AF_INET) && (len >= 16) && (len < 2048)) {
            Client& c = *((Client*)*uptr);
            c.lastActivity = time((time_t*)0);

            unsigned long mlen = len;
            if (c.newVersion) {
                mlen += 7;   // new clients get IP info
            }

            if ((c.tcpWritePtr + 5 + mlen) <= sizeof(c.tcpWriteBuf)) {
                if (! c.tcpWritePtr) {
                    phy->setNotifyWritable(c.tcp, true);
                }

                c.tcpWriteBuf[c.tcpWritePtr++] = 0x17;   // look like TLS data
                c.tcpWriteBuf[c.tcpWritePtr++] = 0x03;   // look like TLS 1.2
                c.tcpWriteBuf[c.tcpWritePtr++] = 0x03;   // look like TLS 1.2

                c.tcpWriteBuf[c.tcpWritePtr++] = (char)((mlen >> 8) & 0xff);
                c.tcpWriteBuf[c.tcpWritePtr++] = (char)(mlen & 0xff);

                if (c.newVersion) {
                    c.tcpWriteBuf[c.tcpWritePtr++] = (char)4;   // IPv4
                    *((uint32_t*)(c.tcpWriteBuf + c.tcpWritePtr)) = ((const struct sockaddr_in*)from)->sin_addr.s_addr;
                    c.tcpWritePtr += 4;
                    *((uint16_t*)(c.tcpWriteBuf + c.tcpWritePtr)) = ((const struct sockaddr_in*)from)->sin_port;
                    c.tcpWritePtr += 2;
                }

                for (unsigned long i = 0; i < len; ++i) {
                    c.tcpWriteBuf[c.tcpWritePtr++] = ((const char*)data)[i];
                }
            }

            printf("<< UDP %s:%d -> %.16llx\n", inet_ntoa(reinterpret_cast<const struct sockaddr_in*>(from)->sin_addr), (int)ntohs(reinterpret_cast<const struct sockaddr_in*>(from)->sin_port), (unsigned long long)&c);
        }
    }

    void phyOnTcpConnect(PhySocket* sock, void** uptr, bool success)
    {
        // unused, we don't initiate outbound connections
    }

    void phyOnTcpAccept(PhySocket* sockL, PhySocket* sockN, void** uptrL, void** uptrN, const struct sockaddr* from)
    {
        Client& c = clients[sockN];
        PhySocket* udp = getUnusedUdp((void*)&c);
        if (! udp) {
            phy->close(sockN);
            clients.erase(sockN);
            printf("** TCP rejected, no more UDP ports to assign\n");
            return;
        }
        c.tcpWritePtr = 0;
        c.tcpReadPtr = 0;
        c.tcp = sockN;
        c.udp = udp;
        c.lastActivity = time((time_t*)0);
        c.newVersion = false;
        *uptrN = (void*)&c;
        printf("<< TCP from %s -> %.16llx\n", inet_ntoa(reinterpret_cast<const struct sockaddr_in*>(from)->sin_addr), (unsigned long long)&c);
    }

    void phyOnTcpClose(PhySocket* sock, void** uptr)
    {
        if (! *uptr) {
            return;
        }
        Client& c = *((Client*)*uptr);
        phy->close(c.udp);
        clients.erase(sock);
        printf("** TCP %.16llx closed\n", (unsigned long long)*uptr);
    }

    void phyOnTcpData(PhySocket* sock, void** uptr, void* data, unsigned long len)
    {
        Client& c = *((Client*)*uptr);
        c.lastActivity = time((time_t*)0);

        for (unsigned long i = 0; i < len; ++i) {
            if (c.tcpReadPtr >= sizeof(c.tcpReadBuf)) {
                phy->close(sock);
                return;
            }
            c.tcpReadBuf[c.tcpReadPtr++] = ((const char*)data)[i];

            if (c.tcpReadPtr >= 5) {
                unsigned long mlen = (((((unsigned long)c.tcpReadBuf[3]) & 0xff) << 8) | (((unsigned long)c.tcpReadBuf[4]) & 0xff));
                if (c.tcpReadPtr >= (mlen + 5)) {
                    if (mlen == 4) {
                        // Right now just sending this means the client is 'new enough' for the IP header
                        c.newVersion = true;
                        printf("<< TCP %.16llx HELLO\n", (unsigned long long)*uptr);
                    }
                    else if (mlen >= 7) {
                        char* payload = c.tcpReadBuf + 5;
                        unsigned long payloadLen = mlen;

                        struct sockaddr_in dest;
                        memset(&dest, 0, sizeof(dest));
                        if (c.newVersion) {
                            if (*payload == (char)4) {
                                // New clients tell us where their packets go.
                                ++payload;
                                dest.sin_family = AF_INET;
                                dest.sin_addr.s_addr = *((uint32_t*)payload);
                                payload += 4;
                                dest.sin_port = *((uint16_t*)payload);   // will be in network byte order already
                                payload += 2;
                                payloadLen -= 7;
                            }
                        }
                        else {
                            // For old clients we will just proxy everything to a local ZT instance. The
                            // fact that this will come from 127.0.0.1 will in turn prevent that instance
                            // from doing unite() with us. It'll just forward. There will not be many of
                            // these.
                            dest.sin_family = AF_INET;
                            dest.sin_addr.s_addr = htonl(0x7f000001);   // 127.0.0.1
                            dest.sin_port = htons(9993);
                        }

                        // Note: we do not relay to privileged ports... just an abuse prevention rule.
                        if ((ntohs(dest.sin_port) > 1024) && (payloadLen >= 16)) {
                            phy->udpSend(c.udp, (const struct sockaddr*)&dest, payload, payloadLen);
                            printf(">> TCP %.16llx to %s:%d\n", (unsigned long long)*uptr, inet_ntoa(dest.sin_addr), (int)ntohs(dest.sin_port));
                        }
                    }

                    memmove(c.tcpReadBuf, c.tcpReadBuf + (mlen + 5), c.tcpReadPtr -= (mlen + 5));
                }
            }
        }
    }

    void phyOnTcpWritable(PhySocket* sock, void** uptr)
    {
        Client& c = *((Client*)*uptr);
        if (c.tcpWritePtr) {
            long n = phy->streamSend(sock, c.tcpWriteBuf, c.tcpWritePtr);
            if (n > 0) {
                memmove(c.tcpWriteBuf, c.tcpWriteBuf + n, c.tcpWritePtr -= (unsigned long)n);
                if (! c.tcpWritePtr) {
                    phy->setNotifyWritable(sock, false);
                }
            }
        }
        else {
            phy->setNotifyWritable(sock, false);
        }
    }

    void doHousekeeping()
    {
        std::vector<PhySocket*> toClose;
        time_t now = time((time_t*)0);
        for (std::map<PhySocket*, Client>::iterator c(clients.begin()); c != clients.end(); ++c) {
            if ((now - c->second.lastActivity) >= ZT_TCP_PROXY_CONNECTION_TIMEOUT_SECONDS) {
                toClose.push_back(c->first);
                toClose.push_back(c->second.udp);
            }
        }
        for (std::vector<PhySocket*>::iterator s(toClose.begin()); s != toClose.end(); ++s) {
            phy->close(*s);
        }
    }
};

int reflect(int argc, char** argv)
{
    signal(SIGPIPE, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    srand(time((time_t*)0));

    TcpProxyService svc;
    Phy<TcpProxyService*> phy(&svc, false, true);
    svc.phy = &phy;
    svc.udpPortCounter = 1023;

    {
        struct sockaddr_in laddr;
        memset(&laddr, 0, sizeof(laddr));
        laddr.sin_family = AF_INET;
        laddr.sin_port = htons(ZT_TCP_PROXY_TCP_PORT);
        if (! phy.tcpListen((const struct sockaddr*)&laddr)) {
            fprintf(stderr, "%s: fatal error: unable to bind TCP port %d\n", argv[0], ZT_TCP_PROXY_TCP_PORT);
            return 1;
        }
    }

    time_t lastDidHousekeeping = time((time_t*)0);
    for (;;) {
        phy.poll(120000);
        time_t now = time((time_t*)0);
        if ((now - lastDidHousekeeping) > 120) {
            lastDidHousekeeping = now;
            svc.doHousekeeping();
        }
    }

    return 0;
}

void emit_status_blob(const char* listen_addr, const int listen_port, uint64_t net_id)
{
    fprintf(stdout, "{\n\t\"listen_addr\": \"%s\",\n\t\"listen_port\": %d,\n\t\"node_id\": \"%010llx\",\n\t\"net_id\": \"%016llx\"\n}\n", listen_addr, listen_port, (unsigned long long)zts_node_get_id(), (unsigned long long)net_id);
    // stdout has a buffer when it is a pipe or a file (for example in Docker). Send the blob now.
    fflush(stdout);
}

// Parse a TCP or UDP port number. Return true if str holds a port from min_port to 65535.
static bool parse_port(const char* str, unsigned short* port, unsigned long min_port = 1)
{
    char* end = NULL;
    errno = 0;
    unsigned long v = strtoul(str, &end, 10);
    if (errno != 0 || end == str || *end != '\0' || v < min_port || v > 65535) {
        return false;
    }
    *port = (unsigned short)v;
    return true;
}

static void print_usage()
{
    fprintf(stderr, "\nUsage:\n\n");
    fprintf(stderr, "pylon reflect\n");
    fprintf(stderr, "pylon refract <net_id> --listen-addr 0.0.0.0 --listen-port 1080\n");
    fprintf(stderr, "pylon refract <net_id> --listen-addr 0.0.0.0 --listen-port 1080 --relay-addr 1.2.3.4 --relay-port 443\n");
}

enum PylonMode { Invalid, PeerToPeer, Relayed };

int main(int argc, char** argv)
{
    if (argc == 2) {
        // In this mode, pylon will function as a network-agnostic TCP proxy for ZeroTier traffic
        if (strcmp(argv[1], "reflect")) {
            fprintf(stderr, "Invalid mode. Specify either [pylon reflect] or [pylon refract]\n");
            print_usage();
            exit(1);
        }
        fprintf(stderr, "Relaying ZeroTier traffic on port %d\n", ZT_TCP_PROXY_TCP_PORT);
        exit(reflect(argc, argv) == 0 ? 0 : 1);
    }

    PylonMode mode = PylonMode::Invalid;

    if (argc == 7 || argc == 11) {
        // In this mode, pylon will proxy connections between the physical LAN and the ZeroTier virtual network
        if (strcmp(argv[1], "refract")) {
            fprintf(stderr, "Invalid mode. Specify either [pylon reflect] or [pylon refract]\n");
            exit(1);
        }
        if (strcmp(argv[3], "--listen-addr")) {
            fprintf(stderr, "Invalid configuration. Specify a local listening address with --listen-addr\n");
            exit(1);
        }
        if (strcmp(argv[5], "--listen-port")) {
            fprintf(stderr, "Invalid configuration. Specify a local listening port with --listen-port\n");
            exit(1);
        }
        mode = PylonMode::PeerToPeer;
    }
    if (argc == 11) {
        // In this mode, pylon will proxy connections between the physical LAN and the ZeroTier virtual network (via a relay)
        if (strcmp(argv[7], "--relay-addr")) {
            fprintf(stderr, "Invalid configuration. Specify a relay address with --relay-addr\n");
            exit(1);
        }
        if (strcmp(argv[9], "--relay-port")) {
            fprintf(stderr, "Invalid configuration. Specify a relay port with --relay-port\n");
            exit(1);
        }
        mode = PylonMode::Relayed;
    }

    if (mode == PylonMode::Invalid) {
        print_usage();
        exit(1);
    }

    if (mode == PylonMode::PeerToPeer) {
        LOG_INFO("Running pylon instance in P2P mode");
    }
    if (mode == PylonMode::Relayed) {
        LOG_INFO("Running pylon instance in RELAYED mode (a [pylon reflect] instance is also required)");
    }

    char* end = NULL;
    errno = 0;
    uint64_t net_id = strtoull(argv[2], &end, 16);
    if (errno != 0 || end == argv[2] || *end != '\0' || strlen(argv[2]) != 16 || net_id == 0) {
        LOG_ERROR("Invalid network ID: %s (expected 16 hex digits)", argv[2]);
        exit(1);
    }
    char* listen_addr = argv[4];
    unsigned short listen_port = 0;
    if (! parse_port(argv[6], &listen_port)) {
        LOG_ERROR("Invalid --listen-port: %s", argv[6]);
        exit(1);
    }

    // A client write to a closed socket must not stop the process
    signal(SIGPIPE, SIG_IGN);

    const char* env_secret_key = getenv("ZT_PYLON_SECRET_KEY");
    const char* env_whitelisted_port = getenv("ZT_PYLON_WHITELISTED_PORT");
    const char* env_idle_timeout = getenv("ZT_PYLON_IDLE_TIMEOUT_S");

    if (! env_secret_key) {
        LOG_ERROR("No secret key provided. Set ZT_PYLON_SECRET_KEY");
        exit(1);
    }

    // libzt does not examine the key, so examine it here. libzt wants a buffer of ZTS_ID_STR_BUF_LEN bytes.
    char secret_key[ZTS_ID_STR_BUF_LEN] = { 0 };
    size_t secret_key_len = strlen(env_secret_key);
    while (secret_key_len > 0 && (env_secret_key[secret_key_len - 1] == '\n' || env_secret_key[secret_key_len - 1] == '\r' || env_secret_key[secret_key_len - 1] == ' ')) {
        secret_key_len--;   // Ignore a newline at the end, for example from an env file
    }
    if (secret_key_len < sizeof(secret_key)) {
        memcpy(secret_key, env_secret_key, secret_key_len);
    }
    if (secret_key_len >= sizeof(secret_key) || ! zts_id_pair_is_valid(secret_key, sizeof(secret_key))) {
        LOG_ERROR("ZT_PYLON_SECRET_KEY is not a valid ZeroTier secret identity (the contents of identity.secret). Exiting.");
        exit(1);
    }

    if (env_idle_timeout) {
        end = NULL;
        errno = 0;
        unsigned long v = strtoul(env_idle_timeout, &end, 10);
        if (errno != 0 || end == env_idle_timeout || *end != '\0') {
            LOG_ERROR("Invalid ZT_PYLON_IDLE_TIMEOUT_S: %s", env_idle_timeout);
            exit(1);
        }
        idle_timeout_s = v;
    }
    if (idle_timeout_s > 0) {
        LOG_INFO("Idle proxied connections close after %lu s", idle_timeout_s);
    }
    else {
        LOG_INFO("Idle proxied connections do not time out");
    }

    // Determine which port ZeroTier should use for UDP transport (if any at all)

    if (env_whitelisted_port) {
        if (mode == PylonMode::Relayed) {
            LOG_WARN("Whitelisted UDP port was specified but relay mode will ignore it and only use TCP");
        }
        else {
            unsigned short zt_port = 0;
            if (! parse_port(env_whitelisted_port, &zt_port)) {
                LOG_ERROR("Invalid ZT_PYLON_WHITELISTED_PORT: %s", env_whitelisted_port);
                exit(1);
            }
            LOG_INFO("ZT_PYLON_WHITELISTED_PORT set, using UDP/%d for ZeroTier transport", zt_port);
            if (zts_init_set_port(zt_port) < ZTS_ERR_OK) {
                LOG_ERROR("Failed to set ZeroTier transport port. Exiting.");
                exit(1);
            }
        }
    }
    else {
        if (mode == PylonMode::PeerToPeer) {
            LOG_WARN("No udp port set, picking random");
            zts_init_set_port(0);
        }
    }

    // Initialize node

    int err = ZTS_ERR_OK;

    zts_init_set_event_handler(&on_zts_event);

    if (mode == PylonMode::Relayed) {
        char* tcp_relay_addr = argv[8];
        unsigned short tcp_relay_port = 0;
        if (! parse_port(argv[10], &tcp_relay_port)) {
            LOG_ERROR("Invalid --relay-port: %s", argv[10]);
            exit(1);
        }
        LOG_WARN("Configuring Pylon to use relay: %s:%d", tcp_relay_addr, tcp_relay_port);
        zts_init_allow_tcp_relay(1);
        zts_init_force_tcp_relay(1);
        if ((err = zts_init_set_tcp_relay(tcp_relay_addr, tcp_relay_port)) != ZTS_ERR_OK) {
            LOG_ERROR("Invalid relay address %s:%d (error = %d). Exiting.", tcp_relay_addr, tcp_relay_port, err);
            exit(1);
        }
    }

    if ((err = zts_init_from_memory(secret_key, sizeof(secret_key))) != ZTS_ERR_OK) {
        LOG_ERROR("Failed to start zt node. Contents of ZT_PYLON_SECRET_KEY may be invalid, error = %d. Exiting.", err);
        exit(1);
    }

    // Start node

    if ((err = zts_node_start()) != ZTS_ERR_OK) {
        LOG_ERROR("Failed to start zt node, error = %d. Exiting.", err);
        exit(1);
    }

    LOG_INFO("Waiting for zt node to come online...");
    while (! zts_node_is_online()) {
        zts_util_delay(25);
    }

    LOG_INFO("zt node: %010llx", (unsigned long long)zts_node_get_id());

    // Join network

    LOG_INFO("Joining network %016llx ... (please authorize)", (unsigned long long)net_id);
    if (zts_net_join(net_id) != ZTS_ERR_OK) {
        LOG_ERROR("Failed to join network. Exiting.");
        exit(1);
    }
    LOG_INFO("Waiting for network join to complete");
    while (! zts_net_transport_is_ready(net_id)) {
        zts_util_delay(25);
    }
    int family = zts_util_get_ip_family(listen_addr);
    LOG_INFO("Waiting for address assignment from network...");
    while (! (zts_addr_is_assigned(net_id, family))) {
        zts_util_delay(25);
    }
    char ipstr[ZTS_IP_MAX_STR_LEN] = { 0 };
    zts_addr_get_str(net_id, family, ipstr, ZTS_IP_MAX_STR_LEN);
    LOG_INFO("Address on network %016llx is %s", (unsigned long long)net_id, ipstr);

    emit_status_blob(listen_addr, listen_port, net_id);

    proxy_server(listen_addr, listen_port);

    return zts_node_stop();
}
