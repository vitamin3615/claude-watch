/*
 * Ultra-fast non-blocking MessageDisplay hook helper for Claude Watch (<1 ms execution).
 *
 * Reads the Claude Code MessageDisplay JSON payload from stdin, compacts unquoted newlines,
 * wraps it with {"kind":"hook_message_display","raw":<stdin_json>}\n, and writes it to
 * $CLAUDE_WATCH_RUN_DIR/bridge.sock using O_NONBLOCK + poll() under a single 50 ms monotonic cap.
 * ALWAYS exits 0 with empty stdout (fail-open display: never stalls Claude's terminal!).
 *
 * Build: gcc -O2 -Wall -Wextra -o cw_md_hook cw_md_hook.c
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define MAX_STDIN_BYTES (128 * 1024)
#define TOTAL_BUDGET_MS 50

static int64_t now_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

static int remaining_ms(int64_t deadline_ms) {
    int64_t rem = deadline_ms - now_mono_ms();
    if (rem <= 0) return 0;
    return rem > 1000 ? 1000 : (int)rem;
}

static int poll_with_deadline(int fd, short events, int64_t deadline_ms) {
    for (;;) {
        int rem = remaining_ms(deadline_ms);
        if (rem <= 0) return 0;
        struct pollfd pfd = { .fd = fd, .events = events, .revents = 0 };
        int rc = poll(&pfd, 1, rem);
        if (rc < 0 && errno == EINTR) continue;
        return rc;
    }
}

static int write_all_nonblock(int fd, const char *buf, size_t len, int64_t deadline_ms) {
    size_t off = 0;
    while (off < len) {
        int rc = poll_with_deadline(fd, POLLOUT, deadline_ms);
        if (rc <= 0) return -1;
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

int main(void) {
    int64_t deadline_ms = now_mono_ms() + TOTAL_BUDGET_MS;

    const char *run_dir = getenv("CLAUDE_WATCH_RUN_DIR");
    const char *home = getenv("HOME");
    char sock_path[512];
    if (run_dir && run_dir[0] != '\0') {
        snprintf(sock_path, sizeof(sock_path), "%s/bridge.sock", run_dir);
    } else if (home && home[0] != '\0') {
        snprintf(sock_path, sizeof(sock_path), "%s/.claude-watch-run/bridge.sock", home);
    } else {
        return 0;
    }

    int in_flags = fcntl(STDIN_FILENO, F_GETFL, 0);
    if (in_flags >= 0) fcntl(STDIN_FILENO, F_SETFL, in_flags | O_NONBLOCK);

    char *inbuf = (char *)malloc(MAX_STDIN_BYTES + 2);
    if (!inbuf) return 0;
    size_t total = 0;
    bool oversized = false;
    while (total <= MAX_STDIN_BYTES) {
        ssize_t n = read(STDIN_FILENO, inbuf + total, (MAX_STDIN_BYTES + 1) - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (poll_with_deadline(STDIN_FILENO, POLLIN, deadline_ms) <= 0) {
                    free(inbuf);
                    return 0;
                }
                continue;
            }
            free(inbuf);
            return 0;
        }
        if (n == 0) break;
        total += (size_t)n;
        if (total > MAX_STDIN_BYTES) {
            oversized = true;
            break;
        }
    }
    if (oversized || total < 2) {
        free(inbuf);
        return 0;
    }

    /* Reject embedded NUL bytes */
    if (memchr(inbuf, '\0', total) != NULL) {
        free(inbuf);
        return 0;
    }

    /* Trim leading and trailing ASCII whitespace */
    size_t start = 0;
    while (start < total && (inbuf[start] == ' ' || inbuf[start] == '\t' || inbuf[start] == '\n' || inbuf[start] == '\r')) {
        start++;
    }
    while (total > start && (inbuf[total - 1] == ' ' || inbuf[total - 1] == '\t' || inbuf[total - 1] == '\n' || inbuf[total - 1] == '\r')) {
        total--;
    }
    size_t clean_len = total - start;
    if (clean_len < 2 || inbuf[start] != '{' || inbuf[total - 1] != '}') {
        free(inbuf);
        return 0;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        free(inbuf);
        return 0;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        close(fd);
        free(inbuf);
        return 0;
    }
    strcpy(addr.sun_path, sock_path);

    /* Handle Linux AF_UNIX EAGAIN (transient backlog full) and EINPROGRESS under shared monotonic deadline */
    bool connected = false;
    while (!connected) {
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            connected = true;
            break;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN) {
            if (remaining_ms(deadline_ms) <= 1) break;
            struct timespec tiny = { .tv_sec = 0, .tv_nsec = 2000000L }; /* 2ms */
            nanosleep(&tiny, NULL);
            continue;
        }
        if (errno == EINPROGRESS) {
            if (poll_with_deadline(fd, POLLOUT, deadline_ms) <= 0) break;
            int err = 0;
            socklen_t errlen = sizeof(err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen) == 0 && err == 0) {
                connected = true;
            }
        }
        break;
    }
    if (!connected) {
        close(fd);
        free(inbuf);
        return 0;
    }

    const char *prefix = "{\"kind\":\"hook_message_display\",\"raw\":";
    const char *suffix = "}\n";
    size_t plen = strlen(prefix);
    size_t slen = strlen(suffix);
    char *outbuf = (char *)malloc(plen + clean_len + slen);
    if (outbuf) {
        memcpy(outbuf, prefix, plen);
        size_t o = plen;
        bool in_str = false;
        bool escaped = false;
        bool bad_json = false;
        for (size_t i = start; i < total; i++) {
            char c = inbuf[i];
            if (in_str) {
                if (c == '\n' || c == '\r') {
                    bad_json = true;
                    break;
                } else if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '"') {
                    in_str = false;
                }
                outbuf[o++] = c;
            } else {
                if (c == '"') {
                    in_str = true;
                    outbuf[o++] = c;
                } else if (c == '\n' || c == '\r') {
                    /* Strip raw unquoted newlines so NDJSON framing stays strictly 1 line */
                    continue;
                } else {
                    outbuf[o++] = c;
                }
            }
        }
        if (!bad_json && !in_str) {
            memcpy(outbuf + o, suffix, slen);
            o += slen;
            if (write_all_nonblock(fd, outbuf, o, deadline_ms) == 0) {
                /* Wait briefly within shared budget for daemon's immediate 1-byte SO_PEERCRED ack */
                if (poll_with_deadline(fd, POLLIN, deadline_ms) > 0) {
                    char ack;
                    (void)recv(fd, &ack, 1, MSG_DONTWAIT);
                }
            }
        }
        free(outbuf);
    }

    close(fd);
    free(inbuf);
    return 0;
}
