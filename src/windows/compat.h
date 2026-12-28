/*
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

/*
 * What openfortivpn needs from POSIX and that MinGW-w64 does not provide.
 * The build passes this file to the compiler with "-include".
 */

#ifndef OPENFORTIVPN_WIN_COMPAT_H
#define OPENFORTIVPN_WIN_COMPAT_H

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>

#include <errno.h>
#include <io.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef MIN
#define MIN(a, b)	((a) < (b) ? (a) : (b))
#endif

/* getaddrinfo() never returns this on Windows */
#ifndef EAI_SYSTEM
#define EAI_SYSTEM	(-1000)
#endif

struct tunnel;
struct ssl_st;

/* To be called first in main(). */
void win_init(void);

/*
 * Calls handler with SIGINT on Ctrl+C, or with SIGTERM when the console is
 * closed or the session ends. It runs in a thread of its own.
 */
int win_set_ctrl_handler(void (*handler)(int signo));

/* Default configuration file, in the profile of the user. */
const char *win_default_config_file(void);

/* Makes a socket use the given network interface, like SO_BINDTODEVICE. */
int win_bind_to_interface(int sock, const char *name);

/* Reads a password from the console; returns -1 if stdin is not a console. */
int win_read_password(char *pass, size_t len);

/* Starts a program with its stdin and stdout connected to the given pipes. */
intptr_t win_spawn_piped(const char *program, int child_stdin, int child_stdout);

/* To be called before any use of OpenSSL. */
void win_init_openssl(void);

/* Validates the gateway certificate with the Windows certificate stores. */
int win_verify_cert(struct ssl_st *ssl, const char *host);

/* Logs the last Windows error code, or the one given. */
void win_log_error(const char *what, DWORD code);

/* Copies the last Winsock error to errno. */
void win_set_socket_errno(void);

int ofv_socket(int domain, int type, int protocol);
int ofv_connect(int sock, const struct sockaddr *addr, int len);
int ofv_bind(int sock, const struct sockaddr *addr, int len);
int ofv_listen(int sock, int backlog);
int ofv_accept(int sock, struct sockaddr *addr, int *len);
int ofv_select(int nfds, fd_set *rd, fd_set *wr, fd_set *ex, struct timeval *tv);
int ofv_setsockopt(int sock, int level, int name, const void *val, int len);
int ofv_closesocket(int sock);
ssize_t ofv_recv(int sock, void *buf, size_t len);
ssize_t ofv_send(int sock, const void *buf, size_t len);

/* Returns 0 with administrator rights, like geteuid() does for root. */
int ofv_geteuid(void);
#define geteuid()	ofv_geteuid()

/* Interrupted by Ctrl+C, as it would be by a signal. */
unsigned int ofv_sleep(unsigned int seconds);
#define sleep(s)	ofv_sleep(s)

/* Also knows about Winsock error codes. */
const char *ofv_strerror(int code);
#define strerror(e)	ofv_strerror(e)

int setenv(const char *name, const char *value, int overwrite);
ssize_t getline(char **line, size_t *size, FILE *file);
char *strsep(char **str, const char *delim);
char *strcasestr(const char *haystack, const char *needle);
void *memmem(const void *haystack, size_t haystack_len,
             const void *needle, size_t needle_len);

#endif
