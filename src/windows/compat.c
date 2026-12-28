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

#include "compat.h"
#include "../log.h"

#include <ctype.h>
#include <fcntl.h>
#include <process.h>
#include <stdarg.h>
#include <syslog.h>

#undef strerror

/* Do not expand wildcards in arguments: a password may contain "*". */
int _CRT_glob;

static HANDLE stop_event;
static void (*ctrl_handler)(int signo);
static UINT saved_output_cp;

static void restore_console(void)
{
	SetConsoleOutputCP(saved_output_cp);
}

void win_init(void)
{
	WSADATA data;
	HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
	DWORD mode;
	int ret;

	/* Only search system folders for the DLLs loaded from now on */
	SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

	win_init_openssl();

	stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);

	if (GetConsoleMode(out, &mode)) {
		/* The program works with UTF-8, see openfortivpn.manifest */
		saved_output_cp = GetConsoleOutputCP();
		SetConsoleOutputCP(CP_UTF8);
		atexit(restore_console);
		SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
	}

	ret = WSAStartup(MAKEWORD(2, 2), &data);
	if (ret) {
		fprintf(stderr, "ERROR:  WSAStartup: %s\n", ofv_strerror(ret));
		exit(EXIT_FAILURE);
	}
}

static BOOL WINAPI on_ctrl_event(DWORD type)
{
	int interactive = type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT;

	SetEvent(stop_event);
	ctrl_handler(interactive ? SIGINT : SIGTERM);

	/*
	 * When the console is being closed, Windows kills the process as soon
	 * as this function returns. Leave a chance to the main thread to
	 * restore the routes and exit.
	 */
	if (!interactive)
		Sleep(INFINITE);
	return TRUE;
}

int win_set_ctrl_handler(void (*handler)(int signo))
{
	int installed = ctrl_handler != NULL;

	ctrl_handler = handler;
	if (!installed && !SetConsoleCtrlHandler(on_ctrl_event, TRUE)) {
		ctrl_handler = NULL;
		return -1;
	}
	return 0;
}

const char *win_default_config_file(void)
{
	static char path[MAX_PATH + 32];
	const char *appdata = getenv("APPDATA");

	if (!appdata || strlen(appdata) > MAX_PATH)
		return "";
	sprintf(path, "%s\\openfortivpn\\config", appdata);
	return path;
}

int win_bind_to_interface(int sock, const char *name)
{
	WCHAR alias[IF_MAX_STRING_SIZE + 1];
	NET_LUID luid;
	NET_IFINDEX index;
	DWORD value;

	if (!MultiByteToWideChar(CP_UTF8, 0, name, -1, alias, ARRAYSIZE(alias))
	    || ConvertInterfaceAliasToLuid(alias, &luid) != NO_ERROR
	    || ConvertInterfaceLuidToIndex(&luid, &index) != NO_ERROR) {
		errno = ENODEV;
		return -1;
	}
	value = htonl(index);
	return ofv_setsockopt(sock, IPPROTO_IP, IP_UNICAST_IF,
	                      &value, sizeof(value));
}

int win_read_password(char *pass, size_t len)
{
	HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
	WCHAR wide[512];
	char utf8[3 * ARRAYSIZE(wide) + 1];
	DWORD mode, count = 0;
	int size;

	if (!GetConsoleMode(in, &mode))
		return -1;

	SetConsoleMode(in, ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
	if (!ReadConsoleW(in, wide, ARRAYSIZE(wide), &count, NULL))
		count = 0;
	SetConsoleMode(in, mode);

	while (count > 0 && (wide[count - 1] == L'\n' || wide[count - 1] == L'\r'))
		count--;

	size = WideCharToMultiByte(CP_UTF8, 0, wide, count, utf8,
	                           sizeof(utf8) - 1, NULL, NULL);
	size = MIN((size_t) size, len);
	memcpy(pass, utf8, size);
	pass[size] = '\0';

	SecureZeroMemory(wide, sizeof(wide));
	SecureZeroMemory(utf8, sizeof(utf8));
	return 0;
}

/*
 * Finds a program in the PATH. _spawnlp() and empty or relative entries of the
 * PATH would also search the current directory, which may belong to another user.
 */
static int find_program(const char *program, char *path, size_t size)
{
	char *entries = strdup(getenv("PATH") ? getenv("PATH") : "");
	char *next = entries, *entry;
	DWORD len = 0;

	while (len == 0 && (entry = strsep(&next, ";")) != NULL) {
		int absolute = (isalpha((unsigned char) entry[0])
		                && entry[1] == ':' && entry[2] == '\\')
		               || strncmp(entry, "\\\\", 2) == 0;

		if (absolute)
			len = SearchPathA(entry, program, ".exe", size, path, NULL);
	}
	free(entries);
	return len > 0 && len < size ? 0 : -1;
}

intptr_t win_spawn_piped(const char *program, int child_stdin, int child_stdout)
{
	int saved_stdin, saved_stdout;
	char path[MAX_PATH];
	char *quoted;
	intptr_t process = -1;

	if (!strpbrk(program, "/\\:")) {
		if (find_program(program, path, sizeof(path))) {
			errno = ENOENT;
			return -1;
		}
		program = path;
	}
	quoted = malloc(strlen(program) + 3);
	if (!quoted)
		return -1;
	sprintf(quoted, "\"%s\"", program);

	fflush(stdout);
	saved_stdin = _dup(STDIN_FILENO);
	saved_stdout = _dup(STDOUT_FILENO);
	if (saved_stdin != -1 && saved_stdout != -1) {
		if (_dup2(child_stdin, STDIN_FILENO) == 0
		    && _dup2(child_stdout, STDOUT_FILENO) == 0)
			process = _spawnl(_P_NOWAIT, program, quoted, NULL);
		_dup2(saved_stdin, STDIN_FILENO);
		_dup2(saved_stdout, STDOUT_FILENO);
	}
	free(quoted);
	if (saved_stdin != -1)
		_close(saved_stdin);
	if (saved_stdout != -1)
		_close(saved_stdout);
	return process;
}

const char *ofv_strerror(int code)
{
	static __thread char buffer[256];
	DWORD len;

	/* C library codes are small, Winsock ones start at 10000 */
	if (code < WSABASEERR)
		return strerror(code);

	len = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM
	                     | FORMAT_MESSAGE_IGNORE_INSERTS
	                     | FORMAT_MESSAGE_MAX_WIDTH_MASK,
	                     NULL, code, 0, buffer, sizeof(buffer), NULL);
	while (len > 0 && isspace((unsigned char) buffer[len - 1]))
		buffer[--len] = '\0';
	if (len == 0)
		snprintf(buffer, sizeof(buffer), "Winsock error %d", code);
	return buffer;
}

void win_log_error(const char *what, DWORD code)
{
	char buffer[256];
	DWORD len;

	len = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM
	                     | FORMAT_MESSAGE_IGNORE_INSERTS
	                     | FORMAT_MESSAGE_MAX_WIDTH_MASK,
	                     NULL, code, 0, buffer, sizeof(buffer), NULL);
	while (len > 0 && isspace((unsigned char) buffer[len - 1]))
		len--;
	buffer[len] = '\0';
	log_error("%s: %s (%u)\n", what, buffer, (unsigned int) code);
}

void win_set_socket_errno(void)
{
	int code = WSAGetLastError();

	switch (code) {
	case WSAEWOULDBLOCK:
		errno = EAGAIN;
		break;
	case WSAEINTR:
		errno = EINTR;
		break;
	case WSAESHUTDOWN:
		errno = EPIPE;
		break;
	default:
		errno = code;
	}
}

static int socket_result(int ret)
{
	if (ret == SOCKET_ERROR)
		win_set_socket_errno();
	return ret;
}

/*
 * Socket handles are 64-bit wide but only 32 bits are significant, which
 * OpenSSL relies on too: SSL_set_fd() takes an int.
 */
int ofv_socket(int domain, int type, int protocol)
{
	SOCKET sock = socket(domain, type, protocol);

	if (sock == INVALID_SOCKET)
		return socket_result(SOCKET_ERROR);
	/* Do not leak it to the pinentry program */
	SetHandleInformation((HANDLE) sock, HANDLE_FLAG_INHERIT, 0);
	return (int) sock;
}

int ofv_connect(int sock, const struct sockaddr *addr, int len)
{
	return socket_result(connect(sock, addr, len));
}

int ofv_bind(int sock, const struct sockaddr *addr, int len)
{
	return socket_result(bind(sock, addr, len));
}

int ofv_listen(int sock, int backlog)
{
	return socket_result(listen(sock, backlog));
}

int ofv_accept(int sock, struct sockaddr *addr, int *len)
{
	SOCKET new_sock = accept(sock, addr, len);

	if (new_sock == INVALID_SOCKET)
		return socket_result(SOCKET_ERROR);
	return (int) new_sock;
}

int ofv_select(int nfds, fd_set *rd, fd_set *wr, fd_set *ex, struct timeval *tv)
{
	return socket_result(select(nfds, rd, wr, ex, tv));
}

int ofv_setsockopt(int sock, int level, int name, const void *val, int len)
{
	/*
	 * On Windows SO_REUSEADDR lets other programs take over the port, and
	 * is not needed to listen again on a port that was just closed.
	 */
	if (level == SOL_SOCKET && name == SO_REUSEADDR)
		name = SO_EXCLUSIVEADDRUSE;
	return socket_result(setsockopt(sock, level, name, val, len));
}

int ofv_closesocket(int sock)
{
	return socket_result(closesocket(sock));
}

ssize_t ofv_recv(int sock, void *buf, size_t len)
{
	return socket_result(recv(sock, buf, (int) len, 0));
}

ssize_t ofv_send(int sock, const void *buf, size_t len)
{
	return socket_result(send(sock, buf, (int) len, 0));
}

unsigned int ofv_sleep(unsigned int seconds)
{
	ULONGLONG end = GetTickCount64() + 1000ULL * seconds;

	while (1) {
		ULONGLONG now = GetTickCount64();

		if (now >= end)
			return 0;
		if (WaitForSingleObject(stop_event, MIN(end - now, 3600000))
		    == WAIT_OBJECT_0)
			return (unsigned int)((end - now) / 1000);
	}
}

int setenv(const char *name, const char *value, int overwrite)
{
	if (!overwrite && getenv(name))
		return 0;
	return _putenv_s(name, value) ? -1 : 0;
}

ssize_t getline(char **line, size_t *size, FILE *file)
{
	size_t len = 0;
	int c;

	while ((c = getc(file)) != EOF) {
		if (*line == NULL || len + 2 > *size) {
			size_t new_size = *size < 64 ? 128 : *size * 2;
			char *new_line = realloc(*line, new_size);

			if (new_line == NULL)
				return -1;
			*line = new_line;
			*size = new_size;
		}
		(*line)[len++] = (char) c;
		if (c == '\n')
			break;
	}
	if (len == 0)
		return -1;
	(*line)[len] = '\0';
	return len;
}

char *strsep(char **str, const char *delim)
{
	char *start = *str;

	if (start == NULL)
		return NULL;
	*str = strpbrk(start, delim);
	if (*str != NULL)
		*(*str)++ = '\0';
	return start;
}

char *strcasestr(const char *haystack, const char *needle)
{
	size_t len = strlen(needle);

	for (; ; haystack++) {
		if (strncasecmp(haystack, needle, len) == 0)
			return (char *) haystack;
		if (*haystack == '\0')
			return NULL;
	}
}

void *memmem(const void *haystack, size_t haystack_len,
             const void *needle, size_t needle_len)
{
	const char *pos = haystack;

	for (; haystack_len >= needle_len; pos++, haystack_len--)
		if (memcmp(pos, needle, needle_len) == 0)
			return (void *) pos;
	return NULL;
}

static HANDLE event_log;

void openlog(const char *ident, int option, int facility)
{
	(void) option;
	(void) facility;
	if (event_log == NULL)
		event_log = RegisterEventSourceA(NULL, ident);
}

void vsyslog(int priority, const char *format, va_list ap)
{
	char buffer[4096];
	LPCSTR strings[] = { buffer };
	WORD type = EVENTLOG_INFORMATION_TYPE;

	/*
	 * All users can read the event log, and debug messages hold secrets
	 * such as the session cookie.
	 */
	if (priority >= LOG_DEBUG)
		return;

	if (priority <= LOG_ERR)
		type = EVENTLOG_ERROR_TYPE;
	else if (priority == LOG_WARNING)
		type = EVENTLOG_WARNING_TYPE;
	vsnprintf(buffer, sizeof(buffer), format, ap);
	ReportEventA(event_log, type, 0, 0, NULL, 1, 0, strings, NULL);
}

void syslog(int priority, const char *format, ...)
{
	va_list ap;

	va_start(ap, format);
	vsyslog(priority, format, ap);
	va_end(ap);
}
