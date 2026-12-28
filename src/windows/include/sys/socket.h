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

#ifndef OPENFORTIVPN_WIN_SYS_SOCKET_H
#define OPENFORTIVPN_WIN_SYS_SOCKET_H

/*
 * Winsock reports errors with WSAGetLastError() instead of errno, and sockets
 * are not file descriptors. In the files that include this header, close(),
 * read() and write() are only ever used on sockets.
 *
 * The real declarations come from compat.h, which the build includes ahead of
 * every source file, so that these macros cannot alter system headers.
 */
#include "../../compat.h"

#define socket(...)	ofv_socket(__VA_ARGS__)
#define connect(...)	ofv_connect(__VA_ARGS__)
#define bind(...)	ofv_bind(__VA_ARGS__)
#define listen(...)	ofv_listen(__VA_ARGS__)
#define accept(...)	ofv_accept(__VA_ARGS__)
#define select(...)	ofv_select(__VA_ARGS__)
#define setsockopt(...)	ofv_setsockopt(__VA_ARGS__)
#define close(...)	ofv_closesocket(__VA_ARGS__)
#define read(...)	ofv_recv(__VA_ARGS__)
#define write(...)	ofv_send(__VA_ARGS__)

#endif
