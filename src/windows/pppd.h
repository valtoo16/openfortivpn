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
 * Replacement for the pppd process: links the PPP session with the gateway and
 * the network interface.
 */

#ifndef OPENFORTIVPN_WIN_PPPD_H
#define OPENFORTIVPN_WIN_PPPD_H

#include <stddef.h>
#include <stdint.h>

struct tunnel;

int pppd_run(struct tunnel *tunnel);
int pppd_terminate(struct tunnel *tunnel);

/* Sets the function that sends frames to the gateway. */
void win_pppd_start(struct tunnel *tunnel,
                    void (*output)(void *arg, const uint8_t *frame, size_t len));

/*
 * Sends pending PPP requests or the next packet from the network interface.
 * Returns -1 when the tunnel must stop.
 */
int win_pppd_read(struct tunnel *tunnel);

/* Processes a frame from the gateway. Returns -1 when the tunnel must stop. */
int win_pppd_write(struct tunnel *tunnel, const uint8_t *frame, size_t len);

/* Makes win_pppd_read() return. */
void win_pppd_stop(struct tunnel *tunnel);

#endif
