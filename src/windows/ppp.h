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
 * A minimal PPP implementation, which does what pppd does on other systems:
 * it negotiates LCP (RFC 1661) and IPCP (RFC 1332) with the gateway, then
 * carries IPv4 packets. It does no I/O and is not thread safe.
 */

#ifndef OPENFORTIVPN_WIN_PPP_H
#define OPENFORTIVPN_WIN_PPP_H

#include <stddef.h>
#include <stdint.h>

#define PPP_MRU		1354
#define PPP_IPV4	0x0021

enum ppp_event {
	PPP_EVENT_NONE,
	PPP_EVENT_UP,		// addresses are negotiated
	PPP_EVENT_IP_PACKET,	// the frame carries an IPv4 packet
	PPP_EVENT_TERMINATED,	// the peer closed the link
	PPP_EVENT_FAILED	// the negotiation failed
};

/* State of a control protocol, either LCP or IPCP. */
struct ppp_cp {
	uint16_t protocol;
	const char *name;
	uint8_t request_id;
	int active;		// requests are being sent
	int local_acked;	// the peer accepted our options
	int peer_acked;		// we accepted the options of the peer
	int attempts;
	uint64_t next_attempt;	// in milliseconds
};

struct ppp_session {
	struct ppp_cp lcp;
	struct ppp_cp ipcp;

	int request_mru;
	int request_magic;
	uint32_t magic;
	uint16_t mru;
	uint16_t peer_mru;

	uint8_t local_ip[4];

	void (*output)(void *arg, const uint8_t *frame, size_t len);
	void *output_arg;
};

void ppp_init(struct ppp_session *ppp, uint32_t magic,
              void (*output)(void *arg, const uint8_t *frame, size_t len),
              void *output_arg);

/*
 * Starts the negotiation, and sends requests again when they get no answer.
 * To be called regularly.
 */
enum ppp_event ppp_tick(struct ppp_session *ppp, uint64_t now);

/*
 * Processes a frame from the peer.
 *
 * @param[out] ip      the IPv4 packet, for PPP_EVENT_IP_PACKET
 * @param[out] ip_len  its size
 */
enum ppp_event ppp_input(struct ppp_session *ppp, uint64_t now,
                         const uint8_t *frame, size_t len,
                         const uint8_t **ip, size_t *ip_len);

int ppp_is_up(const struct ppp_session *ppp);

/* Largest IPv4 packet that can be sent to the peer. */
unsigned int ppp_mtu(const struct ppp_session *ppp);

#endif
