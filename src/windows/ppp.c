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

#include "ppp.h"
#include "../log.h"

#include <string.h>

#define PROTO_IPCP	0x8021
#define PROTO_LCP	0xc021

#define CONF_REQ	1
#define CONF_ACK	2
#define CONF_NAK	3
#define CONF_REJ	4
#define TERM_REQ	5
#define TERM_ACK	6
#define CODE_REJ	7
#define PROTO_REJ	8
#define ECHO_REQ	9
#define ECHO_REP	10
#define DISCARD_REQ	11

#define LCP_OPT_MRU	1
#define LCP_OPT_MAGIC	5
#define IPCP_OPT_ADDR	3

#define RETRY_INTERVAL	3000	// milliseconds, as pppd
#define MAX_ATTEMPTS	40	// as we ask from pppd with lcp-max-configure

#define DEFAULT_MRU	1500
#define MIN_MTU		576

/* Control packets are small. This includes the PPP protocol field. */
#define MAX_CONTROL_SIZE	1500

/*
 * Address suggested to a gateway that does not know its own. It is the one we
 * give to pppd.
 */
static const uint8_t default_peer_ip[4] = { 169, 254, 2, 1 };

static void put16(uint8_t *p, unsigned int value)
{
	p[0] = (value >> 8) & 0xff;
	p[1] = value & 0xff;
}

static unsigned int get16(const uint8_t *p)
{
	return p[0] << 8 | p[1];
}

static void put32(uint8_t *p, uint32_t value)
{
	put16(p, value >> 16);
	put16(p + 2, value & 0xffff);
}

static int cp_is_open(const struct ppp_cp *cp)
{
	return cp->active && cp->local_acked && cp->peer_acked;
}

int ppp_is_up(const struct ppp_session *ppp)
{
	return cp_is_open(&ppp->lcp) && cp_is_open(&ppp->ipcp);
}

unsigned int ppp_mtu(const struct ppp_session *ppp)
{
	unsigned int mtu = ppp->peer_mru < PPP_MRU ? ppp->peer_mru : PPP_MRU;

	return mtu < MIN_MTU ? MIN_MTU : mtu;
}

static void send_control(struct ppp_session *ppp, uint16_t protocol,
                         uint8_t code, uint8_t id,
                         const uint8_t *data, size_t len)
{
	uint8_t frame[MAX_CONTROL_SIZE];

	if (len > sizeof(frame) - 6)
		len = sizeof(frame) - 6;
	put16(frame, protocol);
	frame[2] = code;
	frame[3] = id;
	put16(&frame[4], 4 + len);
	if (len > 0)
		memcpy(&frame[6], data, len);
	ppp->output(ppp->output_arg, frame, 6 + len);
}

static void send_request(struct ppp_session *ppp, struct ppp_cp *cp, uint64_t now)
{
	uint8_t options[16];
	size_t len = 0;

	if (cp == &ppp->lcp) {
		if (ppp->request_mru) {
			options[len] = LCP_OPT_MRU;
			options[len + 1] = 4;
			put16(&options[len + 2], ppp->mru);
			len += 4;
		}
		if (ppp->request_magic) {
			options[len] = LCP_OPT_MAGIC;
			options[len + 1] = 6;
			put32(&options[len + 2], ppp->magic);
			len += 6;
		}
	} else {
		options[0] = IPCP_OPT_ADDR;
		options[1] = 6;
		memcpy(&options[2], ppp->local_ip, 4);
		len = 6;
	}

	cp->active = 1;
	cp->local_acked = 0;
	cp->attempts++;
	cp->next_attempt = now + RETRY_INTERVAL;
	send_control(ppp, cp->protocol, CONF_REQ, ++cp->request_id, options, len);
}

static void restart(struct ppp_session *ppp, struct ppp_cp *cp, uint64_t now)
{
	cp->attempts = 0;
	cp->peer_acked = 0;
	send_request(ppp, cp, now);
}

void ppp_init(struct ppp_session *ppp, uint32_t magic,
              void (*output)(void *arg, const uint8_t *frame, size_t len),
              void *output_arg)
{
	memset(ppp, 0, sizeof(*ppp));
	ppp->lcp.protocol = PROTO_LCP;
	ppp->lcp.name = "LCP";
	ppp->ipcp.protocol = PROTO_IPCP;
	ppp->ipcp.name = "IPCP";
	ppp->request_mru = 1;
	ppp->request_magic = 1;
	ppp->magic = magic;
	ppp->mru = PPP_MRU;
	ppp->peer_mru = DEFAULT_MRU;
	ppp->output = output;
	ppp->output_arg = output_arg;
}

enum ppp_event ppp_tick(struct ppp_session *ppp, uint64_t now)
{
	struct ppp_cp *cp = cp_is_open(&ppp->lcp) ? &ppp->ipcp : &ppp->lcp;

	if (cp->active && (cp_is_open(cp) || now < cp->next_attempt))
		return PPP_EVENT_NONE;
	if (cp->attempts >= MAX_ATTEMPTS) {
		log_error("ppp: %s negotiation timed out.\n", cp->name);
		return PPP_EVENT_FAILED;
	}
	send_request(ppp, cp, now);
	return PPP_EVENT_NONE;
}

/*
 * What to answer to an option the peer requests: CONF_ACK, CONF_NAK or
 * CONF_REJ. In case of CONF_NAK, the value of the option is updated.
 */
static uint8_t check_option(struct ppp_session *ppp, const struct ppp_cp *cp,
                            uint8_t *option)
{
	uint8_t type = option[0], len = option[1];

	if (cp == &ppp->lcp) {
		if (type == LCP_OPT_MRU && len == 4) {
			ppp->peer_mru = get16(&option[2]);
			return CONF_ACK;
		}
		if (type == LCP_OPT_MAGIC && len == 6)
			return CONF_ACK;
	} else if (type == IPCP_OPT_ADDR && len == 6) {
		static const uint8_t no_ip[4] = { 0 };

		if (memcmp(&option[2], no_ip, 4) != 0)
			return CONF_ACK;
		memcpy(&option[2], default_peer_ip, 4);
		return CONF_NAK;
	}
	return CONF_REJ;
}

/* Checks that a list of options is well-formed. */
static int options_are_valid(const uint8_t *data, size_t len)
{
	while (len > 0) {
		if (len < 2 || data[1] < 2 || data[1] > len)
			return 0;
		len -= data[1];
		data += data[1];
	}
	return 1;
}

static void answer_request(struct ppp_session *ppp, struct ppp_cp *cp,
                           uint8_t id, const uint8_t *data, size_t len)
{
	uint8_t options[MAX_CONTROL_SIZE], reply[MAX_CONTROL_SIZE];
	uint8_t code = CONF_ACK;
	size_t reply_len = 0;

	memcpy(options, data, len);
	if (cp == &ppp->lcp)
		ppp->peer_mru = DEFAULT_MRU;

	/*
	 * An answer only holds options of one kind: the rejected ones if any,
	 * otherwise the ones to change if any, otherwise all of them.
	 */
	for (size_t i = 0; i < len; i += options[i + 1]) {
		uint8_t verdict = check_option(ppp, cp, &options[i]);

		if (verdict > code) {
			code = verdict;
			reply_len = 0;
		}
		if (verdict == code) {
			memcpy(&reply[reply_len], &options[i], options[i + 1]);
			reply_len += options[i + 1];
		}
	}

	cp->peer_acked = code == CONF_ACK;
	send_control(ppp, cp->protocol, code, id, reply, reply_len);
}

/* The peer refused some of our options: change them accordingly. */
static int adjust_options(struct ppp_session *ppp, const struct ppp_cp *cp,
                          uint8_t code, const uint8_t *data, size_t len)
{
	for (size_t i = 0; i < len; i += data[i + 1]) {
		const uint8_t *option = &data[i];

		if (cp == &ppp->lcp && option[0] == LCP_OPT_MRU) {
			if (code == CONF_REJ)
				ppp->request_mru = 0;
			else if (option[1] == 4)
				ppp->mru = get16(&option[2]);
		} else if (cp == &ppp->lcp && option[0] == LCP_OPT_MAGIC) {
			if (code == CONF_REJ)
				ppp->request_magic = 0;
			else
				ppp->magic = ppp->magic * 1103515245 + 12345;
		} else if (cp == &ppp->ipcp && option[0] == IPCP_OPT_ADDR) {
			if (code == CONF_REJ || option[1] != 6) {
				log_error("ppp: The gateway refuses to give an IP address.\n");
				return -1;
			}
			memcpy(ppp->local_ip, &option[2], 4);
		}
	}
	return 0;
}

static enum ppp_event control_input(struct ppp_session *ppp, struct ppp_cp *cp,
                                    uint64_t now,
                                    const uint8_t *packet, size_t len)
{
	int was_open = cp_is_open(cp);
	const uint8_t *data;
	uint8_t code, id;

	/* The length field may be smaller than the frame, because of padding */
	if (len < 4 || get16(&packet[2]) < 4 || get16(&packet[2]) > len
	    || get16(&packet[2]) > MAX_CONTROL_SIZE - 2) {
		log_debug("ppp: Ignoring malformed %s packet.\n", cp->name);
		return PPP_EVENT_NONE;
	}
	code = packet[0];
	id = packet[1];
	data = &packet[4];
	len = get16(&packet[2]) - 4;

	if (code >= CONF_REQ && code <= CONF_REJ && !options_are_valid(data, len)) {
		log_debug("ppp: Ignoring %s packet with bad options.\n", cp->name);
		return PPP_EVENT_NONE;
	}
	if (code >= CONF_ACK && code <= CONF_REJ
	    && (cp->local_acked || id != cp->request_id))
		return PPP_EVENT_NONE; // not an answer to our last request

	switch (code) {
	case CONF_REQ:
		if (was_open) {
			/* The peer wants to negotiate again from the start */
			restart(ppp, cp, now);
			if (cp == &ppp->lcp)
				ppp->ipcp.active = 0;
		}
		answer_request(ppp, cp, id, data, len);
		break;
	case CONF_ACK:
		cp->local_acked = 1;
		break;
	case CONF_NAK:
	case CONF_REJ:
		if (adjust_options(ppp, cp, code, data, len))
			return PPP_EVENT_FAILED;
		if (cp->attempts >= MAX_ATTEMPTS)
			return PPP_EVENT_FAILED;
		send_request(ppp, cp, now);
		break;
	case TERM_REQ:
		send_control(ppp, cp->protocol, TERM_ACK, id, NULL, 0);
		log_info("ppp: The gateway terminated the connection.\n");
		return PPP_EVENT_TERMINATED;
	case CODE_REJ:
	case TERM_ACK:
		break;
	case PROTO_REJ:
		if (cp == &ppp->lcp && len >= 2 && get16(data) == PROTO_IPCP) {
			log_error("ppp: The gateway does not support IPv4.\n");
			return PPP_EVENT_FAILED;
		}
		break;
	case ECHO_REQ:
		if (cp == &ppp->lcp && was_open && len >= 4) {
			uint8_t reply[MAX_CONTROL_SIZE];

			memcpy(reply, data, len);
			put32(reply, ppp->request_magic ? ppp->magic : 0);
			send_control(ppp, cp->protocol, ECHO_REP, id, reply, len);
		}
		break;
	case ECHO_REP:
	case DISCARD_REQ:
		break;
	default:
		send_control(ppp, cp->protocol, CODE_REJ, ++cp->request_id,
		             packet, 4 + len);
	}

	if (!was_open && cp_is_open(cp)) {
		static const uint8_t no_ip[4] = { 0 };

		log_debug("ppp: %s is up.\n", cp->name);
		if (cp == &ppp->lcp) {
			ppp->ipcp.active = 0;
			restart(ppp, &ppp->ipcp, now);
			return PPP_EVENT_NONE;
		}
		if (memcmp(ppp->local_ip, no_ip, 4) == 0) {
			log_error("ppp: The gateway did not give an IP address.\n");
			return PPP_EVENT_FAILED;
		}
		return PPP_EVENT_UP;
	}
	return PPP_EVENT_NONE;
}

enum ppp_event ppp_input(struct ppp_session *ppp, uint64_t now,
                         const uint8_t *frame, size_t len,
                         const uint8_t **ip, size_t *ip_len)
{
	unsigned int protocol;

	/* Address and Control fields */
	if (len >= 2 && frame[0] == 0xff && frame[1] == 0x03) {
		frame += 2;
		len -= 2;
	}
	if (len < 2)
		return PPP_EVENT_NONE;
	protocol = get16(frame);

	if (protocol == PROTO_LCP)
		return control_input(ppp, &ppp->lcp, now, frame + 2, len - 2);

	/* Nothing else is allowed before LCP is up */
	if (!cp_is_open(&ppp->lcp))
		return PPP_EVENT_NONE;

	if (protocol == PROTO_IPCP)
		return control_input(ppp, &ppp->ipcp, now, frame + 2, len - 2);

	if (protocol == PPP_IPV4) {
		if (!ppp_is_up(ppp))
			return PPP_EVENT_NONE;
		/*
		 * Wintun recognizes IPv6 packets whatever the PPP protocol is.
		 * The gateway must not be able to send any, or else it could
		 * configure the IPv6 routes and name servers of Windows with
		 * router advertisements.
		 */
		if (len < 2 + 20 || frame[2] >> 4 != 4)
			return PPP_EVENT_NONE;
		*ip = frame + 2;
		*ip_len = len - 2;
		return PPP_EVENT_IP_PACKET;
	}

	log_debug("ppp: Rejecting protocol 0x%04x.\n", protocol);
	send_control(ppp, PROTO_LCP, PROTO_REJ, ++ppp->lcp.request_id, frame, len);
	return PPP_EVENT_NONE;
}
