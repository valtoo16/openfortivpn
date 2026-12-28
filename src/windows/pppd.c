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
#include "pppd.h"
#include "adapter.h"
#include "ppp.h"
#include "../tunnel.h"
#include "../log.h"

#include <openssl/rand.h>

#define TICK_INTERVAL	500	// milliseconds

struct win_pppd {
	struct adapter *adapter;

	pthread_mutex_t mutex; // protects what follows
	struct ppp_session ppp;
	uint8_t ip[4];
	int is_up; // the interface has its address
	int terminated; // by the gateway
};

int pppd_run(struct tunnel *tunnel)
{
	struct win_pppd *pppd = calloc(1, sizeof(*pppd));

	if (!pppd) {
		log_error("calloc: %s\n", strerror(errno));
		return 1;
	}
	pppd->adapter = adapter_open();
	if (!pppd->adapter) {
		free(pppd);
		return 1;
	}
	pthread_mutex_init(&pppd->mutex, NULL);
	tunnel->win_pppd = pppd;
	return 0;
}

int pppd_terminate(struct tunnel *tunnel)
{
	struct win_pppd *pppd = tunnel->win_pppd;
	int ret = pppd->terminated || get_sig_received() ? 0 : 1;

	adapter_close(pppd->adapter);
	pthread_mutex_destroy(&pppd->mutex);
	free(pppd);
	tunnel->win_pppd = NULL;
	return ret;
}

int ppp_interface_is_up(struct tunnel *tunnel)
{
	struct win_pppd *pppd = tunnel->win_pppd;
	int is_up;

	pthread_mutex_lock(&pppd->mutex);
	is_up = pppd->is_up;
	pthread_mutex_unlock(&pppd->mutex);

	if (is_up)
		snprintf(tunnel->ppp_iface, ROUTE_IFACE_LEN, "%s",
		         adapter_name(pppd->adapter));
	return is_up;
}

void win_pppd_start(struct tunnel *tunnel,
                    void (*output)(void *arg, const uint8_t *frame, size_t len))
{
	struct win_pppd *pppd = tunnel->win_pppd;
	uint32_t magic;

	if (RAND_bytes((unsigned char *) &magic, sizeof(magic)) != 1)
		magic = GetTickCount();

	pthread_mutex_lock(&pppd->mutex);
	ppp_init(&pppd->ppp, magic, output, tunnel);
	ppp_tick(&pppd->ppp, GetTickCount64());
	pthread_mutex_unlock(&pppd->mutex);
}

int win_pppd_read(struct tunnel *tunnel)
{
	struct win_pppd *pppd = tunnel->win_pppd;
	uint8_t frame[2 + 0x1000] = { PPP_IPV4 >> 8, PPP_IPV4 & 0xff };
	enum ppp_event event;
	int len;

	len = adapter_read(pppd->adapter, &frame[2], sizeof(frame) - 2,
	                   TICK_INTERVAL);
	if (len < 0)
		return -1;

	pthread_mutex_lock(&pppd->mutex);
	event = ppp_tick(&pppd->ppp, GetTickCount64());
	if (len > 0 && ppp_is_up(&pppd->ppp))
		pppd->ppp.output(pppd->ppp.output_arg, frame, 2 + len);
	pthread_mutex_unlock(&pppd->mutex);

	return event == PPP_EVENT_FAILED ? -1 : 0;
}

/* The PPP negotiation is complete. Called with the mutex locked. */
static int on_ppp_up(struct win_pppd *pppd)
{
	const uint8_t *ip = pppd->ppp.local_ip;

	if (pppd->is_up) {
		if (memcmp(pppd->ip, ip, sizeof(pppd->ip)) == 0)
			return 0;
		log_error("The gateway changed our IP address.\n");
		return -1;
	}
	if (adapter_configure(pppd->adapter, ip, ppp_mtu(&pppd->ppp)))
		return -1;
	memcpy(pppd->ip, ip, sizeof(pppd->ip));
	pppd->is_up = 1;
	return 0;
}

int win_pppd_write(struct tunnel *tunnel, const uint8_t *frame, size_t len)
{
	struct win_pppd *pppd = tunnel->win_pppd;
	const uint8_t *ip;
	size_t ip_len;
	int ret = 0;

	pthread_mutex_lock(&pppd->mutex);
	switch (ppp_input(&pppd->ppp, GetTickCount64(), frame, len, &ip, &ip_len)) {
	case PPP_EVENT_NONE:
		break;
	case PPP_EVENT_UP:
		ret = on_ppp_up(pppd);
		break;
	case PPP_EVENT_IP_PACKET:
		ret = adapter_write(pppd->adapter, ip, ip_len);
		break;
	case PPP_EVENT_TERMINATED:
		pppd->terminated = 1;
		ret = -1;
		break;
	case PPP_EVENT_FAILED:
		ret = -1;
		break;
	}
	pthread_mutex_unlock(&pppd->mutex);
	return ret;
}

void win_pppd_stop(struct tunnel *tunnel)
{
	adapter_stop(tunnel->win_pppd->adapter);
}
