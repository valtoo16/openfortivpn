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
 * Simulated network interface, to test everything but the network driver
 * without being administrator. It answers to ICMP echo requests.
 */

#include "../../src/windows/compat.h"
#include "../../src/windows/adapter.h"
#include "../../src/log.h"

#define QUEUE_SIZE	4096

struct adapter {
	HANDLE stop_event;
	HANDLE read_event;
	CRITICAL_SECTION lock;
	unsigned int head, tail;
	size_t len[QUEUE_SIZE];
	uint8_t packets[QUEUE_SIZE][2048];
};

int ofv_geteuid(void)
{
	return 0;
}

struct adapter *adapter_open(void)
{
	struct adapter *adapter = calloc(1, sizeof(*adapter));

	if (!adapter)
		return NULL;
	adapter->stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
	adapter->read_event = CreateEventW(NULL, FALSE, FALSE, NULL);
	InitializeCriticalSection(&adapter->lock);
	return adapter;
}

void adapter_close(struct adapter *adapter)
{
	CloseHandle(adapter->stop_event);
	CloseHandle(adapter->read_event);
	DeleteCriticalSection(&adapter->lock);
	free(adapter);
}

const char *adapter_name(const struct adapter *adapter)
{
	(void) adapter;
	return "fake";
}

int adapter_configure(struct adapter *adapter, const uint8_t ip[4],
                      unsigned int mtu)
{
	(void) adapter;
	log_info("TEST: address %u.%u.%u.%u mtu %u\n",
	         ip[0], ip[1], ip[2], ip[3], mtu);
	return 0;
}

int adapter_read(struct adapter *adapter, uint8_t *packet, size_t size,
                 unsigned int timeout)
{
	HANDLE events[] = { adapter->stop_event, adapter->read_event };

	while (1) {
		size_t len = 0;
		DWORD ret;

		EnterCriticalSection(&adapter->lock);
		if (adapter->head != adapter->tail) {
			unsigned int i = adapter->head++ % QUEUE_SIZE;

			len = MIN(size, adapter->len[i]);
			memcpy(packet, adapter->packets[i], len);
		}
		LeaveCriticalSection(&adapter->lock);
		if (len > 0)
			return len;

		ret = WaitForMultipleObjects(ARRAYSIZE(events), events, FALSE,
		                             timeout);
		if (ret == WAIT_TIMEOUT)
			return 0;
		if (ret == WAIT_OBJECT_0)
			return -1;
	}
}

int adapter_write(struct adapter *adapter, const uint8_t *packet, size_t len)
{
	/* Only ICMP echo requests, in IPv4 packets without options */
	if (len < 28 || len > 2048 || packet[0] != 0x45 || packet[9] != 1
	    || packet[20] != 8)
		return 0;

	EnterCriticalSection(&adapter->lock);
	if (adapter->tail - adapter->head < QUEUE_SIZE) {
		unsigned int i = adapter->tail++ % QUEUE_SIZE;
		uint8_t *reply = adapter->packets[i];

		memcpy(reply, packet, len);
		memcpy(&reply[12], &packet[16], 4);
		memcpy(&reply[16], &packet[12], 4);
		reply[20] = 0;
		adapter->len[i] = len;
	}
	LeaveCriticalSection(&adapter->lock);
	SetEvent(adapter->read_event);
	return 0;
}

void adapter_stop(struct adapter *adapter)
{
	SetEvent(adapter->stop_event);
}
