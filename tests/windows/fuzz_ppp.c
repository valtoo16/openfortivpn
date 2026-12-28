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
 * Sends malformed frames to the PPP implementation. Each frame ends right before
 * a page that cannot be accessed, so that reading too far crashes. The build
 * also makes the compiler check array bounds and undefined behavior.
 *
 * Usage: fuzz_ppp <seed> <seconds>
 */

#include "../../src/windows/compat.h"
#include "../../src/windows/ppp.h"
#include "../../src/log.h"

#define PAGE	4096
#define AREA	(17 * PAGE)

static uint64_t state;
static uint8_t last_id[2]; // of our LCP and IPCP requests

static uint32_t rnd(uint32_t max)
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return (uint32_t)(state >> 32) % max;
}

static void check(int ok, const char *what)
{
	if (ok)
		return;
	printf("FAILED: %s\n", what);
	exit(EXIT_FAILURE);
}

static void output(void *arg, const uint8_t *frame, size_t len)
{
	static volatile uint8_t sink;

	(void) arg;
	check(len >= 6 && len <= 1500, "size of a frame we send");
	check((size_t)(frame[4] << 8 | frame[5]) == len - 2, "length field");
	for (size_t i = 0; i < len; i++)
		sink = frame[i];
	(void) sink;
	if (frame[2] == 1)
		last_id[frame[0] == 0x80] = frame[3];
}

/* A valid frame, to make the negotiation progress. */
static size_t make_valid_frame(uint8_t *buf)
{
	static const uint8_t models[][12] = {
		{ 0xc0, 0x21, 1, 0, 0, 8, 1, 4, 5, 74 },
		{ 0xc0, 0x21, 2, 0, 0, 8, 1, 4, 5, 74 },
		{ 0x80, 0x21, 1, 0, 0, 10, 3, 6, 10, 0, 0, 1 },
		{ 0x80, 0x21, 2, 0, 0, 10, 3, 6, 10, 0, 0, 2 },
		{ 0x80, 0x21, 3, 0, 0, 10, 3, 6, 10, 0, 0, 2 }
	};
	const uint8_t *model = models[rnd(ARRAYSIZE(models))];

	memcpy(buf, model, sizeof(models[0]));
	buf[3] = last_id[buf[0] == 0x80];
	return 2 + buf[5];
}

static size_t make_frame(uint8_t *buf)
{
	static const uint16_t protocols[] = {
		0xc021, 0xc021, 0x8021, 0x8021, 0x0021, 0x8057
	};
	size_t len = 6, target = rnd(20) ? rnd(64) : rnd(65530);
	uint16_t protocol = protocols[rnd(ARRAYSIZE(protocols))];
	uint32_t declared;

	buf[0] = protocol >> 8;
	buf[1] = protocol & 0xff;
	buf[2] = rnd(16) ? 1 + rnd(4) : rnd(256);
	buf[3] = rnd(8) ? last_id[protocol == 0x8021] : rnd(256);
	while (len < target + 6) {
		uint8_t size = rnd(4) ? (rnd(2) ? 6 : 4) : rnd(256);

		buf[len] = rnd(8) ? rnd(9) : rnd(256);
		buf[len + 1] = size;
		for (int i = 2; i < size; i++)
			buf[len + i] = rnd(4) ? rnd(256) : 0;
		len += size < 2 ? 2 : size;
	}
	declared = rnd(8) ? len - 2 : rnd(65536);
	buf[4] = declared >> 8;
	buf[5] = declared & 0xff;
	if (protocol == 0x0021 && rnd(2))
		buf[2] = 0x45;
	return rnd(10) ? len : rnd(len + 1);
}

int main(int argc, char *argv[])
{
	static uint8_t frame[70000];
	struct ppp_session ppp;
	uint8_t *area;
	DWORD old;
	uint64_t now = 0, frames = 0, ups = 0, packets = 0;
	ULONGLONG end;

	check(argc == 3, "usage: fuzz_ppp <seed> <seconds>");
	state = strtoul(argv[1], NULL, 10) * 0x9e3779b97f4a7c15ULL + 1;
	init_logging();
	loglevel = OFV_LOG_MUTE;

	area = VirtualAlloc(NULL, AREA + PAGE, MEM_COMMIT | MEM_RESERVE,
	                    PAGE_READWRITE);
	check(area && VirtualProtect(area + AREA, PAGE, PAGE_NOACCESS, &old),
	      "VirtualAlloc");

	end = GetTickCount64() + 1000 * strtoul(argv[2], NULL, 10);
	while (GetTickCount64() < end) {
		ppp_init(&ppp, rnd(0xffffffff), output, NULL);
		ppp_tick(&ppp, now);
		for (int i = rnd(200); i >= 0; i--) {
			size_t len = rnd(3) ? make_valid_frame(frame) : make_frame(frame);
			size_t ip_len = 0;
			const uint8_t *ip = NULL;
			enum ppp_event event;
			uint8_t *input;

			len = MIN(len, AREA);
			input = area + AREA - len;
			memcpy(input, frame, len);
			now += rnd(2000);
			frames++;
			event = ppp_input(&ppp, now, input, len, &ip, &ip_len);
			if (event == PPP_EVENT_IP_PACKET) {
				packets++;
				check(ip >= input && ip + ip_len == input + len,
				      "bounds of an IP packet");
				check(ip_len >= 20 && ip[0] >> 4 == 4,
				      "only IPv4 packets are accepted");
			}
			if (event == PPP_EVENT_UP)
				ups++;
			check(ppp_mtu(&ppp) >= 576 && ppp_mtu(&ppp) <= PPP_MRU,
			      "MTU");
			if (event == PPP_EVENT_FAILED || event == PPP_EVENT_TERMINATED
			    || ppp_tick(&ppp, now) == PPP_EVENT_FAILED)
				break;
		}
	}
	printf("%llu frames, %llu times up, %llu IP packets\n", frames, ups, packets);
	check(ups > 0 && packets > 0, "the fuzzer did not go far enough");
	return EXIT_SUCCESS;
}
