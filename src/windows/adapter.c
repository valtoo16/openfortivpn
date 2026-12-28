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
 * Implementation of the network interface with Wintun, https://www.wintun.net
 */

#include "compat.h"
#include "adapter.h"
#include "../log.h"

#define ADAPTER_NAME	L"openfortivpn"
#define RING_CAPACITY	0x800000

/*
 * Functions of wintun.dll. They use the WINAPI calling convention, which is the
 * default one on 64-bit Windows.
 */
static void *(*WintunCreateAdapter)(const WCHAR *name, const WCHAR *type,
                                    const GUID *guid);
static void (*WintunCloseAdapter)(void *adapter);
static void (*WintunGetAdapterLUID)(void *adapter, NET_LUID *luid);
static void *(*WintunStartSession)(void *adapter, DWORD capacity);
static void (*WintunEndSession)(void *session);
static HANDLE (*WintunGetReadWaitEvent)(void *session);
static BYTE *(*WintunReceivePacket)(void *session, DWORD *size);
static void (*WintunReleaseReceivePacket)(void *session, const BYTE *packet);
static BYTE *(*WintunAllocateSendPacket)(void *session, DWORD size);
static void (*WintunSendPacket)(void *session, const BYTE *packet);

#ifndef _WIN64
#error "Only 64-bit Windows is supported."
#endif

static const struct {
	const char *name;
	void *function; // address of the pointer to set
} wintun_functions[] = {
	{ "WintunCreateAdapter", &WintunCreateAdapter },
	{ "WintunCloseAdapter", &WintunCloseAdapter },
	{ "WintunGetAdapterLUID", &WintunGetAdapterLUID },
	{ "WintunStartSession", &WintunStartSession },
	{ "WintunEndSession", &WintunEndSession },
	{ "WintunGetReadWaitEvent", &WintunGetReadWaitEvent },
	{ "WintunReceivePacket", &WintunReceivePacket },
	{ "WintunReleaseReceivePacket", &WintunReleaseReceivePacket },
	{ "WintunAllocateSendPacket", &WintunAllocateSendPacket },
	{ "WintunSendPacket", &WintunSendPacket }
};

struct adapter {
	void *handle;
	void *session;
	HANDLE stop_event;
	NET_LUID luid;
	char name[64];
};

int ofv_geteuid(void)
{
	TOKEN_ELEVATION elevation = { 0 };
	HANDLE token;
	DWORD size;

	if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
		GetTokenInformation(token, TokenElevation, &elevation,
		                    sizeof(elevation), &size);
		CloseHandle(token);
	}
	return elevation.TokenIsElevated ? 0 : 1;
}

static int load_wintun(void)
{
	static HMODULE module;

	if (module)
		return 0;

	/*
	 * Never load it from the current directory or from the PATH: this
	 * process runs as administrator.
	 */
	module = LoadLibraryExW(L"wintun.dll", NULL,
	                        LOAD_LIBRARY_SEARCH_APPLICATION_DIR
	                        | LOAD_LIBRARY_SEARCH_SYSTEM32);
	if (!module) {
		win_log_error("Could not load wintun.dll", GetLastError());
		log_error("It must be in the same folder as openfortivpn.exe. Get it from https://www.wintun.net\n");
		return -1;
	}

	for (size_t i = 0; i < ARRAYSIZE(wintun_functions); i++) {
		FARPROC function = GetProcAddress(module, wintun_functions[i].name);

		if (!function) {
			win_log_error(wintun_functions[i].name, GetLastError());
			FreeLibrary(module);
			module = NULL;
			return -1;
		}
		memcpy(wintun_functions[i].function, &function, sizeof(function));
	}
	return 0;
}

struct adapter *adapter_open(void)
{
	/*
	 * With an identifier that does not change, Windows recognizes the
	 * network and does not register a new one for each connection.
	 */
	static const GUID guid = {
		0x6f1d3c52, 0x8a0e, 0x4b7b,
		{ 0x9c, 0x2e, 0x51, 0xf0, 0x7d, 0xa4, 0x36, 0xe8 }
	};
	WCHAR name[ARRAYSIZE(ADAPTER_NAME) + 16] = ADAPTER_NAME;
	struct adapter *adapter;
	NET_LUID luid;
	int in_use;

	if (load_wintun())
		return NULL;

	adapter = calloc(1, sizeof(*adapter));
	if (!adapter) {
		log_error("calloc: %s\n", strerror(errno));
		return NULL;
	}

	/* Another instance may be running */
	in_use = ConvertInterfaceAliasToLuid(name, &luid) == NO_ERROR;
	if (in_use)
		_snwprintf(name, ARRAYSIZE(name), ADAPTER_NAME L"-%lu",
		           GetCurrentProcessId());
	WideCharToMultiByte(CP_UTF8, 0, name, -1, adapter->name,
	                    sizeof(adapter->name), NULL, NULL);

	adapter->stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
	if (!adapter->stop_event) {
		win_log_error("CreateEvent", GetLastError());
		goto err;
	}

	adapter->handle = WintunCreateAdapter(name, ADAPTER_NAME,
	                                      in_use ? NULL : &guid);
	if (!adapter->handle) {
		win_log_error("Could not create the network interface",
		              GetLastError());
		goto err;
	}
	WintunGetAdapterLUID(adapter->handle, &adapter->luid);

	adapter->session = WintunStartSession(adapter->handle, RING_CAPACITY);
	if (!adapter->session) {
		win_log_error("Could not start the network interface",
		              GetLastError());
		goto err;
	}
	return adapter;

err:
	adapter_close(adapter);
	return NULL;
}

void adapter_close(struct adapter *adapter)
{
	if (adapter->session)
		WintunEndSession(adapter->session);
	if (adapter->handle)
		WintunCloseAdapter(adapter->handle);
	if (adapter->stop_event)
		CloseHandle(adapter->stop_event);
	free(adapter);
}

const char *adapter_name(const struct adapter *adapter)
{
	return adapter->name;
}

int adapter_configure(struct adapter *adapter, const uint8_t ip[4],
                      unsigned int mtu)
{
	MIB_UNICASTIPADDRESS_ROW address;
	MIB_IPINTERFACE_ROW iface;
	DWORD ret;

	/* IPv4 may need some time to bind to a new interface */
	for (int i = 0; ; i++) {
		InitializeIpInterfaceEntry(&iface);
		iface.Family = AF_INET;
		iface.InterfaceLuid = adapter->luid;
		ret = GetIpInterfaceEntry(&iface);
		if (ret != ERROR_NOT_FOUND || i >= 50)
			break;
		Sleep(100);
	}
	if (ret != NO_ERROR) {
		win_log_error("GetIpInterfaceEntry", ret);
		return -1;
	}

	iface.SitePrefixLength = 0; // or else SetIpInterfaceEntry() fails
	iface.NlMtu = mtu;
	iface.DadTransmits = 0;
	iface.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
	/* Prefer the name servers of the VPN, and its routes */
	iface.UseAutomaticMetric = FALSE;
	iface.Metric = 1;
	ret = SetIpInterfaceEntry(&iface);
	if (ret != NO_ERROR) {
		win_log_error("SetIpInterfaceEntry", ret);
		return -1;
	}

	InitializeUnicastIpAddressEntry(&address);
	address.InterfaceLuid = adapter->luid;
	address.Address.Ipv4.sin_family = AF_INET;
	memcpy(&address.Address.Ipv4.sin_addr, ip, 4);
	address.OnLinkPrefixLength = 32;
	address.DadState = IpDadStatePreferred;
	ret = CreateUnicastIpAddressEntry(&address);
	if (ret != NO_ERROR && ret != ERROR_OBJECT_ALREADY_EXISTS) {
		win_log_error("CreateUnicastIpAddressEntry", ret);
		return -1;
	}
	return 0;
}

int adapter_read(struct adapter *adapter, uint8_t *packet, size_t size,
                 unsigned int timeout)
{
	HANDLE events[] = {
		adapter->stop_event,
		WintunGetReadWaitEvent(adapter->session)
	};

	while (1) {
		DWORD len, ret;
		BYTE *data = WintunReceivePacket(adapter->session, &len);

		if (data) {
			/* Windows also sends IPv6 packets, that we do not support */
			int valid = len > 0 && len <= size && data[0] >> 4 == 4;

			if (valid)
				memcpy(packet, data, len);
			WintunReleaseReceivePacket(adapter->session, data);
			if (valid)
				return len;
			continue;
		}
		if (GetLastError() != ERROR_NO_MORE_ITEMS) {
			win_log_error("WintunReceivePacket", GetLastError());
			return -1;
		}

		ret = WaitForMultipleObjects(ARRAYSIZE(events), events, FALSE,
		                             timeout);
		if (ret == WAIT_TIMEOUT)
			return 0;
		if (ret != WAIT_OBJECT_0 + 1)
			return -1;
	}
}

int adapter_write(struct adapter *adapter, const uint8_t *packet, size_t len)
{
	BYTE *data;

	if (len == 0 || len > 0xffff)
		return 0;

	data = WintunAllocateSendPacket(adapter->session, len);
	if (!data) {
		/* If Windows does not keep up, drop packets like a router does */
		if (GetLastError() == ERROR_BUFFER_OVERFLOW)
			return 0;
		win_log_error("WintunAllocateSendPacket", GetLastError());
		return -1;
	}
	memcpy(data, packet, len);
	WintunSendPacket(adapter->session, data);
	return 0;
}

void adapter_stop(struct adapter *adapter)
{
	SetEvent(adapter->stop_event);
}
