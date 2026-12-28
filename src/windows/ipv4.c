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
 * Routes and name servers on Windows. This replaces ../ipv4.c.
 */

#include "compat.h"
#include "../ipv4.h"
#include "../tunnel.h"
#include "../log.h"

/*
 * SetInterfaceDnsSettings() exists since Windows 10 version 2004 and is not
 * declared by MinGW-w64.
 */
#define OFV_DNS_SETTINGS_VERSION1	1
#define OFV_DNS_SETTING_NAMESERVER	0x0002
#define OFV_DNS_SETTING_SEARCHLIST	0x0004

struct ofv_dns_settings {
	ULONG version;
	ULONG64 flags;
	WCHAR *domain;
	WCHAR *name_server;
	WCHAR *search_list;
	ULONG registration_enabled;
	ULONG register_adapter_name;
	ULONG enable_llmnr;
	ULONG query_adapter_name;
	WCHAR *profile_name_server;
};

static MIB_IPFORWARD_ROW2 gateway_route;

static int get_tunnel_luid(const struct tunnel *tunnel, NET_LUID *luid)
{
	WCHAR alias[ROUTE_IFACE_LEN];
	DWORD ret = ERROR_INVALID_NAME;

	if (MultiByteToWideChar(CP_UTF8, 0, tunnel->ppp_iface, -1,
	                        alias, ARRAYSIZE(alias)))
		ret = ConvertInterfaceAliasToLuid(alias, luid);
	if (ret != NO_ERROR) {
		win_log_error("Could not find the network interface", ret);
		return -1;
	}
	return 0;
}

static void init_route(MIB_IPFORWARD_ROW2 *row, struct in_addr dest, int prefix_len)
{
	InitializeIpForwardEntry(row);
	row->DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
	row->DestinationPrefix.Prefix.Ipv4.sin_addr = dest;
	row->DestinationPrefix.PrefixLength = prefix_len;
	row->NextHop.Ipv4.sin_family = AF_INET;
	row->Metric = 0;
	row->Protocol = MIB_IPPROTO_NETMGMT;
}

static int add_tunnel_route(const NET_LUID *luid, struct in_addr dest, int prefix_len)
{
	MIB_IPFORWARD_ROW2 row;
	DWORD ret;

	if (prefix_len == 0) {
		/*
		 * Cover everything with two routes. They are more specific
		 * than the current default route, so they win whatever its
		 * metric is and there is no need to remove it.
		 */
		dest.s_addr = 0;
		if (add_tunnel_route(luid, dest, 1))
			return -1;
		dest.s_addr = htonl(0x80000000);
		return add_tunnel_route(luid, dest, 1);
	}

	/* Windows refuses destinations with bits set out of the mask */
	dest.s_addr &= htonl(0xffffffffU << (32 - prefix_len));
	log_debug("Adding route to %s/%d\n", inet_ntoa(dest), prefix_len);
	init_route(&row, dest, prefix_len);
	row.InterfaceLuid = *luid;
	ret = CreateIpForwardEntry2(&row);
	if (ret == ERROR_OBJECT_ALREADY_EXISTS) {
		log_info("Route to %s/%d exists already.\n",
		         inet_ntoa(dest), prefix_len);
	} else if (ret != NO_ERROR) {
		log_warn("Could not set route to %s/%d.\n",
		         inet_ntoa(dest), prefix_len);
		win_log_error("CreateIpForwardEntry2", ret);
		return -1;
	}
	return 0;
}

/*
 * Keeps the connection to the gateway out of the tunnel. This must be called
 * before adding routes through the tunnel.
 */
static int protect_gateway_route(struct tunnel *tunnel)
{
	SOCKADDR_INET dest = { 0 }, source;
	MIB_IPFORWARD_ROW2 best;
	DWORD ret;

	dest.Ipv4.sin_family = AF_INET;
	dest.Ipv4.sin_addr = tunnel->config->gateway_ip;
	ret = GetBestRoute2(NULL, 0, NULL, &dest, 0, &best, &source);
	if (ret != NO_ERROR) {
		win_log_error("Could not get route to gateway", ret);
		return -1;
	}

	init_route(&gateway_route, tunnel->config->gateway_ip, 32);
	gateway_route.InterfaceLuid = best.InterfaceLuid;
	gateway_route.NextHop = best.NextHop;
	log_debug("Setting route to vpn server...\n");
	ret = CreateIpForwardEntry2(&gateway_route);
	if (ret == ERROR_OBJECT_ALREADY_EXISTS) {
		log_info("Route to vpn server exists already.\n");
		return 0;
	}
	if (ret != NO_ERROR) {
		win_log_error("Could not set route to vpn server", ret);
		return -1;
	}
	tunnel->ipv4.route_to_vpn_is_added = 1;
	return 0;
}

int ipv4_drop_wrong_route(struct tunnel *tunnel)
{
	/* Only pppd adds such a route */
	(void) tunnel;
	return 0;
}

int ipv4_add_split_vpn_route(struct tunnel *tunnel, char *dest, char *mask,
                             char *gateway)
{
	struct ipv4_config *ipv4 = &tunnel->ipv4;
	struct rtentry *route;

	/* All routes are "on-link": there is only one peer in the tunnel */
	(void) gateway;

	if (ipv4->split_routes == MAX_SPLIT_ROUTES)
		return -1;
	if (ipv4->split_routes % STEP_SPLIT_ROUTES == 0) {
		size_t count = ipv4->split_routes + STEP_SPLIT_ROUTES;
		void *new_ptr = realloc(ipv4->split_rt, count * sizeof(*route));

		if (!new_ptr)
			return -1;
		ipv4->split_rt = new_ptr;
	}
	route = &ipv4->split_rt[ipv4->split_routes++];
	memset(route, 0, sizeof(*route));
	route_dest(route).s_addr = inet_addr(dest);
	route_mask(route).s_addr = inet_addr(mask);
	return 0;
}

static int mask_to_prefix_len(struct in_addr mask)
{
	uint32_t bits = ntohl(mask.s_addr);
	int len = 0;

	while (bits & 0x80000000) {
		bits <<= 1;
		len++;
	}
	return bits ? -1 : len;
}

int ipv4_set_tunnel_routes(struct tunnel *tunnel)
{
	struct ipv4_config *ipv4 = &tunnel->ipv4;
	NET_LUID luid;
	int ret;

	if (get_tunnel_luid(tunnel, &luid))
		return -1;

	ret = protect_gateway_route(tunnel);

	if (ipv4->split_routes == 0) {
		struct in_addr any = { 0 };

		/* Do not cut the connection to the gateway */
		return ret ? ret : add_tunnel_route(&luid, any, 0);
	}

	for (int i = 0; i < ipv4->split_routes; i++) {
		struct rtentry *route = &ipv4->split_rt[i];
		int prefix_len = mask_to_prefix_len(route_mask(route));

		if (prefix_len < 0) {
			log_warn("Ignoring route to %s with an invalid mask.\n",
			         inet_ntoa(route_dest(route)));
			ret = -1;
			continue;
		}
		if (prefix_len == 32 && route_dest(route).s_addr
		    == tunnel->config->gateway_ip.s_addr) {
			log_debug("Skipping route to tunnel gateway.\n");
			continue;
		}
		if (add_tunnel_route(&luid, route_dest(route), prefix_len))
			ret = -1;
	}
	return ret;
}

int ipv4_restore_routes(struct tunnel *tunnel)
{
	/* The other routes disappear with the network interface */
	if (tunnel->ipv4.route_to_vpn_is_added) {
		DWORD ret = DeleteIpForwardEntry2(&gateway_route);

		if (ret != NO_ERROR && ret != ERROR_NOT_FOUND)
			win_log_error("Could not delete route to vpn server", ret);
		tunnel->ipv4.route_to_vpn_is_added = 0;
	}
	return 0;
}

/*
 * Looks for a rule of the Name Resolution Policy Table that applies to all
 * names. Such rules take precedence over the name servers of the interfaces.
 */
static int has_catch_all_dns_rule(const WCHAR *path)
{
	WCHAR rule[256];
	int found = 0;
	HKEY key;

	if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &key)
	    != ERROR_SUCCESS)
		return 0;
	for (DWORD i = 0; !found; i++) {
		WCHAR names[1024];
		DWORD len = ARRAYSIZE(rule), size = sizeof(names);

		if (RegEnumKeyExW(key, i, rule, &len, NULL, NULL, NULL, NULL)
		    != ERROR_SUCCESS)
			break;
		/* This is a list of strings, which ends with an empty one */
		if (RegGetValueW(key, rule, L"Name", RRF_RT_REG_MULTI_SZ, NULL,
		                 names, &size) != ERROR_SUCCESS)
			continue;
		for (WCHAR *name = names; *name; name += wcslen(name) + 1)
			if (wcscmp(name, L".") == 0)
				found = 1;
	}
	RegCloseKey(key);
	return found;
}

static void warn_about_dns_rules(void)
{
	static const WCHAR local[] =
	        L"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig";
	static const WCHAR group_policy[] =
	        L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\DnsPolicyConfig";

	if (has_catch_all_dns_rule(local) || has_catch_all_dns_rule(group_policy))
		log_warn("Another program, probably another VPN, forces Windows to use its own name servers. Names from this VPN may not resolve until it is disconnected.\n");
}

int ipv4_add_nameservers_to_resolv_conf(struct tunnel *tunnel)
{
	struct ipv4_config *ipv4 = &tunnel->ipv4;
	struct ofv_dns_settings settings = {
		.version = OFV_DNS_SETTINGS_VERSION1
	};
	DWORD (*set_dns_settings)(GUID guid, const struct ofv_dns_settings *settings);
	FARPROC function;
	char servers[2 * INET_ADDRSTRLEN + 1] = "";
	WCHAR wide_servers[ARRAYSIZE(servers)];
	WCHAR wide_suffix[MAX_DOMAIN_LENGTH + 1];
	NET_LUID luid;
	GUID guid;
	DWORD ret;

	if (ipv4->ns1_addr.s_addr != 0)
		strcat(servers, inet_ntoa(ipv4->ns1_addr));
	if (ipv4->ns2_addr.s_addr != 0) {
		if (servers[0])
			strcat(servers, ",");
		strcat(servers, inet_ntoa(ipv4->ns2_addr));
	}
	if (servers[0]) {
		MultiByteToWideChar(CP_UTF8, 0, servers, -1,
		                    wide_servers, ARRAYSIZE(wide_servers));
		settings.flags |= OFV_DNS_SETTING_NAMESERVER;
		settings.name_server = wide_servers;
		warn_about_dns_rules();
	}
	if (ipv4->dns_suffix && ipv4->dns_suffix[0]) {
		if (MultiByteToWideChar(CP_UTF8, 0, ipv4->dns_suffix, -1,
		                        wide_suffix, ARRAYSIZE(wide_suffix))) {
			for (WCHAR *c = wide_suffix; *c; c++)
				if (*c == L';' || *c == L' ')
					*c = L',';
			settings.flags |= OFV_DNS_SETTING_SEARCHLIST;
			settings.search_list = wide_suffix;
		} else {
			log_warn("Ignoring DNS suffix, which is too long.\n");
		}
	}
	if (settings.flags == 0) {
		log_debug("The gateway did not give any name server.\n");
		return 0;
	}

	function = GetProcAddress(GetModuleHandleW(L"iphlpapi.dll"),
	                          "SetInterfaceDnsSettings");
	if (!function) {
		log_error("Setting name servers requires Windows 10 version 2004 or later.\n");
		return -1;
	}
	memcpy(&set_dns_settings, &function, sizeof(function));
	if (get_tunnel_luid(tunnel, &luid))
		return -1;
	ret = ConvertInterfaceLuidToGuid(&luid, &guid);
	if (ret == NO_ERROR)
		ret = set_dns_settings(guid, &settings);
	if (ret != NO_ERROR) {
		win_log_error("Could not set the name servers", ret);
		return -1;
	}
	return 0;
}

int ipv4_del_nameservers_from_resolv_conf(struct tunnel *tunnel)
{
	/* They disappear with the network interface */
	(void) tunnel;
	return 0;
}
