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

#include <wincrypt.h>

#include <openssl/ssl.h>
#include <openssl/x509.h>

void win_init_openssl(void)
{
	/*
	 * An OpenSSL configuration can load code in this process, which runs as
	 * administrator. Never use one: other users may be able to create the
	 * default openssl.cnf, and any program of this user can set
	 * OPENSSL_CONF without being administrator.
	 */
	OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL);
}

static PCCERT_CONTEXT add_to_store(HCERTSTORE store, X509 *cert)
{
	unsigned char *der = NULL;
	PCCERT_CONTEXT context = NULL;
	int len = i2d_X509(cert, &der);

	if (len <= 0)
		return NULL;
	CertAddEncodedCertificateToStore(store, X509_ASN_ENCODING, der, len,
	                                 CERT_STORE_ADD_ALWAYS, &context);
	OPENSSL_free(der);
	return context;
}

static int verify_chain(PCCERT_CONTEXT cert, HCERTSTORE store, const char *host)
{
	static char server_auth[] = szOID_PKIX_KP_SERVER_AUTH;
	LPSTR usages[] = { server_auth };
	CERT_CHAIN_PARA chain_para = { .cbSize = sizeof(chain_para) };
	SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl_para = { .cbSize = sizeof(ssl_para) };
	CERT_CHAIN_POLICY_PARA policy = { .cbSize = sizeof(policy) };
	CERT_CHAIN_POLICY_STATUS status = { .cbSize = sizeof(status) };
	PCCERT_CHAIN_CONTEXT chain;
	WCHAR name[256];
	int valid = 0;

	if (!MultiByteToWideChar(CP_UTF8, 0, host, -1, name, ARRAYSIZE(name)))
		return 0;

	chain_para.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
	chain_para.RequestedUsage.Usage.cUsageIdentifier = 1;
	chain_para.RequestedUsage.Usage.rgpszUsageIdentifier = usages;
	if (!CertGetCertificateChain(NULL, cert, NULL, store, &chain_para,
	                             0, NULL, &chain)) {
		win_log_error("CertGetCertificateChain", GetLastError());
		return 0;
	}

	ssl_para.dwAuthType = AUTHTYPE_SERVER;
	ssl_para.pwszServerName = name;
	policy.pvExtraPolicyPara = &ssl_para;
	if (CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain,
	                                     &policy, &status))
		valid = status.dwError == 0;
	if (!valid)
		log_debug("Windows rejects the gateway certificate (0x%08x).\n",
		          (unsigned int) status.dwError);
	CertFreeCertificateChain(chain);
	return valid;
}

int win_verify_cert(struct ssl_st *ssl, const char *host)
{
	struct stack_st_X509 *peer_chain = SSL_get_peer_cert_chain(ssl);
	X509 *cert = SSL_get_peer_certificate(ssl);
	PCCERT_CONTEXT context = NULL;
	HCERTSTORE store;
	int valid = 0;

	if (!cert)
		return 0;

	store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
	if (store) {
		/* The intermediate certificates sent by the gateway */
		for (int i = 0; i < sk_X509_num(peer_chain); i++) {
			context = add_to_store(store, sk_X509_value(peer_chain, i));
			if (context)
				CertFreeCertificateContext(context);
		}
		context = add_to_store(store, cert);
		if (context) {
			valid = verify_chain(context, store, host);
			CertFreeCertificateContext(context);
		}
		CertCloseStore(store, 0);
	}
	X509_free(cert);
	return valid;
}
