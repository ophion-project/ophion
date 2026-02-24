/*
 *  libop: a library used by ircd-ratbox and other things
 *  mbedtls.c: ARM MbedTLS backend
 *
 *  Copyright (C) 2007-2008 ircd-ratbox development team
 *  Copyright (C) 2007-2008 Aaron Sethman <androsyn@ratbox.org>
 *  Copyright (C) 2015 William Pitcock <nenolod@dereferenced.org>
 *  Copyright (C) 2016 Aaron Jones <aaronmdjones@gmail.com>
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301
 *  USA
 *
 */

#include <libop_config.h>
#include <op_lib.h>

#ifdef HAVE_MBEDTLS

#include <commio-int.h>
#include <commio-ssl.h>
#include <stdbool.h>

#include "mbedtls_ratbox.h"

typedef enum
{
	OP_FD_TLS_DIRECTION_IN = 0,
	OP_FD_TLS_DIRECTION_OUT = 1
} op_fd_tls_direction;

#define OP_MAX_CIPHERSUITES 512

typedef struct
{
	mbedtls_x509_crt	 crt;
	mbedtls_pk_context	 key;
	mbedtls_dhm_context	 dhp;
	mbedtls_ssl_config	 server_cfg;
	mbedtls_ssl_config	 client_cfg;
	size_t			 refcount;
	int			 suites[OP_MAX_CIPHERSUITES + 1];
} op_mbedtls_cfg_context;

typedef struct
{
	op_mbedtls_cfg_context	*cfg;
	mbedtls_ssl_context	 ssl;
} op_mbedtls_ssl_context;

#define SSL_C(x)  ((op_mbedtls_ssl_context *) (x)->ssl)->cfg
#define SSL_P(x) &((op_mbedtls_ssl_context *) (x)->ssl)->ssl

static mbedtls_ctr_drbg_context ctr_drbg_ctx;
static mbedtls_entropy_context entropy_ctx;

static mbedtls_x509_crt dummy_ca_ctx;
static op_mbedtls_cfg_context *op_mbedtls_cfg = NULL;

/* -------------------------------------------------------------------------
 * SNI context table for mbedTLS
 * ------------------------------------------------------------------------- */
#define MBEDTLS_SNI_MAX 16

typedef struct
{
	char                    *hostname;
	op_mbedtls_cfg_context  *cfg;
} mbedtls_sni_entry_t;

static mbedtls_sni_entry_t mbedtls_sni_table[MBEDTLS_SNI_MAX];
static int mbedtls_sni_count = 0;

static int
mbedtls_sni_cb(void *p_info, mbedtls_ssl_context *ssl,
               const unsigned char *name, size_t name_len)
{
	(void) p_info;

	for(int i = 0; i < mbedtls_sni_count; i++)
	{
		if(strlen(mbedtls_sni_table[i].hostname) == name_len &&
		   strncasecmp(mbedtls_sni_table[i].hostname, (const char *)name, name_len) == 0)
		{
			op_mbedtls_cfg_context *const cfg = mbedtls_sni_table[i].cfg;
			return mbedtls_ssl_set_hs_own_cert(ssl, &cfg->crt, &cfg->key);
		}
	}
	return 0; /* no match — use default */
}

static void
mbedtls_register_sni_cb(op_mbedtls_cfg_context *cfg)
{
	if(mbedtls_sni_count > 0)
		mbedtls_ssl_conf_sni(&cfg->server_cfg, mbedtls_sni_cb, NULL);
}



struct ssl_connect
{
	CNCB *callback;
	void *data;
	int timeout;
};

static const char *op_ssl_strerror(int);
static void op_ssl_connect_realcb(op_fde_t *, int, struct ssl_connect *);



/*
 * Internal MbedTLS-specific code
 */

static void
op_mbedtls_cfg_incref(op_mbedtls_cfg_context *const cfg)
{
	lop_assert(cfg->refcount > 0);

	cfg->refcount++;
}

static void
op_mbedtls_cfg_decref(op_mbedtls_cfg_context *const cfg)
{
	if(cfg == NULL)
		return;

	lop_assert(cfg->refcount > 0);

	if((--cfg->refcount) > 0)
		return;

	mbedtls_ssl_config_free(&cfg->client_cfg);
	mbedtls_ssl_config_free(&cfg->server_cfg);
	mbedtls_dhm_free(&cfg->dhp);
	mbedtls_pk_free(&cfg->key);
	mbedtls_x509_crt_free(&cfg->crt);

	op_free(cfg);
}

static int
op_sock_net_recv(void *const context_ptr, unsigned char *const buf, const size_t count)
{
	const int fd = op_get_fd((op_fde_t *)context_ptr);

	const int ret = (int) read(fd, buf, count);

	if(ret < 0 && op_ignore_errno(errno))
		return MBEDTLS_ERR_SSL_WANT_READ;

	return ret;
}

static int
op_sock_net_xmit(void *const context_ptr, const unsigned char *const buf, const size_t count)
{
	const int fd = op_get_fd((op_fde_t *)context_ptr);

	const int ret = (int) write(fd, buf, count);

	if(ret < 0 && op_ignore_errno(errno))
		return MBEDTLS_ERR_SSL_WANT_WRITE;

	return ret;
}

static void
op_ssl_init_fd(op_fde_t *const F, const op_fd_tls_direction dir)
{
	op_mbedtls_ssl_context *const mbed_ssl_ctx = op_malloc(sizeof *mbed_ssl_ctx);

	if(mbed_ssl_ctx == NULL)
	{
		op_lib_log("%s: op_malloc: allocation failure", __func__);
		op_close(F);
		return;
	}

	mbedtls_ssl_config *mbed_config = NULL;

	switch(dir)
	{
	case OP_FD_TLS_DIRECTION_IN:
		mbed_config = &op_mbedtls_cfg->server_cfg;
		break;
	case OP_FD_TLS_DIRECTION_OUT:
		mbed_config = &op_mbedtls_cfg->client_cfg;
		break;
	}

	mbedtls_ssl_init(&mbed_ssl_ctx->ssl);

	int ret;

	if((ret = mbedtls_ssl_setup(&mbed_ssl_ctx->ssl, mbed_config)) != 0)
	{
		op_lib_log("%s: ssl_setup: %s", __func__, op_ssl_strerror(ret));
		mbedtls_ssl_free(&mbed_ssl_ctx->ssl);
		op_free(mbed_ssl_ctx);
		op_close(F);
		return;
	}

	mbedtls_ssl_set_bio(&mbed_ssl_ctx->ssl, F, op_sock_net_xmit, op_sock_net_recv, NULL);

	op_mbedtls_cfg_incref(op_mbedtls_cfg);
	mbed_ssl_ctx->cfg = op_mbedtls_cfg;

	F->ssl = mbed_ssl_ctx;
}

static op_mbedtls_cfg_context *
op_mbedtls_cfg_new(bool verify)
{
	op_mbedtls_cfg_context *const cfg = op_malloc(sizeof *cfg);

	if(cfg == NULL)
		return NULL;

	mbedtls_x509_crt_init(&cfg->crt);
	mbedtls_pk_init(&cfg->key);
	mbedtls_dhm_init(&cfg->dhp);
	mbedtls_ssl_config_init(&cfg->server_cfg);
	mbedtls_ssl_config_init(&cfg->client_cfg);

	(void) memset(cfg->suites, 0x00, sizeof cfg->suites);

	cfg->refcount = 1;

	int ret;

	if((ret = mbedtls_ssl_config_defaults(&cfg->server_cfg,
	             MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
	             MBEDTLS_SSL_PRESET_DEFAULT)) != 0)
	{
		op_lib_log("%s: ssl_config_defaults (server): %s", __func__, op_ssl_strerror(ret));
		op_mbedtls_cfg_decref(cfg);
		return NULL;
	}

	if((ret = mbedtls_ssl_config_defaults(&cfg->client_cfg,
	             MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
	             MBEDTLS_SSL_PRESET_DEFAULT)) != 0)
	{
		op_lib_log("%s: ssl_config_defaults (client): %s", __func__, op_ssl_strerror(ret));
		op_mbedtls_cfg_decref(cfg);
		return NULL;
	}

	mbedtls_ssl_conf_rng(&cfg->server_cfg, mbedtls_ctr_drbg_random, &ctr_drbg_ctx);
	mbedtls_ssl_conf_rng(&cfg->client_cfg, mbedtls_ctr_drbg_random, &ctr_drbg_ctx);

	mbedtls_ssl_conf_ca_chain(&cfg->server_cfg, &dummy_ca_ctx, NULL);
	mbedtls_ssl_conf_ca_chain(&cfg->client_cfg, &dummy_ca_ctx, NULL);

	mbedtls_ssl_conf_authmode(&cfg->server_cfg, verify ? MBEDTLS_SSL_VERIFY_OPTIONAL : MBEDTLS_SSL_VERIFY_NONE);
	mbedtls_ssl_conf_authmode(&cfg->client_cfg, MBEDTLS_SSL_VERIFY_NONE);

	mbedtls_ssl_conf_min_version(&cfg->server_cfg, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_2);
	mbedtls_ssl_conf_min_version(&cfg->client_cfg, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_2);

	#ifdef MBEDTLS_SSL_LEGACY_BREAK_HANDSHAKE
	mbedtls_ssl_conf_legacy_renegotiation(&cfg->client_cfg, MBEDTLS_SSL_LEGACY_BREAK_HANDSHAKE);
	#endif

	#ifdef MBEDTLS_SSL_SESSION_TICKETS_DISABLED
	mbedtls_ssl_conf_session_tickets(&cfg->client_cfg, MBEDTLS_SSL_SESSION_TICKETS_DISABLED);
	#endif

	return cfg;
}

static void
op_ssl_accept_common(op_fde_t *const F, void *const data)
{
	lop_assert(F != NULL);
	lop_assert(F->accept != NULL);
	lop_assert(F->accept->callback != NULL);
	lop_assert(F->ssl != NULL);

	(void) data;

	const int ret = mbedtls_ssl_handshake(SSL_P(F));

	switch(ret)
	{
	case 0:
		F->handshake_count++;
		break;
	case MBEDTLS_ERR_SSL_WANT_READ:
		op_setselect(F, OP_SELECT_READ, op_ssl_accept_common, NULL);
		return;
	case MBEDTLS_ERR_SSL_WANT_WRITE:
		op_setselect(F, OP_SELECT_WRITE, op_ssl_accept_common, NULL);
		return;
	default:
		errno = EIO;
		F->ssl_errno = (unsigned long) -ret;
		F->accept->callback(F, OP_ERROR_SSL, NULL, 0, F->accept->data);
		return;
	}

	op_settimeout(F, 0, NULL, NULL);
	op_setselect(F, OP_SELECT_READ | OP_SELECT_WRITE, NULL, NULL);

	struct acceptdata *const ad = F->accept;
	F->accept = NULL;
	ad->callback(F, OP_OK, (struct sockaddr *)&ad->S, ad->addrlen, ad->data);
	op_free(ad);
}

static void
op_ssl_connect_common(op_fde_t *const F, void *const data)
{
	lop_assert(F != NULL);
	lop_assert(F->ssl != NULL);

	const int ret = mbedtls_ssl_handshake(SSL_P(F));

	switch(ret)
	{
	case 0:
		F->handshake_count++;
		break;
	case MBEDTLS_ERR_SSL_WANT_READ:
		op_setselect(F, OP_SELECT_READ, op_ssl_connect_common, data);
		return;
	case MBEDTLS_ERR_SSL_WANT_WRITE:
		op_setselect(F, OP_SELECT_WRITE, op_ssl_connect_common, data);
		return;
	default:
		errno = EIO;
		F->ssl_errno = (unsigned long) -ret;
		op_ssl_connect_realcb(F, OP_ERROR_SSL, data);
		return;
	}

	op_ssl_connect_realcb(F, OP_OK, data);
}

static const char *
op_ssl_strerror(int err)
{
	static char errbuf[4096];

	if (err < 0)
		err = -err;

#ifdef MBEDTLS_ERROR_C
	char mbed_errbuf[512];
	mbedtls_strerror(err, mbed_errbuf, sizeof mbed_errbuf);
	(void) snprintf(errbuf, sizeof errbuf, "-0x%X: %s", (unsigned int) err, mbed_errbuf);
#else
	(void) snprintf(errbuf, sizeof errbuf, "-0x%X", (unsigned int) err);
#endif

	return errbuf;
}

static int
op_make_certfp(const mbedtls_x509_crt *const peer_cert, uint8_t certfp[const OP_SSL_CERTFP_LEN], const int method)
{
	size_t hashlen = 0;
	mbedtls_md_type_t md_type;
	bool spki = false;

	switch(method)
	{
	case OP_SSL_CERTFP_METH_CERT_SHA1:
		md_type = MBEDTLS_MD_SHA1;
		hashlen = OP_SSL_CERTFP_LEN_SHA1;
		break;
	case OP_SSL_CERTFP_METH_SPKI_SHA256:
		spki = true;
	case OP_SSL_CERTFP_METH_CERT_SHA256:
		md_type = MBEDTLS_MD_SHA256;
		hashlen = OP_SSL_CERTFP_LEN_SHA256;
		break;
	case OP_SSL_CERTFP_METH_SPKI_SHA512:
		spki = true;
	case OP_SSL_CERTFP_METH_CERT_SHA512:
		md_type = MBEDTLS_MD_SHA512;
		hashlen = OP_SSL_CERTFP_LEN_SHA512;
		break;
	default:
		return 0;
	}

	const mbedtls_md_info_t *const md_info = mbedtls_md_info_from_type(md_type);
	if(md_info == NULL)
		return 0;

	int ret;
	void* data = peer_cert->raw.p;
	size_t datalen = peer_cert->raw.len;
	unsigned char der_pubkey[8192];

	if(spki)
	{
		// Compiler may complain about dropping const qualifier on the cast below
		// See <https://github.com/ARMmbed/mbedtls/issues/396> -- this is okay

		if((ret = mbedtls_pk_write_pubkey_der((mbedtls_pk_context *)&peer_cert->pk,
		                                       der_pubkey, sizeof der_pubkey)) < 0)
		{
			op_lib_log("op_get_ssl_certfp: pk_write_pubkey_der: %s", op_ssl_strerror(ret));
			return 0;
		}
		data = der_pubkey + (sizeof(der_pubkey) - (size_t)ret);
		datalen = (size_t)ret;
	}

	if((ret = mbedtls_md(md_info, data, datalen, certfp)) != 0)
	{
		op_lib_log("op_get_ssl_certfp: mbedtls_md: %s", op_ssl_strerror(ret));
		return 0;
	}

	return (int) hashlen;
}



/*
 * External MbedTLS-specific code
 */

void
op_ssl_shutdown(op_fde_t *const F)
{
	if(F == NULL || F->ssl == NULL)
		return;

	for(int i = 0; i < 4; i++)
	{
		int ret = mbedtls_ssl_close_notify(SSL_P(F));

		if(ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE)
			break;
	}

	mbedtls_ssl_free(SSL_P(F));
	op_mbedtls_cfg_decref(SSL_C(F));

	op_free(F->ssl);
	F->ssl = NULL;
}

int
op_init_ssl(void)
{
	mbedtls_ctr_drbg_init(&ctr_drbg_ctx);
	mbedtls_entropy_init(&entropy_ctx);

	int ret;

	if((ret = mbedtls_ctr_drbg_seed(&ctr_drbg_ctx, mbedtls_entropy_func, &entropy_ctx,
	    (const unsigned char *)op_mbedtls_personal_str, sizeof(op_mbedtls_personal_str))) != 0)
	{
		op_lib_log("%s: ctr_drbg_seed: %s", __func__, op_ssl_strerror(ret));
		return 0;
	}

	if((ret = mbedtls_x509_crt_parse_der(&dummy_ca_ctx, op_mbedtls_dummy_ca_certificate,
	                                     sizeof(op_mbedtls_dummy_ca_certificate))) != 0)
	{
		op_lib_log("%s: x509_crt_parse_der (Dummy CA): %s", __func__, op_ssl_strerror(ret));
		return 0;
	}

	op_lib_log("%s: MbedTLS backend initialised", __func__);
	return 1;
}

int
op_setup_ssl_server(const char *const certfile, const char *keyfile,
                    const char *const dhfile, const char *const cipherlist, bool verify)
{
	if(certfile == NULL)
	{
		op_lib_log("%s: no certificate file specified", __func__);
		return 0;
	}

	if(keyfile == NULL)
		keyfile = certfile;

	op_mbedtls_cfg_context *const newcfg = op_mbedtls_cfg_new(verify);

	if(newcfg == NULL)
	{
		op_lib_log("%s: op_mbedtls_cfg_new: allocation failed", __func__);
		return 0;
	}

	int ret;

	if((ret = mbedtls_x509_crt_parse_file(&newcfg->crt, certfile)) != 0)
	{
		op_lib_log("%s: x509_crt_parse_file ('%s'): %s", __func__, certfile, op_ssl_strerror(ret));
		op_mbedtls_cfg_decref(newcfg);
		return 0;
	}
	if((ret = mbedtls_pk_parse_keyfile(&newcfg->key, keyfile, NULL)) != 0)
	{
		op_lib_log("%s: pk_parse_keyfile ('%s'): %s", __func__, keyfile, op_ssl_strerror(ret));
		op_mbedtls_cfg_decref(newcfg);
		return 0;
	}
	if((ret = mbedtls_pk_check_pair(&newcfg->crt.pk, &newcfg->key)) != 0)
	{
		op_lib_log("%s: pk_check_pair: public/private key mismatch", __func__);
		op_mbedtls_cfg_decref(newcfg);
		return 0;
	}
	if((ret = mbedtls_ssl_conf_own_cert(&newcfg->server_cfg, &newcfg->crt, &newcfg->key)) != 0)
	{
		op_lib_log("%s: ssl_conf_own_cert (server): %s", __func__, op_ssl_strerror(ret));
		op_mbedtls_cfg_decref(newcfg);
		return 0;
	}
	if((ret = mbedtls_ssl_conf_own_cert(&newcfg->client_cfg, &newcfg->crt, &newcfg->key)) != 0)
	{
		op_lib_log("%s: ssl_conf_own_cert (client): %s", __func__, op_ssl_strerror(ret));
		op_mbedtls_cfg_decref(newcfg);
		return 0;
	}


	/* Absense of DH parameters does not matter with mbedTLS, as it comes with its own defaults
	   Thus, clients can still use DHE- ciphersuites, just over a weaker, common DH group
	   So, we do not consider failure to parse DH parameters as fatal */
	if(dhfile == NULL)
	{
		op_lib_log("%s: no DH parameters file specified", __func__);
	}
	else
	{
		if((ret = mbedtls_dhm_parse_dhmfile(&newcfg->dhp, dhfile)) != 0)
		{
			op_lib_log("%s: dhm_parse_dhmfile ('%s'): %s", __func__, dhfile, op_ssl_strerror(ret));
		}
		else if((ret = mbedtls_ssl_conf_dh_param_ctx(&newcfg->server_cfg, &newcfg->dhp)) != 0)
		{
			op_lib_log("%s: ssl_conf_dh_param_ctx: %s", __func__, op_ssl_strerror(ret));
		}
	}


	const int *op_ciphersuites = newcfg->suites;
	size_t suites_count = 0;

	if(cipherlist != NULL)
	{
		// The cipherlist is (const char *) -- we should not modify it
		char *const cipherlist_dup = strdup(cipherlist);

		if(cipherlist_dup != NULL)
		{
			char *cipher_str = cipherlist_dup;
			char *cipher_idx;

			do
			{
				// Arbitrary, but the same separator as OpenSSL uses
				cipher_idx = strchr(cipher_str, ':');

				// This could legitimately be NULL (last ciphersuite in the list)
				if(cipher_idx != NULL)
					*cipher_idx = '\0';

				size_t cipher_len = strlen(cipher_str);
				int cipher_idn = 0;

				// All MbedTLS ciphersuite names begin with these 4 characters
				if(cipher_len > 4 && strncmp(cipher_str, "TLS-", 4) == 0)
					cipher_idn = mbedtls_ssl_get_ciphersuite_id(cipher_str);

				// Prevent the same ciphersuite being added multiple times
				for(size_t x = 0; cipher_idn != 0 && newcfg->suites[x] != 0; x++)
					if(newcfg->suites[x] == cipher_idn)
						cipher_idn = 0;

				// Add the suite to the list
				if(cipher_idn != 0)
					newcfg->suites[suites_count++] = cipher_idn;

				// Advance the string to the next entry
				if(cipher_idx)
					cipher_str = cipher_idx + 1;

			} while(cipher_idx && suites_count < OP_MAX_CIPHERSUITES);

			if(suites_count == 0)
				op_lib_log("%s: Ciphersuites provided, but could not parse any", __func__);

			free(cipherlist_dup);
		}
		else
		{
			op_lib_log("%s: strdup: %s", __func__, strerror(errno));
		}
	}
	else
	{
		op_lib_log("%s: No ciphersuite list provided", __func__);
	}

	if(suites_count == 0)
	{
		op_lib_log("%s: Using default ciphersuites", __func__);

		op_ciphersuites = op_mbedtls_ciphersuites;
		suites_count = (sizeof(op_mbedtls_ciphersuites) / sizeof(op_mbedtls_ciphersuites[0])) - 1;
	}

	mbedtls_ssl_conf_ciphersuites(&newcfg->server_cfg, op_ciphersuites);
	mbedtls_ssl_conf_ciphersuites(&newcfg->client_cfg, op_ciphersuites);
	op_lib_log("%s: Configured %zu ciphersuites", __func__, suites_count);


	op_mbedtls_cfg_decref(op_mbedtls_cfg);
	op_mbedtls_cfg = newcfg;

	/* Re-register the SNI callback on the new default config if there are
	 * any per-hostname entries in the table. */
	mbedtls_register_sni_cb(op_mbedtls_cfg);

	op_lib_log("%s: TLS configuration successful", __func__);
	return 1;
}

int
op_setup_ssl_server_sni(const char *const hostname,
                        const char *const certfile, const char *keyfile,
                        const char *const dhfile,
                        const char *const cipherlist __attribute__((unused)),
                        bool verify __attribute__((unused)))
{
	if(hostname == NULL || *hostname == '\0')
	{
		op_lib_log("%s: empty hostname; use op_setup_ssl_server for the default certificate",
		           __func__);
		return 0;
	}

	if(certfile == NULL)
	{
		op_lib_log("%s: no certificate file specified for SNI hostname '%s'",
		           __func__, hostname);
		return 0;
	}

	if(keyfile == NULL)
		keyfile = certfile;

	/* Build a minimal cfg_context for this hostname — we only need the
	 * cert and key (used in the SNI callback via mbedtls_ssl_set_hs_own_cert). */
	op_mbedtls_cfg_context *const cfg = op_malloc(sizeof *cfg);
	if(cfg == NULL)
	{
		op_lib_log("%s: op_malloc: allocation failure", __func__);
		return 0;
	}

	mbedtls_x509_crt_init(&cfg->crt);
	mbedtls_pk_init(&cfg->key);
	mbedtls_dhm_init(&cfg->dhp);
	mbedtls_ssl_config_init(&cfg->server_cfg);
	mbedtls_ssl_config_init(&cfg->client_cfg);
	(void) memset(cfg->suites, 0x00, sizeof cfg->suites);
	cfg->refcount = 1;

	int ret;

	if((ret = mbedtls_x509_crt_parse_file(&cfg->crt, certfile)) != 0)
	{
		op_lib_log("%s: x509_crt_parse_file ('%s'): %s", __func__, certfile, op_ssl_strerror(ret));
		op_mbedtls_cfg_decref(cfg);
		return 0;
	}
	if((ret = mbedtls_pk_parse_keyfile(&cfg->key, keyfile, NULL)) != 0)
	{
		op_lib_log("%s: pk_parse_keyfile ('%s'): %s", __func__, keyfile, op_ssl_strerror(ret));
		op_mbedtls_cfg_decref(cfg);
		return 0;
	}
	if((ret = mbedtls_pk_check_pair(&cfg->crt.pk, &cfg->key)) != 0)
	{
		op_lib_log("%s: pk_check_pair: public/private key mismatch for '%s'", __func__, hostname);
		op_mbedtls_cfg_decref(cfg);
		return 0;
	}

	if(dhfile != NULL)
	{
		if((ret = mbedtls_dhm_parse_dhmfile(&cfg->dhp, dhfile)) != 0)
			op_lib_log("%s: dhm_parse_dhmfile ('%s'): %s", __func__, dhfile, op_ssl_strerror(ret));
	}

	/* Replace existing entry for this hostname if present. */
	for(int i = 0; i < mbedtls_sni_count; i++)
	{
		if(strcasecmp(mbedtls_sni_table[i].hostname, hostname) == 0)
		{
			op_mbedtls_cfg_decref(mbedtls_sni_table[i].cfg);
			mbedtls_sni_table[i].cfg = cfg;
			if(op_mbedtls_cfg != NULL)
				mbedtls_register_sni_cb(op_mbedtls_cfg);
			op_lib_log("%s: updated SNI certificate for '%s'", __func__, hostname);
			return 1;
		}
	}

	if(mbedtls_sni_count >= MBEDTLS_SNI_MAX)
	{
		op_lib_log("%s: SNI table full (max %d entries); cannot add '%s'",
		           __func__, MBEDTLS_SNI_MAX, hostname);
		op_mbedtls_cfg_decref(cfg);
		return 0;
	}

	mbedtls_sni_table[mbedtls_sni_count].hostname = strdup(hostname);
	if(mbedtls_sni_table[mbedtls_sni_count].hostname == NULL)
	{
		op_lib_log("%s: strdup: %s", __func__, strerror(errno));
		op_mbedtls_cfg_decref(cfg);
		return 0;
	}
	mbedtls_sni_table[mbedtls_sni_count].cfg = cfg;
	mbedtls_sni_count++;

	if(op_mbedtls_cfg != NULL)
		mbedtls_register_sni_cb(op_mbedtls_cfg);

	op_lib_log("%s: registered SNI certificate for '%s'", __func__, hostname);
	return 1;
}

int
op_init_prng(const char *const path, prng_seed_t seed_type)
{
	(void) path;
	(void) seed_type;

	op_lib_log("%s: Skipping PRNG initialisation; not required by MbedTLS backend", __func__);
	return 1;
}

int
op_get_random(void *const buf, const size_t length)
{
	int ret;

	if((ret = mbedtls_ctr_drbg_random(&ctr_drbg_ctx, buf, length)) != 0)
	{
		op_lib_log("%s: ctr_drbg_random: %s", __func__, op_ssl_strerror(ret));
		return 0;
	}

	return 1;
}

const char *
op_get_ssl_strerror(op_fde_t *const F)
{
	const int err = (int) F->ssl_errno;
	return op_ssl_strerror(err);
}

int
op_get_ssl_certfp(op_fde_t *const F, uint8_t certfp[const OP_SSL_CERTFP_LEN], const int method)
{
	const mbedtls_x509_crt *const peer_cert = mbedtls_ssl_get_peer_cert(SSL_P(F));

	if(peer_cert == NULL)
		return 0;

	return op_make_certfp(peer_cert, certfp, method);
}

int
op_get_ssl_certfp_file(const char *const filename, uint8_t certfp[const OP_SSL_CERTFP_LEN], const int method)
{
	mbedtls_x509_crt cert;

	mbedtls_x509_crt_init(&cert);

	const int ret = mbedtls_x509_crt_parse_file(&cert, filename);

	if(ret != 0)
		return -1;

	const int len = op_make_certfp(&cert, certfp, method);

	mbedtls_x509_crt_free(&cert);

	return len;
}
void
op_get_ssl_info(char *const buf, const size_t len)
{
	char version_str[512];

	mbedtls_version_get_string(version_str);

	(void) snprintf(buf, len, "ARM mbedTLS: compiled (v%s), library (v%s)",
	                MBEDTLS_VERSION_STRING, version_str);
}

const char *
op_ssl_get_cipher(op_fde_t *const F)
{
	if(F == NULL || F->ssl == NULL)
		return NULL;

	static char buf[512];

	const char *const version = mbedtls_ssl_get_version(SSL_P(F));
	const char *const cipher = mbedtls_ssl_get_ciphersuite(SSL_P(F));

	(void) snprintf(buf, sizeof buf, "%s, %s", version, cipher);

	return buf;
}

ssize_t
op_ssl_read(op_fde_t *const F, void *const buf, const size_t count)
{
	lop_assert(F != NULL);
	lop_assert(F->ssl != NULL);

	const int ret = mbedtls_ssl_read(SSL_P(F), buf, count);

	if(ret >= 0)
		return (ssize_t) ret;

	switch(ret)
	{
	case MBEDTLS_ERR_SSL_WANT_READ:
		errno = EAGAIN;
		return OP_RW_SSL_NEED_READ;
	case MBEDTLS_ERR_SSL_WANT_WRITE:
		errno = EAGAIN;
		return OP_RW_SSL_NEED_WRITE;
	default:
		errno = EIO;
		F->ssl_errno = (unsigned long) -ret;
		return OP_RW_SSL_ERROR;
	}
}

ssize_t
op_ssl_write(op_fde_t *const F, const void *const buf, const size_t count)
{
	lop_assert(F != NULL);
	lop_assert(F->ssl != NULL);

	const int ret = mbedtls_ssl_write(SSL_P(F), buf, count);

	if(ret >= 0)
		return (ssize_t) ret;

	switch(ret)
	{
	case MBEDTLS_ERR_SSL_WANT_READ:
		errno = EAGAIN;
		return OP_RW_SSL_NEED_READ;
	case MBEDTLS_ERR_SSL_WANT_WRITE:
		errno = EAGAIN;
		return OP_RW_SSL_NEED_WRITE;
	default:
		errno = EIO;
		F->ssl_errno = (unsigned long) -ret;
		return OP_RW_SSL_ERROR;
	}
}



/*
 * Internal library-agnostic code
 */

static void
op_ssl_connect_realcb(op_fde_t *const F, const int status, struct ssl_connect *const sconn)
{
	lop_assert(F != NULL);
	lop_assert(F->connect != NULL);

	F->connect->callback = sconn->callback;
	F->connect->data = sconn->data;

	op_connect_callback(F, status);
	op_free(sconn);
}

static void
op_ssl_timeout_cb(op_fde_t *const F, void *const data)
{
	(void) data;

	lop_assert(F->accept != NULL);
	lop_assert(F->accept->callback != NULL);

	F->accept->callback(F, OP_ERR_TIMEOUT, NULL, 0, F->accept->data);
}

static void
op_ssl_tryconn_timeout_cb(op_fde_t *const F, void *const data)
{
	op_ssl_connect_realcb(F, OP_ERR_TIMEOUT, data);
}

static void
op_ssl_tryconn(op_fde_t *const F, const int status, void *const data)
{
	lop_assert(F != NULL);

	struct ssl_connect *const sconn = data;

	if(status != OP_OK)
	{
		op_ssl_connect_realcb(F, status, sconn);
		return;
	}

	F->type |= OP_FD_SSL;

	op_settimeout(F, sconn->timeout, op_ssl_tryconn_timeout_cb, sconn);
	op_ssl_init_fd(F, OP_FD_TLS_DIRECTION_OUT);
	op_ssl_connect_common(F, sconn);
}



/*
 * External library-agnostic code
 */

int
op_supports_ssl(void)
{
	return 1;
}

unsigned int
op_ssl_handshake_count(op_fde_t *const F)
{
	return F->handshake_count;
}

void
op_ssl_clear_handshake_count(op_fde_t *const F)
{
	F->handshake_count = 0;
}

void
op_ssl_start_accepted(op_fde_t *const F, ACCB *const cb, void *const data, const int timeout)
{
	F->type |= OP_FD_SSL;

	F->accept = op_malloc(sizeof(struct acceptdata));
	F->accept->callback = cb;
	F->accept->data = data;
	F->accept->addrlen = 0;
	(void) memset(&F->accept->S, 0x00, sizeof F->accept->S);

	op_settimeout(F, timeout, op_ssl_timeout_cb, NULL);
	op_ssl_init_fd(F, OP_FD_TLS_DIRECTION_IN);
	op_ssl_accept_common(F, NULL);
}

void
op_ssl_accept_setup(op_fde_t *const srv_F, op_fde_t *const cli_F, struct sockaddr *const st, const int addrlen)
{
	cli_F->type |= OP_FD_SSL;

	cli_F->accept = op_malloc(sizeof(struct acceptdata));
	cli_F->accept->callback = srv_F->accept->callback;
	cli_F->accept->data = srv_F->accept->data;
	cli_F->accept->addrlen = (op_socklen_t) addrlen;
	(void) memset(&cli_F->accept->S, 0x00, sizeof cli_F->accept->S);
	(void) memcpy(&cli_F->accept->S, st, (size_t) addrlen);

	op_settimeout(cli_F, 10, op_ssl_timeout_cb, NULL);
	op_ssl_init_fd(cli_F, OP_FD_TLS_DIRECTION_IN);
	op_ssl_accept_common(cli_F, NULL);
}

int
op_ssl_listen(op_fde_t *const F, const int backlog, const int defer_accept)
{
	int result = op_listen(F, backlog, defer_accept);

	F->type = OP_FD_SOCKET | OP_FD_LISTEN | OP_FD_SSL;

	return result;
}

void
op_connect_tcp_ssl(op_fde_t *const F, struct sockaddr *const dest, struct sockaddr *const clocal,
                   CNCB *const callback, void *const data, const int timeout)
{
	if(F == NULL)
		return;

	struct ssl_connect *const sconn = op_malloc(sizeof *sconn);
	sconn->data = data;
	sconn->callback = callback;
	sconn->timeout = timeout;

	op_connect_tcp(F, dest, clocal, op_ssl_tryconn, sconn, timeout);
}

void
op_ssl_start_connected(op_fde_t *const F, CNCB *const callback, void *const data, const int timeout)
{
	if(F == NULL)
		return;

	struct ssl_connect *const sconn = op_malloc(sizeof *sconn);
	sconn->data = data;
	sconn->callback = callback;
	sconn->timeout = timeout;

	F->connect = op_malloc(sizeof(struct conndata));
	F->connect->callback = callback;
	F->connect->data = data;

	F->type |= OP_FD_SSL;

	op_settimeout(F, sconn->timeout, op_ssl_tryconn_timeout_cb, sconn);
	op_ssl_init_fd(F, OP_FD_TLS_DIRECTION_OUT);
	op_ssl_connect_common(F, sconn);
}

#endif /* HAVE_MBEDTLS */
