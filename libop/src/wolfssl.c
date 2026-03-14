/*
 *  Ophion IRC Daemon
 *  wolfssl.c: wolfSSL native TLS backend.
 *
 *  Copyright (C) 2007-2008 ircd-ratbox development team
 *  Copyright (C) 2007-2008 Aaron Sethman <androsyn@ratbox.org>
 *  Copyright (C) 2015-2016 Aaron Jones <aaronmdjones@gmail.com>
 *  Copyright (C) 2026 ophion development team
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

#ifdef HAVE_WOLFSSL

#include <commio-int.h>
#include <commio-ssl.h>

/* wolfssl/options.h must be included before wolfssl/ssl.h so that all
 * compile-time feature flags (WOLFSSL_SHA512, HAVE_FFDHE, etc.) defined
 * at wolfSSL build time are visible before ssl.h uses them. */
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/sha.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/sha512.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/asn_public.h>

#include <sys/random.h>

/* wolfSSL is our sole TLS backend and always supports modern TLS, named
 * curves, and X25519.  Define the feature macros unconditionally. */
#define LOP_HAVE_TLS_METHOD_API  1
#define LOP_HAVE_TLS_SET_CURVES  1
#define LOP_HAVE_TLS_ECDH_X25519 1

/* wolfSSL always requires explicit initialisation. */

/* Version info — wolfSSL native. */
#define LOP_SSL_VNUM_COMPILETIME  ((unsigned long)LIBWOLFSSL_VERSION_HEX)
#define LOP_SSL_VNUM_RUNTIME      ((unsigned long)wolfSSL_lib_version_hex())
#define LOP_SSL_VTEXT_COMPILETIME "wolfSSL " LIBWOLFSSL_VERSION_STRING
#define LOP_SSL_VTEXT_RUNTIME     wolfSSL_lib_version()

/*
 * Default supported ciphersuites (if the user does not provide any) and
 * curves.  We prefer AEAD ciphersuites first in order of strength, then
 * SHA2 ciphersuites, then remaining suites.
 */

static const char op_default_ciphers[] = ""
	"aECDSA+kEECDH+CHACHA20:"
	"aRSA+kEECDH+CHACHA20:"
	"aRSA+kEDH+CHACHA20:"
	"aECDSA+kEECDH+AESGCM:"
	"aRSA+kEECDH+AESGCM:"
	"aRSA+kEDH+AESGCM:"
	"aECDSA+kEECDH+AESCCM:"
	"aRSA+kEECDH+AESCCM:"
	"aRSA+kEDH+AESCCM:"
	"@STRENGTH:"
	"aECDSA+kEECDH+HIGH+SHA384:"
	"aRSA+kEECDH+HIGH+SHA384:"
	"aRSA+kEDH+HIGH+SHA384:"
	"aECDSA+kEECDH+HIGH+SHA256:"
	"aRSA+kEECDH+HIGH+SHA256:"
	"aRSA+kEDH+HIGH+SHA256:"
	"aECDSA+kEECDH+HIGH:"
	"aRSA+kEECDH+HIGH:"
	"aRSA+kEDH+HIGH:"
	"HIGH:"
	"!3DES:"
	"!aNULL";

/* X25519 is always available with our wolfSSL build requirement. */
static char op_default_curves[] = "X25519:P-521:P-384:P-256";

typedef enum
{
	OP_FD_TLS_DIRECTION_IN = 0,
	OP_FD_TLS_DIRECTION_OUT = 1
} op_fd_tls_direction;

#define SSL_P(x) ((WOLFSSL *)((x)->ssl))



static WOLFSSL_CTX *ssl_ctx = NULL;

/* -------------------------------------------------------------------------
 * SNI context table: maps hostnames to per-hostname WOLFSSL_CTX objects.
 * The default ssl_ctx is used when no SNI hostname matches.
 * ------------------------------------------------------------------------- */
#define SNI_CTX_MAX 16

typedef struct
{
	char        *hostname;
	WOLFSSL_CTX *ctx;
} sni_entry_t;

#ifdef WOLFSSL_TLSEXT_NAMETYPE_host_name
static sni_entry_t sni_table[SNI_CTX_MAX];
static int sni_count = 0;

static int
sni_servername_cb(WOLFSSL *ssl, int *al __attribute__((unused)), void *arg __attribute__((unused)))
{
	const char *name = wolfSSL_get_servername(ssl, WOLFSSL_TLSEXT_NAMETYPE_host_name);
	if (name == NULL)
		return WOLFSSL_TLSEXT_ERR_OK;

	for (int i = 0; i < sni_count; i++)
	{
		if (strcasecmp(sni_table[i].hostname, name) == 0)
		{
			/*
			 * Transfer the per-session CTX reference: release the
			 * reference taken on the default ssl_ctx in op_ssl_init_fd,
			 * then take a new reference on the SNI-specific CTX.  This
			 * keeps exactly one CTX reference alive per session regardless
			 * of which CTX is ultimately used.
			 */
			WOLFSSL_CTX *old_ctx = wolfSSL_get_SSL_CTX(ssl);
			wolfSSL_CTX_up_ref(sni_table[i].ctx);
			wolfSSL_set_SSL_CTX(ssl, sni_table[i].ctx);
			wolfSSL_CTX_free(old_ctx);
			return WOLFSSL_TLSEXT_ERR_OK;
		}
	}
	return WOLFSSL_TLSEXT_ERR_OK; /* no match — use default */
}
#endif /* WOLFSSL_TLSEXT_NAMETYPE_host_name */

struct ssl_connect
{
	CNCB *callback;
	void *data;
	int timeout;
	char sni_hostname[256];
};

static const char *op_ssl_strerror(unsigned long);
static void op_ssl_connect_realcb(op_fde_t *, int, struct ssl_connect *);



/*
 * Internal wolfSSL-specific code
 */

static void
op_ssl_init_fd(op_fde_t *const F, const op_fd_tls_direction dir __attribute__((unused)),
               const char *const sni_hostname)
{
	/*
	 * Take a per-session reference on the CTX before creating the WOLFSSL
	 * object.  wolfSSL does not reference-count CTX internally (without
	 * OPENSSL_EXTRA), so if op_setup_ssl_server() replaces and frees the
	 * global ssl_ctx on REHASH, any live session would hold a dangling CTX
	 * pointer.  The matching wolfSSL_CTX_free() is in op_ssl_shutdown().
	 *
	 * For sessions whose CTX is later switched by sni_servername_cb we
	 * also transfer the reference there (release old, acquire new).
	 */
	if (ssl_ctx == NULL)
	{
		op_lib_log("%s: ssl_ctx is NULL — TLS not configured", __func__);
		op_close(F);
		return;
	}

	wolfSSL_CTX_up_ref(ssl_ctx);

	F->ssl = wolfSSL_new(ssl_ctx);

	if (F->ssl == NULL)
	{
		op_lib_log("%s: wolfSSL_new: failed", __func__);
		/* Release the reference we just took since no session was created. */
		wolfSSL_CTX_free(ssl_ctx);
		op_close(F);
		return;
	}

	wolfSSL_set_fd(SSL_P(F), op_get_fd(F));

	if (sni_hostname && *sni_hostname)
		wolfSSL_UseSNI(SSL_P(F), WOLFSSL_SNI_HOST_NAME,
		               sni_hostname, (unsigned short)strlen(sni_hostname));
}

static void
op_ssl_accept_common(op_fde_t *const F, void *const data __attribute__((unused)))
{
	lop_assert(F != NULL);
	lop_assert(F->accept != NULL);
	lop_assert(F->accept->callback != NULL);
	lop_assert(F->ssl != NULL);

	int ret = wolfSSL_accept(SSL_P(F));
	int err = wolfSSL_get_error(SSL_P(F), ret);

	if (ret == 1)
	{
		F->handshake_count++;

		op_settimeout(F, 0, NULL, NULL);
		op_setselect(F, OP_SELECT_READ | OP_SELECT_WRITE, NULL, NULL);

		struct acceptdata *const ad = F->accept;
		F->accept = NULL;
		ad->callback(F, OP_OK, (struct sockaddr *)&ad->S, ad->addrlen, ad->data);
		op_free(ad);

		return;
	}
	if (ret == -1 && err == WOLFSSL_ERROR_WANT_READ)
	{
		op_setselect(F, OP_SELECT_READ, op_ssl_accept_common, NULL);
		return;
	}
	if (ret == -1 && err == WOLFSSL_ERROR_WANT_WRITE)
	{
		op_setselect(F, OP_SELECT_WRITE, op_ssl_accept_common, NULL);
		return;
	}

	errno = EIO;
	F->ssl_errno = (unsigned long) err;
	F->accept->callback(F, OP_ERROR_SSL, NULL, 0, F->accept->data);
}

static void
op_ssl_connect_common(op_fde_t *const F, void *const data)
{
	lop_assert(F != NULL);
	lop_assert(F->ssl != NULL);

	int ret = wolfSSL_connect(SSL_P(F));
	int err = wolfSSL_get_error(SSL_P(F), ret);

	if (ret == 1)
	{
		F->handshake_count++;

		op_settimeout(F, 0, NULL, NULL);
		op_setselect(F, OP_SELECT_READ | OP_SELECT_WRITE, NULL, NULL);

		op_ssl_connect_realcb(F, OP_OK, data);

		return;
	}
	if (ret == -1 && err == WOLFSSL_ERROR_WANT_READ)
	{
		op_setselect(F, OP_SELECT_READ, op_ssl_connect_common, data);
		return;
	}
	if (ret == -1 && err == WOLFSSL_ERROR_WANT_WRITE)
	{
		op_setselect(F, OP_SELECT_WRITE, op_ssl_connect_common, data);
		return;
	}

	errno = EIO;
	F->ssl_errno = (unsigned long) err;
	op_ssl_connect_realcb(F, OP_ERROR_SSL, data);
}

static const char *
op_ssl_strerror(const unsigned long err)
{
	static char errbuf[32];

	(void) snprintf(errbuf, sizeof errbuf, "wolfSSL error %ld", (long)err);

	return errbuf;
}

static int
verify_accept_all_cb(const int preverify_ok __attribute__((unused)), WOLFSSL_X509_STORE_CTX *const x509_ctx __attribute__((unused)))
{
	return 1;
}

static ssize_t
op_ssl_read_or_write(const int r_or_w, op_fde_t *const F, void *const rbuf, const void *const wbuf, const size_t count)
{
	ssize_t ret;
	unsigned long err;

	if (r_or_w == 0)
		ret = (ssize_t) wolfSSL_read(SSL_P(F), rbuf, (int)count);
	else
		ret = (ssize_t) wolfSSL_write(SSL_P(F), wbuf, (int)count);

	if (ret < 0)
	{
		int ssl_err = wolfSSL_get_error(SSL_P(F), (int)ret);
		switch (ssl_err)
		{
		case WOLFSSL_ERROR_WANT_READ:
			errno = EAGAIN;
			return OP_RW_SSL_NEED_READ;
		case WOLFSSL_ERROR_WANT_WRITE:
			errno = EAGAIN;
			return OP_RW_SSL_NEED_WRITE;
		case WOLFSSL_ERROR_ZERO_RETURN:
			return 0;
		case WOLFSSL_ERROR_SYSCALL:
			F->ssl_errno = 0;
			return OP_RW_IO_ERROR;
		default:
			err = (unsigned long)ssl_err;
			break;
		}

		F->ssl_errno = err;
		if (err > 0)
		{
			errno = EIO;	/* not great but... */
			return OP_RW_SSL_ERROR;
		}
		return OP_RW_IO_ERROR;
	}
	return ret;
}

static int
make_certfp(WOLFSSL_X509 *const cert, uint8_t certfp[const OP_SSL_CERTFP_LEN], const int method)
{
	const unsigned char *hash_data = NULL;
	int hash_data_len = 0;
	unsigned char *spki_buf = NULL;
	int ret = 0;

	/* Get the DER buffer to hash: full cert DER or SubjectPublicKeyInfo DER. */
	switch (method)
	{
	case OP_SSL_CERTFP_METH_CERT_SHA1:
	case OP_SSL_CERTFP_METH_CERT_SHA256:
	case OP_SSL_CERTFP_METH_CERT_SHA512:
	{
		int der_len = 0;
		const unsigned char *der = wolfSSL_X509_get_der(cert, &der_len);
		if (der == NULL || der_len <= 0)
		{
			op_lib_log("%s: wolfSSL_X509_get_der: failed", __func__);
			return 0;
		}
		hash_data = der;
		hash_data_len = der_len;
		break;
	}
	case OP_SSL_CERTFP_METH_SPKI_SHA256:
	case OP_SSL_CERTFP_METH_SPKI_SHA512:
	{
		/* Extract the SubjectPublicKeyInfo DER using wolfCrypt's native
		 * decoded-cert API. */
		int cert_der_len = 0;
		const unsigned char *cert_der = wolfSSL_X509_get_der(cert, &cert_der_len);
		if (cert_der == NULL || cert_der_len <= 0)
		{
			op_lib_log("%s: wolfSSL_X509_get_der: failed", __func__);
			return 0;
		}
		DecodedCert dc;
		wc_InitDecodedCert(&dc, (const byte *)cert_der, (word32)cert_der_len, NULL);
		if (wc_ParseCert(&dc, CERT_TYPE, NO_VERIFY, NULL) != 0)
		{
			op_lib_log("%s: wc_ParseCert: failed", __func__);
			wc_FreeDecodedCert(&dc);
			return 0;
		}
		/* 2048 bytes is generous: RSA-4096 SPKI ~550 B, EC ~100 B. */
		spki_buf = op_malloc(2048);
		if (spki_buf == NULL)
		{
			wc_FreeDecodedCert(&dc);
			return 0;
		}
		word32 spki_len = 2048;
		int wc_ret = wc_GetPubKeyDerFromCert(&dc, spki_buf, &spki_len);
		wc_FreeDecodedCert(&dc);
		if (wc_ret != 0)
		{
			op_lib_log("%s: wc_GetPubKeyDerFromCert: failed (%d)", __func__, wc_ret);
			op_free(spki_buf);
			return 0;
		}
		hash_data = spki_buf;
		hash_data_len = (int)spki_len;
		break;
	}
	default:
		return 0;
	}

	/* Hash the DER buffer with the appropriate algorithm. */
	switch (method)
	{
	case OP_SSL_CERTFP_METH_CERT_SHA1:
		ret = (wc_ShaHash(hash_data, (word32)hash_data_len, certfp) == 0) ? OP_SSL_CERTFP_LEN_SHA1 : 0;
		break;
	case OP_SSL_CERTFP_METH_CERT_SHA256:
	case OP_SSL_CERTFP_METH_SPKI_SHA256:
		ret = (wc_Sha256Hash(hash_data, (word32)hash_data_len, certfp) == 0) ? OP_SSL_CERTFP_LEN_SHA256 : 0;
		break;
	case OP_SSL_CERTFP_METH_CERT_SHA512:
	case OP_SSL_CERTFP_METH_SPKI_SHA512:
		ret = (wc_Sha512Hash(hash_data, (word32)hash_data_len, certfp) == 0) ? OP_SSL_CERTFP_LEN_SHA512 : 0;
		break;
	}

	op_free(spki_buf);
	return ret;
}



/*
 * External wolfSSL-specific code
 */

void
op_ssl_shutdown(op_fde_t *const F)
{
	if (F == NULL || F->ssl == NULL)
		return;

	/*
	 * Send a TLS close_notify alert.  On a non-blocking socket the first
	 * call typically returns 0 (alert sent, waiting for peer's reply) or
	 * -1/WANT_WRITE if the send buffer is full.  We do not wait for the
	 * peer's close_notify — the IRC server tears down the connection
	 * immediately after sending ours, which is permitted by RFC 8446 §6.1
	 * ("The initiator of the close need not wait for the responding
	 * close_notify alert before closing the read side of the connection.").
	 *
	 * The former 4-iteration synchronous retry loop spun without yielding
	 * to epoll and always produced a one-way (truncated) shutdown anyway.
	 * A single non-blocking attempt is strictly equivalent and cheaper.
	 */
	wolfSSL_shutdown(SSL_P(F));

	/*
	 * Release the per-session CTX reference taken in op_ssl_init_fd (or
	 * transferred in sni_servername_cb).  This allows op_setup_ssl_server
	 * to safely replace the global ssl_ctx on REHASH: the old CTX is freed
	 * only after the last session that uses it closes.
	 */
	WOLFSSL_CTX *ctx = wolfSSL_get_SSL_CTX(SSL_P(F));
	wolfSSL_free(SSL_P(F));
	wolfSSL_CTX_free(ctx);
	F->ssl = NULL;
}

int
op_init_ssl(void)
{
	(void) wolfSSL_library_init();

	op_lib_log("%s: wolfSSL backend initialised", __func__);
	return 1;
}

/* Build and return a new WOLFSSL_CTX loaded with certfile/keyfile/dhfile/cipherlist.
 * Returns NULL on failure.  Common implementation for both the default context
 * and per-hostname SNI contexts. */
static WOLFSSL_CTX *
build_ssl_ctx(const char *certfile, const char *keyfile,
              const char *dhfile, const char *cipherlist, bool verify)
{
	if (certfile == NULL)
	{
		op_lib_log("%s: no certificate file specified", __func__);
		return NULL;
	}

	if (keyfile == NULL)
		keyfile = certfile;

	if (cipherlist == NULL)
		cipherlist = op_default_ciphers;

	WOLFSSL_CTX *const ctx = wolfSSL_CTX_new(wolfSSLv23_method());

	if (ctx == NULL)
	{
		op_lib_log("%s: wolfSSL_CTX_new: failed", __func__);
		return NULL;
	}

	if (wolfSSL_CTX_use_certificate_chain_file(ctx, certfile) != 1)
	{
		op_lib_log("%s: wolfSSL_CTX_use_certificate_chain_file ('%s'): failed", __func__, certfile);
		wolfSSL_CTX_free(ctx);
		return NULL;
	}

	if (wolfSSL_CTX_use_PrivateKey_file(ctx, keyfile, WOLFSSL_FILETYPE_PEM) != 1)
	{
		op_lib_log("%s: wolfSSL_CTX_use_PrivateKey_file ('%s'): failed", __func__, keyfile);
		wolfSSL_CTX_free(ctx);
		return NULL;
	}

	if (wolfSSL_CTX_check_private_key(ctx) != 1)
	{
		op_lib_log("%s: wolfSSL_CTX_check_private_key: certificate/key mismatch", __func__);
		wolfSSL_CTX_free(ctx);
		return NULL;
	}

	if (dhfile == NULL)
	{
		op_lib_log("%s: no DH parameters file specified", __func__);
	}
	else if(access(dhfile, R_OK) != 0)
	{
		op_lib_log("%s: DH parameters file not readable: '%s': %s",
		           __func__, dhfile, strerror(errno));
	}
	else if(wolfSSL_CTX_SetTmpDH_file(ctx, dhfile, WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS)
	{
		op_lib_log("%s: wolfSSL_CTX_SetTmpDH_file ('%s'): failed — "
		           "run 'python3 setup.py' to regenerate dhparams.pem",
		           __func__, dhfile);
	}

	if (wolfSSL_CTX_set_cipher_list(ctx, cipherlist) != 1)
	{
		op_lib_log("%s: wolfSSL_CTX_set_cipher_list: could not configure any ciphers", __func__);
		wolfSSL_CTX_free(ctx);
		return NULL;
	}

	wolfSSL_CTX_set_session_cache_mode(ctx, WOLFSSL_SESS_CACHE_OFF);

	if (verify)
		wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_CLIENT_ONCE, verify_accept_all_cb);

	#ifdef WOLFSSL_OP_DONT_INSERT_EMPTY_FRAGMENTS
	(void) wolfSSL_CTX_clear_options(ctx, WOLFSSL_OP_DONT_INSERT_EMPTY_FRAGMENTS);
	#endif

	#ifdef WOLFSSL_OP_NO_TLSv1
	(void) wolfSSL_CTX_set_options(ctx, WOLFSSL_OP_NO_TLSv1);
	#endif

	#ifdef WOLFSSL_OP_NO_TICKET
	(void) wolfSSL_CTX_set_options(ctx, WOLFSSL_OP_NO_TICKET);
	#endif

	#ifdef WOLFSSL_OP_CIPHER_SERVER_PREFERENCE
	(void) wolfSSL_CTX_set_options(ctx, WOLFSSL_OP_CIPHER_SERVER_PREFERENCE);
	#endif

	#ifdef WOLFSSL_OP_SINGLE_DH_USE
	(void) wolfSSL_CTX_set_options(ctx, WOLFSSL_OP_SINGLE_DH_USE);
	#endif

	#ifdef WOLFSSL_OP_SINGLE_ECDH_USE
	(void) wolfSSL_CTX_set_options(ctx, WOLFSSL_OP_SINGLE_ECDH_USE);
	#endif

	/* wolfSSL_CTX_set1_curves_list requires OPENSSL_EXTRA + ECC/Curve25519/448.
	 * Skip when unavailable; wolfSSL's built-in defaults include all modern
	 * curves (X25519, P-256, P-384) so no TLS compatibility is lost. */
#if (defined(OPENSSL_EXTRA) || defined(HAVE_CURL)) && \
    (defined(HAVE_ECC) || defined(HAVE_CURVE25519) || defined(HAVE_CURVE448))
	(void) wolfSSL_CTX_set1_curves_list(ctx, op_default_curves);
#endif

	return ctx;
}

int
op_setup_ssl_server(const char *const certfile, const char *keyfile,
                    const char *const dhfile, const char *cipherlist,
		    bool verify)
{
	WOLFSSL_CTX *const ctx = build_ssl_ctx(certfile, keyfile, dhfile, cipherlist, verify);
	if (ctx == NULL)
		return 0;

	/* Register the SNI callback so per-hostname contexts can be selected
	 * during the handshake for any SSL object derived from this context. */
	#ifdef WOLFSSL_TLSEXT_NAMETYPE_host_name
	wolfSSL_CTX_set_tlsext_servername_callback(ctx, sni_servername_cb);
	wolfSSL_CTX_set_tlsext_servername_arg(ctx, NULL);
	#endif

	if (ssl_ctx)
		wolfSSL_CTX_free(ssl_ctx);

	ssl_ctx = ctx;

	op_lib_log("%s: TLS configuration successful", __func__);
	return 1;
}

int
op_setup_ssl_server_sni(const char *const hostname,
                        const char *const certfile, const char *keyfile,
                        const char *const dhfile, const char *cipherlist,
                        bool verify)
{
	#ifndef WOLFSSL_TLSEXT_NAMETYPE_host_name
	op_lib_log("%s: SNI not supported by this wolfSSL build; ignoring hostname '%s'",
	           __func__, hostname ? hostname : "");
	return 0;
	#else
	if (hostname == NULL || *hostname == '\0')
	{
		op_lib_log("%s: empty hostname; use op_setup_ssl_server for the default certificate",
		           __func__);
		return 0;
	}

	WOLFSSL_CTX *const ctx = build_ssl_ctx(certfile, keyfile, dhfile, cipherlist, verify);
	if (ctx == NULL)
		return 0;

	/* Replace existing entry for this hostname if present. */
	for (int i = 0; i < sni_count; i++)
	{
		if (strcasecmp(sni_table[i].hostname, hostname) == 0)
		{
			wolfSSL_CTX_free(sni_table[i].ctx);
			sni_table[i].ctx = ctx;
			op_lib_log("%s: updated SNI certificate for '%s'", __func__, hostname);
			return 1;
		}
	}

	if (sni_count >= SNI_CTX_MAX)
	{
		op_lib_log("%s: SNI table full (max %d entries); cannot add '%s'",
		           __func__, SNI_CTX_MAX, hostname);
		wolfSSL_CTX_free(ctx);
		return 0;
	}

	sni_table[sni_count].hostname = strdup(hostname);
	if (sni_table[sni_count].hostname == NULL)
	{
		op_lib_log("%s: strdup: %s", __func__, strerror(errno));
		wolfSSL_CTX_free(ctx);
		return 0;
	}
	sni_table[sni_count].ctx = ctx;
	sni_count++;

	op_lib_log("%s: registered SNI certificate for '%s'", __func__, hostname);
	return 1;
	#endif /* WOLFSSL_TLSEXT_NAMETYPE_host_name */
}

int
op_init_prng(const char *const path, prng_seed_t seed_type)
{
	(void) path;
	(void) seed_type;
	/* getrandom(2) draws directly from the kernel CSPRNG; no explicit
	 * seeding or status check needed. */
	op_lib_log("%s: PRNG initialised (getrandom)", __func__);
	return 1;
}

int
op_get_random(void *const buf, const size_t length)
{
	if (getrandom(buf, length, 0) != (ssize_t)length)
	{
		op_lib_log("%s: getrandom: %s", __func__, strerror(errno));
		return 0;
	}

	return 1;
}

const char *
op_get_ssl_strerror(op_fde_t *const F)
{
	return op_ssl_strerror(F->ssl_errno);
}

int
op_get_ssl_certfp(op_fde_t *const F, uint8_t certfp[const OP_SSL_CERTFP_LEN], const int method)
{
	if (F == NULL || F->ssl == NULL)
		return 0;

	WOLFSSL_X509 *const peer_cert = wolfSSL_get_peer_certificate(SSL_P(F));
	if (peer_cert == NULL)
		return 0;

	const int len = make_certfp(peer_cert, certfp, method);
	wolfSSL_X509_free(peer_cert);
	return len;
}

int
op_get_ssl_certfp_file(const char *const filename, uint8_t certfp[const OP_SSL_CERTFP_LEN], const int method)
{
	WOLFSSL_X509 *const cert = wolfSSL_X509_load_certificate_file(filename, WOLFSSL_FILETYPE_PEM);
	if (cert == NULL)
		return 0;

	int len = make_certfp(cert, certfp, method);

	wolfSSL_X509_free(cert);
	return len;
}

void
op_get_ssl_info(char *const buf, const size_t len)
{
	if (LOP_SSL_VNUM_RUNTIME == LOP_SSL_VNUM_COMPILETIME)
		(void) snprintf(buf, len, "wolfSSL: compiled 0x%lx, library %s",
		                LOP_SSL_VNUM_COMPILETIME, LOP_SSL_VTEXT_COMPILETIME);
	else
		(void) snprintf(buf, len, "wolfSSL: compiled (0x%lx, %s), library (0x%lx, %s)",
		                LOP_SSL_VNUM_COMPILETIME, LOP_SSL_VTEXT_COMPILETIME,
		                LOP_SSL_VNUM_RUNTIME, LOP_SSL_VTEXT_RUNTIME);
}

const char *
op_ssl_get_cipher(op_fde_t *const F)
{
	if (F == NULL || F->ssl == NULL)
		return NULL;

	static char buf[512];

	const char *const version = wolfSSL_get_version(SSL_P(F));
	const char *const cipher = wolfSSL_get_cipher_name(SSL_P(F));

	(void) snprintf(buf, sizeof buf, "%s, %s", version, cipher);

	return buf;
}

ssize_t
op_ssl_read(op_fde_t *const F, void *const buf, const size_t count)
{
	return op_ssl_read_or_write(0, F, buf, NULL, count);
}

ssize_t
op_ssl_write(op_fde_t *const F, const void *const buf, const size_t count)
{
	return op_ssl_read_or_write(1, F, NULL, buf, count);
}



/*
 * Internal library-agnostic code
 */

static void
op_ssl_connect_realcb(op_fde_t *const F, const int status, struct ssl_connect *const sconn)
{
	lop_assert(F->connect != NULL);

	F->connect->callback = sconn->callback;
	F->connect->data = sconn->data;

	op_connect_callback(F, status);
	op_free(sconn);
}

static void
op_ssl_timeout_cb(op_fde_t *const F, void *const data __attribute__((unused)))
{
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

	if (status != OP_OK)
	{
		op_ssl_connect_realcb(F, status, sconn);
		return;
	}

	F->type |= OP_FD_SSL;

	op_settimeout(F, sconn->timeout, op_ssl_tryconn_timeout_cb, sconn);
	op_ssl_init_fd(F, OP_FD_TLS_DIRECTION_OUT, sconn->sni_hostname);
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
	op_ssl_init_fd(F, OP_FD_TLS_DIRECTION_IN, NULL);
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
	op_ssl_init_fd(cli_F, OP_FD_TLS_DIRECTION_IN, NULL);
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
                   CNCB *const callback, void *const data, const int timeout,
                   const char *const sni_hostname)
{
	if (F == NULL)
		return;

	struct ssl_connect *const sconn = op_malloc(sizeof *sconn);
	sconn->data = data;
	sconn->callback = callback;
	sconn->timeout = timeout;
	if (sni_hostname && *sni_hostname)
		op_strlcpy(sconn->sni_hostname, sni_hostname, sizeof sconn->sni_hostname);
	else
		sconn->sni_hostname[0] = '\0';

	op_connect_tcp(F, dest, clocal, op_ssl_tryconn, sconn, timeout);
}

void
op_ssl_start_connected(op_fde_t *const F, CNCB *const callback, void *const data, const int timeout)
{
	if (F == NULL)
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
	op_ssl_init_fd(F, OP_FD_TLS_DIRECTION_OUT, sconn->sni_hostname);
	op_ssl_connect_common(F, sconn);
}

#endif /* HAVE_WOLFSSL */
