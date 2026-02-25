/*
 *  libop: a library used by ircd-ratbox and other things
 *  openssl.c: OpenSSL backend
 *
 *  Copyright (C) 2007-2008 ircd-ratbox development team
 *  Copyright (C) 2007-2008 Aaron Sethman <androsyn@ratbox.org>
 *  Copyright (C) 2015-2016 Aaron Jones <aaronmdjones@gmail.com>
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

#ifdef HAVE_OPENSSL

#include <commio-int.h>
#include <commio-ssl.h>

/* When building against wolfSSL, options.h must be included before any
 * wolfSSL or its OpenSSL-compat headers so OPENSSL_EXTRA et al. are set. */
#if __has_include(<wolfssl/options.h>)
#  include <wolfssl/options.h>
#endif

/* wolfSSL 5.7+ wolfssl/openssl/rand.h uses WOLFSSL_RAND_METHOD which is
 * defined in wolfssl/ssl.h.  Include wolfssl/ssl.h first so the typedef
 * resolves correctly before we include the openssl compat headers. */
#if __has_include(<wolfssl/ssl.h>)
#  include <wolfssl/ssl.h>
#endif

/* openssl/ssl.h (wolfssl compat) must come before openssl/rand.h so that
 * the full wolfssl compat type chain — including WOLFSSL_RAND_METHOD — is
 * established before rand.h tries to typedef it.  On Arch Linux (and other
 * distros) wolfssl may be built without OPENSSL_ALL, meaning the type is
 * only surfaced through wolfssl/openssl/ssl.h rather than wolfssl/ssl.h
 * directly. */
#include <openssl/ssl.h>
#include <openssl/dh.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <openssl/opensslv.h>

/*
 * A long time ago, in a world far away, OpenSSL had a well-established mechanism for ensuring compatibility with
 * regards to added, changed, and removed functions, by having an SSLEAY_VERSION_NUMBER macro. This was then
 * renamed to OPENSSL_VERSION_NUMBER, but the old macro was kept around for compatibility until OpenSSL version
 * 1.1.0.
 *
 * Then the OpenBSD developers decided that having OpenSSL in their codebase was a bad idea. They forked it to
 * create LibreSSL, gutted all of the functionality they didn't want or need, and generally improved the library
 * a lot. Then, as the OpenBSD developers are want to do, they packaged up LibreSSL for release to other
 * operating systems, as LibreSSL Portable. Think along the lines of OpenSSH where they have also done this.
 *
 * The fun part of this story ends there. LibreSSL has an OPENSSL_VERSION_NUMBER macro, but they have set it to a
 * stupidly high value, version 2.0. OpenSSL version 2.0 does not exist, and LibreSSL 2.2 does not implement
 * everything OpenSSL 1.0.2 or 1.1.0 do. This completely breaks the entire purpose of the macro.
 *
 * The ifdef soup below is for LibreSSL compatibility. Please find whoever thought setting OPENSSL_VERSION_NUMBER
 * to a version that does not exist was a good idea. Encourage them to realise that it is not.   -- amdj
 */

#if !defined(LIBRESSL_VERSION_NUMBER) && (OPENSSL_VERSION_NUMBER >= 0x10100000L)
#  define LOP_SSL_NO_EXPLICIT_INIT      1
#endif

#if !defined(LIBRESSL_VERSION_NUMBER) && (OPENSSL_VERSION_NUMBER >= 0x10002000L)
#  define LOP_HAVE_TLS_SET_CURVES       1
#  if (OPENSSL_VERSION_NUMBER < 0x10100000L)
#    define LOP_HAVE_TLS_ECDH_AUTO      1
#  endif
#endif

#if defined(LIBRESSL_VERSION_NUMBER) && (LIBRESSL_VERSION_NUMBER >= 0x20020002L)
#  define LOP_HAVE_TLS_METHOD_API       1
#else
#  if !defined(LIBRESSL_VERSION_NUMBER) && (OPENSSL_VERSION_NUMBER >= 0x10100000L)
#    define LOP_HAVE_TLS_METHOD_API     1
#  endif
#endif

#if !defined(LIBRESSL_VERSION_NUMBER) && (OPENSSL_VERSION_NUMBER >= 0x10100000L)
#  define LOP_SSL_VTEXT_COMPILETIME     OPENSSL_VERSION_TEXT
#  define LOP_SSL_VTEXT_RUNTIME         OpenSSL_version(OPENSSL_VERSION)
#  define LOP_SSL_VNUM_COMPILETIME      OPENSSL_VERSION_NUMBER
#  define LOP_SSL_VNUM_RUNTIME          OpenSSL_version_num()
#  define LOP_SSL_FULL_VERSION_INFO     1
#else
#  if defined(LIBRESSL_VERSION_NUMBER) && (LIBRESSL_VERSION_NUMBER >= 0x20200000L)
#    define LOP_SSL_VTEXT_RUNTIME       SSLeay_version(SSLEAY_VERSION)
#    define LOP_SSL_VNUM_COMPILETIME    LIBRESSL_VERSION_NUMBER
#  else
#    define LOP_SSL_VTEXT_RUNTIME       SSLeay_version(SSLEAY_VERSION)
#    define LOP_SSL_VNUM_COMPILETIME    SSLEAY_VERSION_NUMBER
#  endif
#endif

#if !defined(LIBRESSL_VERSION_NUMBER) && (OPENSSL_VERSION_NUMBER > 0x10101000L)
#  define LOP_HAVE_TLS_ECDH_X25519      1
#else
#  if defined(LIBRESSL_VERSION_NUMBER) && (LIBRESSL_VERSION_NUMBER > 0x2050100fL)
#    define LOP_HAVE_TLS_ECDH_X25519    1
#  endif
#endif

/*
 * Default supported ciphersuites (if the user does not provide any) and
 * curves (OpenSSL 1.0.2+). Hardcoded secp384r1 (NIST P-384) is used on
 * OpenSSL 1.0.0 and 1.0.1 (if available).
 *
 * We prefer AEAD ciphersuites first in order of strength, then SHA2
 * ciphersuites, then remaining suites.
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

#ifdef LOP_HAVE_TLS_SET_CURVES
#  ifdef LOP_HAVE_TLS_ECDH_X25519
static char op_default_curves[] = "X25519:P-521:P-384:P-256";
#  else
static char op_default_curves[] = "P-521:P-384:P-256";
#  endif
#endif

typedef enum
{
	OP_FD_TLS_DIRECTION_IN = 0,
	OP_FD_TLS_DIRECTION_OUT = 1
} op_fd_tls_direction;

#define SSL_P(x) ((SSL *)((x)->ssl))



static SSL_CTX *ssl_ctx = NULL;

/* -------------------------------------------------------------------------
 * SNI context table: maps hostnames to per-hostname SSL_CTX objects.
 * The default ssl_ctx is used when no SNI hostname matches.
 * ------------------------------------------------------------------------- */
#define SNI_CTX_MAX 16

typedef struct
{
	char    *hostname;
	SSL_CTX *ctx;
} sni_entry_t;

#ifdef TLSEXT_NAMETYPE_host_name
static sni_entry_t sni_table[SNI_CTX_MAX];
static int sni_count = 0;

static int
sni_servername_cb(SSL *ssl, int *al __attribute__((unused)), void *arg __attribute__((unused)))
{
	const char *name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
	if(name == NULL)
		return SSL_TLSEXT_ERR_OK;

	for(int i = 0; i < sni_count; i++)
	{
		if(strcasecmp(sni_table[i].hostname, name) == 0)
		{
			SSL_set_SSL_CTX(ssl, sni_table[i].ctx);
			return SSL_TLSEXT_ERR_OK;
		}
	}
	return SSL_TLSEXT_ERR_OK; /* no match — use default */
}
#endif /* TLSEXT_NAMETYPE_host_name */

struct ssl_connect
{
	CNCB *callback;
	void *data;
	int timeout;
};

static const char *op_ssl_strerror(unsigned long);
static void op_ssl_connect_realcb(op_fde_t *, int, struct ssl_connect *);



/*
 * Internal OpenSSL-specific code
 */

static unsigned long
op_ssl_last_err(void)
{
	unsigned long err_saved, err = 0;

	while((err_saved = ERR_get_error()) != 0)
		err = err_saved;

	return err;
}

static void
op_ssl_init_fd(op_fde_t *const F, const op_fd_tls_direction dir)
{
	(void) op_ssl_last_err();

	F->ssl = SSL_new(ssl_ctx);

	if(F->ssl == NULL)
	{
		op_lib_log("%s: SSL_new: %s", __func__, op_ssl_strerror(op_ssl_last_err()));
		op_close(F);
		return;
	}

	switch(dir)
	{
	case OP_FD_TLS_DIRECTION_IN:
		SSL_set_accept_state(SSL_P(F));
		break;
	case OP_FD_TLS_DIRECTION_OUT:
		SSL_set_connect_state(SSL_P(F));
		break;
	}

	SSL_set_fd(SSL_P(F), op_get_fd(F));
}

static void
op_ssl_accept_common(op_fde_t *const F, void *const data __attribute__((unused)))
{
	lop_assert(F != NULL);
	lop_assert(F->accept != NULL);
	lop_assert(F->accept->callback != NULL);
	lop_assert(F->ssl != NULL);

	(void) op_ssl_last_err();

	int ret = SSL_do_handshake(SSL_P(F));
	int err = SSL_get_error(SSL_P(F), ret);

	if(ret == 1)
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
	if(ret == -1 && err == SSL_ERROR_WANT_READ)
	{
		op_setselect(F, OP_SELECT_READ, op_ssl_accept_common, NULL);
		return;
	}
	if(ret == -1 && err == SSL_ERROR_WANT_WRITE)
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

	(void) op_ssl_last_err();

	int ret = SSL_do_handshake(SSL_P(F));
	int err = SSL_get_error(SSL_P(F), ret);

	if(ret == 1)
	{
		F->handshake_count++;

		op_settimeout(F, 0, NULL, NULL);
		op_setselect(F, OP_SELECT_READ | OP_SELECT_WRITE, NULL, NULL);

		op_ssl_connect_realcb(F, OP_OK, data);

		return;
	}
	if(ret == -1 && err == SSL_ERROR_WANT_READ)
	{
		op_setselect(F, OP_SELECT_READ, op_ssl_connect_common, data);
		return;
	}
	if(ret == -1 && err == SSL_ERROR_WANT_WRITE)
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
	static char errbuf[512];

	ERR_error_string_n(err, errbuf, sizeof errbuf);

	return errbuf;
}

static int
verify_accept_all_cb(const int preverify_ok __attribute__((unused)), X509_STORE_CTX *const x509_ctx __attribute__((unused)))
{
	return 1;
}

static ssize_t
op_ssl_read_or_write(const int r_or_w, op_fde_t *const F, void *const rbuf, const void *const wbuf, const size_t count)
{
	ssize_t ret;
	unsigned long err;

	(void) op_ssl_last_err();

	if(r_or_w == 0)
		ret = (ssize_t) SSL_read(SSL_P(F), rbuf, (int)count);
	else
		ret = (ssize_t) SSL_write(SSL_P(F), wbuf, (int)count);

	if(ret < 0)
	{
		switch(SSL_get_error(SSL_P(F), ret))
		{
		case SSL_ERROR_WANT_READ:
			errno = EAGAIN;
			return OP_RW_SSL_NEED_READ;
		case SSL_ERROR_WANT_WRITE:
			errno = EAGAIN;
			return OP_RW_SSL_NEED_WRITE;
		case SSL_ERROR_ZERO_RETURN:
			return 0;
		case SSL_ERROR_SYSCALL:
			err = op_ssl_last_err();
			if(err == 0)
			{
				F->ssl_errno = 0;
				return OP_RW_IO_ERROR;
			}
			break;
		default:
			err = op_ssl_last_err();
			break;
		}

		F->ssl_errno = err;
		if(err > 0)
		{
			errno = EIO;	/* not great but... */
			return OP_RW_SSL_ERROR;
		}
		return OP_RW_IO_ERROR;
	}
	return ret;
}

static int
make_certfp(X509 *const cert, uint8_t certfp[const OP_SSL_CERTFP_LEN], const int method)
{
	unsigned int hashlen = 0;
	const EVP_MD *md_type = NULL;
	bool use_pubkey = false;

	switch(method)
	{
	case OP_SSL_CERTFP_METH_CERT_SHA1:
		hashlen = OP_SSL_CERTFP_LEN_SHA1;
		md_type = EVP_sha1();
		break;
	case OP_SSL_CERTFP_METH_CERT_SHA256:
		hashlen = OP_SSL_CERTFP_LEN_SHA256;
		md_type = EVP_sha256();
		break;
	case OP_SSL_CERTFP_METH_CERT_SHA512:
		hashlen = OP_SSL_CERTFP_LEN_SHA512;
		md_type = EVP_sha512();
		break;
	case OP_SSL_CERTFP_METH_SPKI_SHA256:
		hashlen = OP_SSL_CERTFP_LEN_SHA256;
		md_type = EVP_sha256();
		use_pubkey = true;
		break;
	case OP_SSL_CERTFP_METH_SPKI_SHA512:
		hashlen = OP_SSL_CERTFP_LEN_SHA512;
		md_type = EVP_sha512();
		use_pubkey = true;
		break;
	default:
		return 0;
	}

	/* DER-encode the cert or SPKI, then hash the result. */
	unsigned char *der = NULL;
	int der_len;

	if(use_pubkey)
	{
		EVP_PKEY *pkey = X509_get_pubkey(cert);
		if(pkey == NULL)
		{
			op_lib_log("%s: X509_get_pubkey: %s", __func__, op_ssl_strerror(op_ssl_last_err()));
			return 0;
		}
		der_len = i2d_PUBKEY(pkey, &der);
		EVP_PKEY_free(pkey);
	}
	else
	{
		der_len = i2d_X509(cert, &der);
	}

	if(der_len <= 0 || der == NULL)
	{
		op_lib_log("%s: i2d encode failed: %s", __func__, op_ssl_strerror(op_ssl_last_err()));
		return 0;
	}

	if(EVP_Digest(der, (size_t)der_len, certfp, &hashlen, md_type, NULL) != 1)
	{
		op_lib_log("%s: EVP_Digest: %s", __func__, op_ssl_strerror(op_ssl_last_err()));
		OPENSSL_free(der);
		return 0;
	}

	OPENSSL_free(der);
	return (int)hashlen;
}



/*
 * External OpenSSL-specific code
 */

void
op_ssl_shutdown(op_fde_t *const F)
{
	if(F == NULL || F->ssl == NULL)
		return;

	(void) op_ssl_last_err();

	for(int i = 0; i < 4; i++)
	{
		int ret = SSL_shutdown(SSL_P(F));
		int err = SSL_get_error(SSL_P(F), ret);

		if(ret >= 0 || (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE))
			break;
	}

	SSL_free(SSL_P(F));
	F->ssl = NULL;
}

int
op_init_ssl(void)
{
#ifndef LOP_SSL_NO_EXPLICIT_INIT
	(void) SSL_library_init();
	SSL_load_error_strings();
#endif

	op_lib_log("%s: OpenSSL backend initialised", __func__);
	return 1;
}

/* Build and return a new SSL_CTX loaded with certfile/keyfile/dhfile/cipherlist.
 * Returns NULL on failure.  Common implementation for both the default context
 * and per-hostname SNI contexts. */
static SSL_CTX *
build_ssl_ctx(const char *certfile, const char *keyfile,
              const char *dhfile, const char *cipherlist, bool verify)
{
	if(certfile == NULL)
	{
		op_lib_log("%s: no certificate file specified", __func__);
		return NULL;
	}

	if(keyfile == NULL)
		keyfile = certfile;

	if(cipherlist == NULL)
		cipherlist = op_default_ciphers;

	(void) op_ssl_last_err();

	#ifdef LOP_HAVE_TLS_METHOD_API
	SSL_CTX *const ctx = SSL_CTX_new(TLS_method());
	#else
	SSL_CTX *const ctx = SSL_CTX_new(SSLv23_method());
	#endif

	if(ctx == NULL)
	{
		op_lib_log("%s: SSL_CTX_new: %s", __func__, op_ssl_strerror(op_ssl_last_err()));
		return NULL;
	}

	if(SSL_CTX_use_certificate_chain_file(ctx, certfile) != 1)
	{
		op_lib_log("%s: SSL_CTX_use_certificate_chain_file ('%s'): %s", __func__, certfile,
		           op_ssl_strerror(op_ssl_last_err()));
		SSL_CTX_free(ctx);
		return NULL;
	}

	if(SSL_CTX_use_PrivateKey_file(ctx, keyfile, SSL_FILETYPE_PEM) != 1)
	{
		op_lib_log("%s: SSL_CTX_use_PrivateKey_file ('%s'): %s", __func__, keyfile,
		           op_ssl_strerror(op_ssl_last_err()));
		SSL_CTX_free(ctx);
		return NULL;
	}

	if(SSL_CTX_check_private_key(ctx) != 1)
	{
		op_lib_log("%s: SSL_CTX_check_private_key: certificate/key mismatch: %s", __func__,
		           op_ssl_strerror(op_ssl_last_err()));
		SSL_CTX_free(ctx);
		return NULL;
	}

	if(dhfile == NULL)
	{
		op_lib_log("%s: no DH parameters file specified", __func__);
	}
	else
	{
		FILE *const dhf = fopen(dhfile, "r");
		DH *dhp = NULL;

		if(dhf == NULL)
		{
			op_lib_log("%s: fopen ('%s'): %s", __func__, dhfile, strerror(errno));
		}
		else if(PEM_read_DHparams(dhf, &dhp, NULL, NULL) == NULL)
		{
			op_lib_log("%s: PEM_read_DHparams ('%s'): %s", __func__, dhfile,
			           op_ssl_strerror(op_ssl_last_err()));
			fclose(dhf);
		}
		else
		{
			SSL_CTX_set_tmp_dh(ctx, dhp);
			DH_free(dhp);
			fclose(dhf);
		}
	}

	if(SSL_CTX_set_cipher_list(ctx, cipherlist) != 1)
	{
		op_lib_log("%s: SSL_CTX_set_cipher_list: could not configure any ciphers", __func__);
		SSL_CTX_free(ctx);
		return NULL;
	}

	SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);

	if(verify)
		SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_CLIENT_ONCE, verify_accept_all_cb);

	#ifdef SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS
	(void) SSL_CTX_clear_options(ctx, SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS);
	#endif

	#ifndef LOP_HAVE_TLS_METHOD_API
	(void) SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3);
	#endif

	#ifdef SSL_OP_NO_TLSv1
	(void) SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1);
	#endif

	#ifdef SSL_OP_NO_TICKET
	(void) SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
	#endif

	#ifdef SSL_OP_CIPHER_SERVER_PREFERENCE
	(void) SSL_CTX_set_options(ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);
	#endif

	#ifdef SSL_OP_SINGLE_DH_USE
	(void) SSL_CTX_set_options(ctx, SSL_OP_SINGLE_DH_USE);
	#endif

	#ifdef SSL_OP_SINGLE_ECDH_USE
	(void) SSL_CTX_set_options(ctx, SSL_OP_SINGLE_ECDH_USE);
	#endif

	#ifdef LOP_HAVE_TLS_ECDH_AUTO
	(void) SSL_CTX_set_ecdh_auto(ctx, 1);
	#endif

	#ifdef LOP_HAVE_TLS_SET_CURVES
	(void) SSL_CTX_set1_curves_list(ctx, op_default_curves);
	#else
	#  if (OPENSSL_VERSION_NUMBER >= 0x10000000L) && !defined(OPENSSL_NO_ECDH) && defined(NID_secp384r1)
	EC_KEY *const ec_key = EC_KEY_new_by_curve_name(NID_secp384r1);
	if(ec_key != NULL)
	{
		SSL_CTX_set_tmp_ecdh(ctx, ec_key);
		EC_KEY_free(ec_key);
	}
	else
		op_lib_log("%s: EC_KEY_new_by_curve_name failed; will not enable ECDHE- ciphers", __func__);
	#  else
	     op_lib_log("%s: OpenSSL built without ECDH support; will not enable ECDHE- ciphers", __func__);
	#  endif
	#endif

	return ctx;
}

int
op_setup_ssl_server(const char *const certfile, const char *keyfile,
                    const char *const dhfile, const char *cipherlist,
		    bool verify)
{
	SSL_CTX *const ctx = build_ssl_ctx(certfile, keyfile, dhfile, cipherlist, verify);
	if(ctx == NULL)
		return 0;

	/* Register the SNI callback so per-hostname contexts can be selected
	 * during the handshake for any SSL object derived from this context. */
	#ifdef TLSEXT_NAMETYPE_host_name
	SSL_CTX_set_tlsext_servername_callback(ctx, sni_servername_cb);
	SSL_CTX_set_tlsext_servername_arg(ctx, NULL);
	#endif

	if(ssl_ctx)
		SSL_CTX_free(ssl_ctx);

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
	#ifndef TLSEXT_NAMETYPE_host_name
	op_lib_log("%s: SNI not supported by this OpenSSL build; ignoring hostname '%s'",
	           __func__, hostname ? hostname : "");
	return 0;
	#else
	if(hostname == NULL || *hostname == '\0')
	{
		op_lib_log("%s: empty hostname; use op_setup_ssl_server for the default certificate",
		           __func__);
		return 0;
	}

	SSL_CTX *const ctx = build_ssl_ctx(certfile, keyfile, dhfile, cipherlist, verify);
	if(ctx == NULL)
		return 0;

	/* Replace existing entry for this hostname if present. */
	for(int i = 0; i < sni_count; i++)
	{
		if(strcasecmp(sni_table[i].hostname, hostname) == 0)
		{
			SSL_CTX_free(sni_table[i].ctx);
			sni_table[i].ctx = ctx;
			op_lib_log("%s: updated SNI certificate for '%s'", __func__, hostname);
			return 1;
		}
	}

	if(sni_count >= SNI_CTX_MAX)
	{
		op_lib_log("%s: SNI table full (max %d entries); cannot add '%s'",
		           __func__, SNI_CTX_MAX, hostname);
		SSL_CTX_free(ctx);
		return 0;
	}

	sni_table[sni_count].hostname = strdup(hostname);
	if(sni_table[sni_count].hostname == NULL)
	{
		op_lib_log("%s: strdup: %s", __func__, strerror(errno));
		SSL_CTX_free(ctx);
		return 0;
	}
	sni_table[sni_count].ctx = ctx;
	sni_count++;

	op_lib_log("%s: registered SNI certificate for '%s'", __func__, hostname);
	return 1;
	#endif /* TLSEXT_NAMETYPE_host_name */
}

int
op_init_prng(const char *const path, prng_seed_t seed_type)
{
	(void) op_ssl_last_err();

	if(seed_type == OP_PRNG_FILE && RAND_load_file(path, -1) < 0)
		op_lib_log("%s: RAND_load_file: %s", __func__, op_ssl_strerror(op_ssl_last_err()));

	if(RAND_status() != 1)
	{
		op_lib_log("%s: RAND_status: %s", __func__, op_ssl_strerror(op_ssl_last_err()));
		return 0;
	}

	op_lib_log("%s: PRNG initialised", __func__);
	return 1;
}

int
op_get_random(void *const buf, const size_t length)
{
	(void) op_ssl_last_err();

	if(RAND_bytes(buf, (int) length) != 1)
	{
		op_lib_log("%s: RAND_bytes: %s", __func__, op_ssl_strerror(op_ssl_last_err()));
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
	if(F == NULL || F->ssl == NULL)
		return 0;

	X509 *const peer_cert = SSL_get_peer_certificate(SSL_P(F));
	if(peer_cert == NULL)
		return 0;

	int len = 0;

	switch(SSL_get_verify_result(SSL_P(F)))
	{
	case X509_V_OK:
	case X509_V_ERR_CERT_HAS_EXPIRED:
	case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
	case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE:
	case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
	case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
	case X509_V_ERR_CERT_UNTRUSTED:
	case X509_V_ERR_INVALID_PURPOSE:
		len = make_certfp(peer_cert, certfp, method);
		// fallthrough
	default:
		X509_free(peer_cert);
		return len;
	}
}

int
op_get_ssl_certfp_file(const char *const filename, uint8_t certfp[const OP_SSL_CERTFP_LEN], const int method)
{
	FILE *const fp = fopen(filename, "r");
	if (fp == NULL)
		return -1;

	X509 *const cert = PEM_read_X509(fp, NULL, NULL, NULL);
	if (cert == NULL)
	{
		fclose(fp);
		return 0;
	}

	int len = make_certfp(cert, certfp, method);

	X509_free(cert);
	fclose(fp);

	return len;
}

void
op_get_ssl_info(char *const buf, const size_t len)
{
#ifdef LOP_SSL_FULL_VERSION_INFO
	if(LOP_SSL_VNUM_RUNTIME == LOP_SSL_VNUM_COMPILETIME)
		(void) snprintf(buf, len, "OpenSSL: compiled 0x%lx, library %s",
		                LOP_SSL_VNUM_COMPILETIME, LOP_SSL_VTEXT_COMPILETIME);
	else
		(void) snprintf(buf, len, "OpenSSL: compiled (0x%lx, %s), library (0x%lx, %s)",
		                LOP_SSL_VNUM_COMPILETIME, LOP_SSL_VTEXT_COMPILETIME,
		                LOP_SSL_VNUM_RUNTIME, LOP_SSL_VTEXT_RUNTIME);
#else
	(void) snprintf(buf, len, "OpenSSL: compiled 0x%lx, library %s",
	                LOP_SSL_VNUM_COMPILETIME, LOP_SSL_VTEXT_RUNTIME);
#endif
}

const char *
op_ssl_get_cipher(op_fde_t *const F)
{
	if(F == NULL || F->ssl == NULL)
		return NULL;

	static char buf[512];

	const char *const version = SSL_get_version(SSL_P(F));
	const char *const cipher = SSL_get_cipher_name(SSL_P(F));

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

#endif /* HAVE_OPENSSL */
