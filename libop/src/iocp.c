/*
 * Ophion IRC Daemon
 * iocp.c: Windows I/O Completion Ports event backend.
 *
 * Implements the same readiness-notification contract as epoll/kqueue/io_uring
 * using Windows IOCP.  The trick is "zero-byte overlapped" WSARecv/WSASend:
 * posting a zero-byte recv/send arms a readiness notification — the IOCP fires
 * a completion as soon as the socket becomes readable/writable, without
 * actually transferring any data.  The handler then performs the real I/O.
 *
 * Copyright (C) 2026 ophion development team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301
 * USA
 */

#include <libop_config.h>
#include <op_lib.h>
#include <commio-int.h>

#ifdef _WIN32

#include <winsock2.h>
#include <mswsock.h>   /* WSARecv, WSASend extended flags */

/* -------------------------------------------------------------------------
 * Pending I/O descriptor
 *
 * OVERLAPPED *must* be the first member so that a pointer received from
 * GetQueuedCompletionStatus can be cast directly to iocp_pending_t *.
 * ---------------------------------------------------------------------- */

typedef enum { IOCP_OP_READ, IOCP_OP_WRITE } iocp_op_t;

typedef struct iocp_pending
{
	OVERLAPPED  ov;   /* MUST be first — cast target from GetQueuedCompletionStatus */
	op_fde_t   *F;
	iocp_op_t   op;
	uint32_t    gen;  /* snapshot of F->uring_gen when armed; detects stale completions */
} iocp_pending_t;

static HANDLE hCP = NULL;   /* the single completion port for all sockets */

/* -------------------------------------------------------------------------
 * init / setup
 * ---------------------------------------------------------------------- */

int
op_init_netio_iocp(void)
{
	/* One completion port, one worker thread (we're single-threaded). */
	hCP = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
	return hCP != NULL ? 0 : -1;
}

/*
 * Associate a newly opened socket with the completion port.
 * Called by op_open_fd() immediately after the fd is registered.
 * Non-socket handles (pipes, etc.) will fail here — that's expected;
 * they fall back to the select backend in commio.c if needed.
 */
int
op_setup_fd_iocp(op_fde_t *F)
{
	HANDLE h = CreateIoCompletionPort((HANDLE)(ULONG_PTR)F->fd, hCP,
	                                  (ULONG_PTR)(intptr_t)F->fd, 0);
	/* Ignore ERROR_INVALID_PARAMETER: handle already associated, or not a socket. */
	return (h != NULL || GetLastError() == ERROR_INVALID_PARAMETER) ? 0 : -1;
}

/* -------------------------------------------------------------------------
 * Zero-byte overlapped arming helpers
 * ---------------------------------------------------------------------- */

/*
 * Post a zero-byte overlapped read or write to arm a readiness notification.
 * The completion fires when the socket becomes readable/writable; no data
 * is transferred.  On error (socket already dead) we silently discard the
 * pending struct — the actual I/O handler will get the error on the next
 * real recv()/send() call.
 */
static void
iocp_post_io(op_fde_t *F, iocp_op_t op)
{
	iocp_pending_t *pend;
	WSABUF buf = { 0, NULL };   /* zero-byte buffer */
	int    rc;

	pend = op_malloc(sizeof(*pend));
	if (pend == NULL)
		return;

	memset(&pend->ov, 0, sizeof(pend->ov));
	pend->F   = F;
	pend->op  = op;
	pend->gen = ++F->uring_gen;  /* arm with current generation; detect stale completions */

	if (op == IOCP_OP_READ)
	{
		DWORD flags = 0;
		rc = WSARecv((SOCKET)(ULONG_PTR)F->fd, &buf, 1, NULL, &flags,
		             &pend->ov, NULL);
	}
	else
	{
		rc = WSASend((SOCKET)(ULONG_PTR)F->fd, &buf, 1, NULL, 0,
		             &pend->ov, NULL);
	}

	if (rc == SOCKET_ERROR && WSAGetLastError() != WSA_IO_PENDING)
		op_free(pend);
}

/* -------------------------------------------------------------------------
 * Public backend interface
 * ---------------------------------------------------------------------- */

void
op_setselect_iocp(op_fde_t *F, unsigned int type, PF *handler, void *client_data)
{
	lop_assert(IsFDOpen(F));

	if (type & OP_SELECT_READ)
	{
		F->read_handler = handler;
		F->read_data    = client_data;
		if (handler)
			iocp_post_io(F, IOCP_OP_READ);
	}
	if (type & OP_SELECT_WRITE)
	{
		F->write_handler = handler;
		F->write_data    = client_data;
		if (handler)
			iocp_post_io(F, IOCP_OP_WRITE);
	}
}

/*
 * op_select_iocp — drain completions for up to timeout_ms milliseconds.
 *
 * We drain up to IOCP_BATCH_MAX completions per call so that a flood of
 * incoming connections cannot starve write/timer events indefinitely.
 * On the first GetQueuedCompletionStatus call we honour the full timeout;
 * subsequent calls within the same iteration use a zero timeout (poll).
 */
#define IOCP_BATCH_MAX 64

int
op_select_iocp(long timeout_ms)
{
	int i;
	DWORD wait;

	wait = (timeout_ms < 0) ? INFINITE : (DWORD)timeout_ms;

	for (i = 0; i < IOCP_BATCH_MAX; i++)
	{
		DWORD      bytes = 0;
		ULONG_PTR  key   = 0;
		OVERLAPPED *ov   = NULL;
		BOOL        ok;
		iocp_pending_t *pend;
		op_fde_t   *F;
		iocp_op_t   op;
		uint32_t    gen;

		ok = GetQueuedCompletionStatus(hCP, &bytes, &key, &ov, wait);
		wait = 0;   /* remaining iterations poll */

		if (!ok && ov == NULL)
			break;  /* timeout (or port closed) */

		if (ov == NULL)
			continue;

		pend = (iocp_pending_t *)ov;  /* OVERLAPPED is first member */
		F    = pend->F;
		op   = pend->op;
		gen  = pend->gen;  /* snapshot before free to avoid use-after-free */
		op_free(pend);

		if (F == NULL || !IsFDOpen(F) || gen != F->uring_gen)
			continue;

		if (op == IOCP_OP_READ)
		{
			PF *hdl = F->read_handler;
			F->read_handler = NULL;
			if (hdl)
				hdl(F, F->read_data);
		}
		else /* IOCP_OP_WRITE */
		{
			PF *hdl = F->write_handler;
			F->write_handler = NULL;
			if (hdl)
				hdl(F, F->write_data);
		}
	}

	op_set_time();
	return 0;
}

/* -------------------------------------------------------------------------
 * Timer/event stubs — IOCP has no native timer; rely on commio.c's
 * software timer list (op_timeout_ev).
 * ---------------------------------------------------------------------- */

void op_iocp_init_event(void)       { }
int  op_iocp_sched_event(struct ev_entry *ev, int when) { (void)ev; (void)when; return -1; }
void op_iocp_unsched_event(struct ev_entry *ev)         { (void)ev; }
int  op_iocp_supports_event(void)   { return 0; }

#else /* !_WIN32 */

/* Stub implementations for non-Windows builds so the linker is happy. */
int  op_init_netio_iocp(void)   { return -1; }
int  op_setup_fd_iocp(op_fde_t *F) { (void)F; return -1; }
void op_setselect_iocp(op_fde_t *F, unsigned int type, PF *handler, void *client_data)
{
	(void)F; (void)type; (void)handler; (void)client_data;
}
int  op_select_iocp(long timeout_ms) { (void)timeout_ms; return -1; }

void op_iocp_init_event(void)   { }
int  op_iocp_sched_event(struct ev_entry *ev, int when) { (void)ev; (void)when; return -1; }
void op_iocp_unsched_event(struct ev_entry *ev)         { (void)ev; }
int  op_iocp_supports_event(void) { return 0; }

#endif /* _WIN32 */
