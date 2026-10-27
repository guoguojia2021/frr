// SPDX-License-Identifier: GPL-2.0-or-later
#include <zebra.h>

#include <sys/socket.h>

#include "frrevent.h"
#include "frr_pthread.h"
#include "memory.h"
#include "zclient.h"

#include "zebra/zserv.h"

#include "gtest_env.h"

static struct event_loop *inert_master;
static struct frr_pthread *inert_pthread;

/* Every attached client needs an fd of its own: lib/event.c keys its pollfd
 * slots by fd, so two clients sharing one trip the DEV_BUILD "Thread already
 * scheduled for file descriptor" assert as soon as both have a write queued.
 * Keyed by client pointer because the suites memset their client between test
 * cases instead of reallocating it.
 */
#define GTEST_ENV_MAX_CLIENTS 8
static struct {
	struct zserv *client;
	int fds[2];
} client_socks[GTEST_ENV_MAX_CLIENTS];
static size_t n_client_socks;

static int gtest_env_client_fd(struct zserv *client)
{
	for (size_t i = 0; i < n_client_socks; i++)
		if (client_socks[i].client == client)
			return client_socks[i].fds[0];

	if (n_client_socks == GTEST_ENV_MAX_CLIENTS)
		return -1;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, client_socks[n_client_socks].fds) < 0)
		return -1;

	client_socks[n_client_socks].client = client;

	return client_socks[n_client_socks++].fds[0];
}

struct event_loop *gtest_env_master(void)
{
	if (!inert_master)
		inert_master = event_master_create("gtest");

	return inert_master;
}

struct zclient *gtest_env_zclient(void)
{
	static struct zclient *inert_zclient;

	if (!inert_zclient) {
		inert_zclient = zclient_new(gtest_env_master(),
					    &zclient_options_default, NULL, 0);
		inert_zclient->sock = -1;
	}

	return inert_zclient;
}

void gtest_env_attach_client(struct zserv *client)
{
	if (!inert_pthread) {
		inert_pthread = XCALLOC(MTYPE_TMP, sizeof(*inert_pthread));
		inert_pthread->master = gtest_env_master();
	}

	client->pthread = inert_pthread;

	/* zserv_client_event() hands client->sock to event_add_write(), which
	 * asserts fd >= 0. setup_env() memsets the client, so sock would
	 * otherwise be fd 0 and stdin would land in the poll set. The loop never
	 * runs, so nothing is ever written to the socket.
	 */
	client->sock = gtest_env_client_fd(client);
}

void gtest_env_detach_client(struct zserv *client)
{
	event_cancel(&client->t_read);
	event_cancel(&client->t_write);

	client->pthread = NULL;
	client->sock = -1;
}
