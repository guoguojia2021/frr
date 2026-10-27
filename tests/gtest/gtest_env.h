// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The inert runtime environment the gtest suites run inside.
 *
 * zebra and pathd are linked in whole, but none of their init sequences are
 * ever called. Rather than #ifdef the production code, this file hands out a
 * real event loop that is never run: every event_add_* degenerates into pure
 * bookkeeping, so netlink installs, zserv write-backs and hook timers all land
 * nowhere instead of crashing.
 *
 * Nothing in here references a symbol from libzebra.a or libpath.a -- only
 * libfrr and libc -- so the link order of the stub archive cannot matter.
 */

#ifndef GTEST_ENV_H
#define GTEST_ENV_H

struct event_loop;
struct zserv;
struct zclient;

#ifdef __cplusplus
extern "C" {
#endif

/* The shared inert loop. Created on first call. */
struct event_loop *gtest_env_master(void);

/* A zclient that is never connected: sock is -1, so zclient_send_message()
 * returns before touching a socket and only the encoding into obuf runs.
 * pathd's global `zclient` is set by path_zebra_init(), which no suite calls.
 */
struct zclient *gtest_env_zclient(void);

/* Give a zserv client a usable pthread/sock pair so zsend_* replies survive. */
void gtest_env_attach_client(struct zserv *client);

/* Undo gtest_env_attach_client().  The loop is never run, so events queued for
 * this client still occupy its fd slots; setup_env() memsets the client between
 * test cases, which drops t_read/t_write without dequeueing them and leaves the
 * next event_add_write() to trip lib/event.c's DEV_BUILD fd assert.
 */
void gtest_env_detach_client(struct zserv *client);

#ifdef __cplusplus
}
#endif

#endif /* GTEST_ENV_H */
