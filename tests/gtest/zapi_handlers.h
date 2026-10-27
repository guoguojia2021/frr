// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The suites drive zebra's ZAPI request handlers directly: they fill a stream
 * the way a client daemon would and then call the handler on it.  Those
 * handlers are static in zebra/zapi_msg.c and have never been declared in a
 * header, so they are not reachable from another translation unit.
 *
 * What zapi_msg.c does export is its dispatch table.  Wrapping the six entries
 * the suites use in functions of the original names keeps every call site
 * unchanged and, unlike declaring the statics extern, cannot drift away from
 * what zebra actually dispatches.
 */

#ifndef GTEST_ZAPI_HANDLERS_H
#define GTEST_ZAPI_HANDLERS_H

#include "lib/stream.h"
#include "lib/zclient.h"
#include "zebra/zapi_msg.h"
#include "zebra/zserv.h"

#ifdef __cplusplus
extern "C" {
#endif

extern void (*const zserv_handlers[])(ZAPI_HANDLER_ARGS);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus

/*
 * zebra's dispatch loop frees the message stream once the handler returns
 * (zserv.c); the suites hand-rolled streams would leak without doing the
 * same here.
 */
#define GTEST_ZAPI_WRAPPER(name, cmd)                                          \
	static inline void name(ZAPI_HANDLER_ARGS)                             \
	{                                                                      \
		zserv_handlers[cmd](client, hdr, msg, zvrf);                   \
		stream_free(msg);                                              \
	}

GTEST_ZAPI_WRAPPER(zread_rnh_register, ZEBRA_NEXTHOP_REGISTER)
GTEST_ZAPI_WRAPPER(zread_rnh_unregister, ZEBRA_NEXTHOP_UNREGISTER)
GTEST_ZAPI_WRAPPER(zread_route_add, ZEBRA_ROUTE_ADD)
GTEST_ZAPI_WRAPPER(zread_route_del, ZEBRA_ROUTE_DELETE)
GTEST_ZAPI_WRAPPER(zread_srv6_policy_set, ZEBRA_SRV6_POLICY_SET)
GTEST_ZAPI_WRAPPER(zread_srv6_policy_delete, ZEBRA_SRV6_POLICY_DELETE)

#undef GTEST_ZAPI_WRAPPER

#endif /* __cplusplus */

#endif /* GTEST_ZAPI_HANDLERS_H */
