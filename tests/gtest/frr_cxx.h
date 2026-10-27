// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The suites are C++ and the code under test is C, and a few of FRR's C
 * headers are valid C but not valid C++.  Rather than put C++ concerns into
 * headers that every daemon compiles, the workarounds live here.
 *
 * GTEST_CXXFLAGS in tests/gtest/subdir.am force-includes this file ahead of
 * each suite translation unit, which is what makes the workarounds hold: the
 * headers patched below carry include guards, so whichever include reaches
 * them first decides whether a workaround applies at all.  Ordering inside
 * this file therefore matters as much as its contents -- every workaround has
 * to be in place before the first include that would trip over its absence.
 *
 * Keep this file out of any extern "C" block.  FRR's own headers are already
 * guarded, but lib/frratomic.h does "#include <atomic>" when __cplusplus is
 * defined and tests/gtest/pathd_c.h wraps pathd's headers in extern "C"; with
 * <atomic> already included here, that inner include is a no-op and no
 * libstdc++ template lands inside a C linkage block.
 */

#ifndef GTEST_FRR_CXX_H
#define GTEST_FRR_CXX_H

/* zebra/kernel_netlink.h guards its declarations on HAVE_NETLINK, so the
 * autoconf result has to be in scope before any zebra header is reached. */
#include "config.h"

/*
 * Everything the C++ and glibc headers need has to be in before the `class`
 * macro further down.  /usr/include/pthread.h defines __pthread_cleanup_frame
 * and friends as real C++ classes when __cplusplus is set, and libstdc++'s
 * <type_traits> forward-declares std::tuple and std::reference_wrapper with
 * `class`; a blanket macro turns all of those into "does not name a type".
 * So the macro is scoped to the zebra includes that actually need it, and
 * these come first to close every standard header they would pull in.
 */
#include <stdint.h>
#include <stddef.h>
#include <pthread.h>
#include <atomic>

/*
 * g++ has no _Atomic in C++ mode.  zebra/rib.h, zebra/zebra_router.h and
 * lib/seqlock.h use it on bookkeeping fields that no suite reads, so drop the
 * qualifier for the headers included below; libzebra.a is compiled as C and
 * keeps the real atomics, so nothing observable changes.
 *
 * The define has to be object-like and has to stay off clang: clang accepts
 * _Atomic in C++, and both libstdc++ and libc++ spell it _Atomic(T) somewhere,
 * which an object-like define would turn into a syntax error.  That is also why
 * <atomic> is included above rather than below, and why _Atomic is undefined
 * again at the end of this file -- suites include <string> and <vector> after
 * the prelude.
 */
#if defined(__GNUC__) && !defined(__clang__)
#define _Atomic
#endif

/*
 * zebra/zebra_vrf.h registers a malleable default whose designated
 * initializers do not follow declaration order, which g++ rejects outright in
 * C++ -- -fpermissive, -w and -std=gnu++20 all still fail.  The registration
 * only feeds frr_default_add(), which matches a loaded config against the FRR
 * version that wrote it; libzebra.a carries its own copy and no suite reads
 * DFLT_ZEBRA_IP_NHT_RESOLVE_VIA_DEFAULT, so skipping it here is inert.
 *
 * This has to precede zebra/interface.h, which reaches zebra_vrf.h through
 * zebra/zebra_l2.h.  #undef before redefining: a macro redefined with a
 * different body is a warning, and the suites build with -Werror.
 */
#include "lib/defaults.h"
#undef FRR_CFG_DEFAULT_BOOL
#define FRR_CFG_DEFAULT_BOOL(varname, ...)

/*
 * The lib/ and zebra/ headers every suite needs, in an order that satisfies
 * their own forward references:
 *
 *   - zebra/kernel_netlink.h takes ns_id_t and returns ssize_t, so lib/vrf.h
 *     and lib/zebra.h have to come first.  It defines enum netlink_msg_status,
 *     which zebra/ge_netlink.h only ever forward-declares, and C++ will not
 *     accept a forward reference to an enum with no fixed underlying type --
 *     C++11 opaque declarations do not help either, g++ then rejects the real
 *     definition with "underlying type mismatch".  Including the defining
 *     header first is the only fix that does not touch production code.
 */
#include "lib/zebra.h"
#include "lib/vrf.h"
#include "lib/prefix.h"
#include "lib/nexthop.h"
#include "lib/nexthop_group.h"
#include "lib/pbr.h"
#include "lib/vlan.h"
#include "zebra/kernel_netlink.h"

/*
 * zebra/interface.h defines enum zebra_iftype and enum zebra_slave_iftype at
 * the bottom of its prologue, but its #include block reaches
 * zebra/zebra_dplane.h through zebra/zebra_l2_bridge_if.h, and dplane.h takes
 * and returns both enums by value.  C lets an enum tag be first mentioned that
 * way, C++ does not, and no flag relaxes it -- -fpermissive, -w,
 * -std=gnu++98, -std=gnu++20 and -fms-extensions all still error.
 *
 * Claiming dplane.h's include guard keeps it out of the interface.h chain;
 * the enums are then complete by the time it is included for real below.  The
 * guard is released immediately, so dplane.h is processed exactly once and its
 * prototypes see the same enum types interface.h's struct zebra_if fields do.
 */
#define _ZEBRA_DPLANE_H

/*
 * zebra/zebra_dplane.h declares dplane_tc_class_{add,delete,update}() with a
 * parameter named `class`, and zebra/zebra_tc.h has a field named `class`;
 * both are keywords in C++.  Parameter names carry no meaning to a caller and
 * no suite reads that field, so renaming them for the test compiler is inert.
 * Scoped to the zebra includes, never to suite code.
 */
#define class frr_gtest_tc_class_

#include "zebra/interface.h"

#undef class
#undef _ZEBRA_DPLANE_H

#define class frr_gtest_tc_class_
#include "zebra/zebra_dplane.h"
#undef class

#include "zebra/zebra_ns.h"
#include "zebra/rib.h"
#include "zebra/zserv.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_srv6.h"

#if defined(__GNUC__) && !defined(__clang__)
#undef _Atomic
#endif

#endif /* GTEST_FRR_CXX_H */
