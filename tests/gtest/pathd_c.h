// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * pathd's headers have no extern "C" guard, so including them from a .cpp
 * would mangle every declaration and the suites would fail to link against
 * libpath.a. Include the pathd headers through this shim instead.
 *
 * The swap has to be all-or-nothing across the suites: whichever file includes
 * pathd/pathd.h first wins the include guard, so mixing this shim with a bare
 * include would leave half the symbols mangled.
 */

#ifndef GTEST_PATHD_C_H
#define GTEST_PATHD_C_H

#ifdef __cplusplus
extern "C" {
#endif

#include "pathd/pathd.h"
#include "pathd/path_zebra.h"
#include "pathd/path_sbfd.h"

#ifdef __cplusplus
}
#endif

#endif /* GTEST_PATHD_C_H */
