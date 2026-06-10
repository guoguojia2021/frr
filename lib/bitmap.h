// SPDX-License-Identifier: MIT
/*
 * Copyright (c) 2008 The Board of Trustees of The Leland Stanford
 * Junior University
 *
 * Simple bitmap utility for tracking set/unset bits.
 */

#ifndef BITMAP_H
#define BITMAP_H 1

#include <limits.h>
#include <stdlib.h>
#include <stdbool.h>

#define BITMAP_ULONG_BITS (sizeof(unsigned long) * CHAR_BIT)
#ifndef ROUND_UP
#define ROUND_UP(X, Y) (((X) + ((Y) - 1)) / (Y) * (Y))
#endif
#ifndef ROUND_DOWN
#define ROUND_DOWN(X, Y) ((X) / (Y) * (Y))
#endif

static inline unsigned long *
bitmap_unit__(const unsigned long *bitmap, size_t offset)
{
	return (unsigned long *)&bitmap[offset / BITMAP_ULONG_BITS];
}

static inline unsigned long bitmap_bit__(size_t offset)
{
	return 1UL << (offset % BITMAP_ULONG_BITS);
}

static inline unsigned long *bitmap_allocate(size_t n_bits)
{
	return calloc(1, ROUND_UP(n_bits, BITMAP_ULONG_BITS));
}

static inline void bitmap_free(unsigned long *bitmap)
{
	free(bitmap);
}

static inline bool bitmap_is_set(const unsigned long *bitmap, size_t offset)
{
	return (*bitmap_unit__(bitmap, offset) & bitmap_bit__(offset)) != 0;
}

static inline void bitmap_set1(unsigned long *bitmap, size_t offset)
{
	*bitmap_unit__(bitmap, offset) |= bitmap_bit__(offset);
}

static inline void bitmap_set0(unsigned long *bitmap, size_t offset)
{
	*bitmap_unit__(bitmap, offset) &= ~bitmap_bit__(offset);
}

static inline void bitmap_set(unsigned long *bitmap, size_t offset, bool value)
{
	if (value)
		bitmap_set1(bitmap, offset);
	else
		bitmap_set0(bitmap, offset);
}

extern void bitmap_set_multiple(unsigned long *, size_t start, size_t count,
				bool value);
extern bool bitmap_equal(const unsigned long *, const unsigned long *,
			 size_t n);

#endif /* bitmap.h */
