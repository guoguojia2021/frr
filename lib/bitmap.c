// SPDX-License-Identifier: MIT
/*
 * Copyright (c) 2008 The Board of Trustees of The Leland Stanford
 * Junior University
 */

#include <config.h>
#include "bitmap.h"
#include <string.h>

void bitmap_set_multiple(unsigned long *bitmap, size_t start, size_t count,
			 bool value)
{
	for (; count && start % BITMAP_ULONG_BITS; count--)
		bitmap_set(bitmap, start++, value);

	for (; count >= BITMAP_ULONG_BITS; count -= BITMAP_ULONG_BITS) {
		*bitmap_unit__(bitmap, start) = -(unsigned long)value;
		start += BITMAP_ULONG_BITS;
	}
	for (; count; count--)
		bitmap_set(bitmap, start++, value);
}

bool bitmap_equal(const unsigned long *a, const unsigned long *b, size_t n)
{
	size_t i;

	if (memcmp(a, b, n / BITMAP_ULONG_BITS * sizeof(unsigned long)))
		return false;

	for (i = ROUND_DOWN(n, BITMAP_ULONG_BITS); i < n; i++) {
		if (bitmap_is_set(a, i) != bitmap_is_set(b, i))
			return false;
	}
	return true;
}
