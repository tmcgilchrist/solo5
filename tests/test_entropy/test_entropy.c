/*
 * Copyright (c) 2015-2026 Contributors as noted in the AUTHORS file
 *
 * This file is part of Solo5, a sandboxed execution environment.
 *
 * Permission to use, copy, modify, and/or distribute this software
 * for any purpose with or without fee is hereby granted, provided
 * that the above copyright notice and this permission notice appear
 * in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL
 * WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR
 * CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS
 * OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT,
 * NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
 * CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include "solo5.h"
#include "../../bindings/lib.c"

static void puts(const char *s)
{
    solo5_console_write(s, strlen(s));
}

static bool all_zero(const uint8_t *buf, size_t size)
{
    for (size_t i = 0; i < size; i++)
        if (buf[i] != 0)
            return false;
    return true;
}

int solo5_app_main(const struct solo5_start_info *si __attribute__((unused)))
{
    puts("\n**** Solo5 standalone test_entropy ****\n\n");

    solo5_handle_t h;
    if (solo5_entropy_acquire("rng", &h) != SOLO5_R_OK) {
        puts("Could not acquire 'rng' entropy device\n");
        return 99;
    }
    if (solo5_entropy_acquire("nonexistent", &h) == SOLO5_R_OK)
        return 1;

    /*
     * Two maximum-sized reads must succeed, must not be all zero and must
     * differ.
     */
    uint8_t a[SOLO5_ENTROPY_MAX], b[SOLO5_ENTROPY_MAX];
    memset(a, 0, sizeof a);
    memset(b, 0, sizeof b);
    if (solo5_entropy_read(h, a, sizeof a) != SOLO5_R_OK)
        return 2;
    if (solo5_entropy_read(h, b, sizeof b) != SOLO5_R_OK)
        return 3;
    if (all_zero(a, sizeof a) || all_zero(b, sizeof b))
        return 4;
    if (memcmp(a, b, sizeof a) == 0)
        return 5;

    /*
     * Small and zero-sized reads.
     */
    if (solo5_entropy_read(h, a, 1) != SOLO5_R_OK)
        return 6;
    if (solo5_entropy_read(h, a, 0) != SOLO5_R_OK)
        return 7;

    /*
     * Invalid arguments: oversized reads and bad handles.
     */
    uint8_t big[SOLO5_ENTROPY_MAX + 1];
    if (solo5_entropy_read(h, big, sizeof big) != SOLO5_R_EINVAL)
        return 8;
    if (solo5_entropy_read(h + 1, a, 16) != SOLO5_R_EINVAL)
        return 9;
    if (solo5_entropy_read(~(solo5_handle_t)0, a, 16) != SOLO5_R_EINVAL)
        return 10;

    puts("SUCCESS\n");

    return SOLO5_EXIT_SUCCESS;
}
