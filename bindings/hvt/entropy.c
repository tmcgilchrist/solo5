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

#include "bindings.h"

static const struct mft *mft;

solo5_result_t solo5_entropy_acquire(const char *name, solo5_handle_t *handle)
{
    unsigned index;
    const struct mft_entry *e =
        mft_get_by_name(mft, name, MFT_DEV_ENTROPY_BASIC, &index);
    if (e == NULL)
        return SOLO5_R_EINVAL;
    assert(e->attached);

    *handle = index;
    return SOLO5_R_OK;
}

solo5_result_t solo5_entropy_read(solo5_handle_t handle, uint8_t *buf,
                                  size_t size)
{
    if (mft_get_by_index(mft, handle, MFT_DEV_ENTROPY_BASIC) == NULL)
        return SOLO5_R_EINVAL;
    if (size > SOLO5_ENTROPY_MAX)
        return SOLO5_R_EINVAL;
    if (size == 0)
        return SOLO5_R_OK;

    volatile struct hvt_hc_entropy_read rd;
    rd.handle = handle;
    rd.data = buf;
    rd.len = size;
    rd.ret = 0;

    hvt_do_hypercall(HVT_HYPERCALL_ENTROPY_READ, &rd);

    return rd.ret;
}

void entropy_init(const struct hvt_boot_info *bi)
{
    mft = bi->mft;
}
