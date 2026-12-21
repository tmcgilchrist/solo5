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

/*
 * hvt_module_entropy.c: Entropy device module, backed by getentropy(3).
 */

#define _GNU_SOURCE
#include <assert.h>
#include <err.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "hvt.h"
#include "solo5.h"

static bool module_in_use;
static struct mft *host_mft;

static void hypercall_entropy_read(struct hvt *hvt, hvt_gpa_t gpa)
{
    struct hvt_hc_entropy_read *rd =
        HVT_CHECKED_GPA_P(hvt, gpa, sizeof(struct hvt_hc_entropy_read));
    const struct mft_entry *e =
        mft_get_by_index(host_mft, rd->handle, MFT_DEV_ENTROPY_BASIC);
    size_t len = rd->len;

    if (e == NULL || len > SOLO5_ENTROPY_MAX) {
        rd->ret = SOLO5_R_EINVAL;
        return;
    }
    if (len == 0) {
        rd->ret = SOLO5_R_OK;
        return;
    }

    void *buf = HVT_CHECKED_GPA_P(hvt, rd->data, len);
    if (getentropy(buf, len) == -1) {
        warn("getentropy() failed");
        rd->ret = SOLO5_R_EUNSPEC;
        return;
    }
    rd->ret = SOLO5_R_OK;
}

#define ENTROPY_PREFIX "--entropy:"

static int handle_cmdarg(char *cmdarg, struct mft *mft)
{
    if (strncmp(ENTROPY_PREFIX, cmdarg, sizeof(ENTROPY_PREFIX) - 1) != 0)
        return -1;

    char name[MFT_NAME_SIZE];
    char source[8];
    char trailing;
    int rc = sscanf(cmdarg,
                    ENTROPY_PREFIX "%" XSTR(MFT_NAME_MAX) "[A-Za-z0-9]=%7s%c",
                    name, source, &trailing);
    if (rc != 2)
        return -1;
    if (strcmp(source, "host") != 0) {
        warnx("Unknown entropy source '%s' for '%s' (expected 'host')", source,
              name);
        return -1;
    }

    struct mft_entry *e =
        mft_get_by_name(mft, name, MFT_DEV_ENTROPY_BASIC, NULL);
    if (e == NULL) {
        warnx("Resource not declared in manifest: '%s'", name);
        return -1;
    }
    e->attached = true;
    module_in_use = true;

    return 0;
}

static int setup(struct hvt *hvt, struct mft *mft)
{
    if (!module_in_use)
        return 0;

    host_mft = mft;
    assert(hvt_core_register_hypercall(HVT_HYPERCALL_ENTROPY_READ,
                                       hypercall_entropy_read) == 0);

    return 0;
}

static const char *usage(void)
{
    return "--entropy:NAME=host (attach the host's getentropy(3) as entropy "
           "device NAME)";
}

DECLARE_MODULE(entropy, .setup = setup, .handle_cmdarg = handle_cmdarg,
               .usage = usage)
