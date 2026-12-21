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
 * spt_module_entropy.c: Entropy device module. The guest calls getrandom(2)
 * directly, within the limits allowed by the seccomp policy set up here.
 */

#define _GNU_SOURCE
#include <err.h>
#include <stdio.h>
#include <string.h>
#include <seccomp.h>

#include "spt.h"
#include "solo5.h"

static bool module_in_use;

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

static int setup(struct spt *spt, struct mft *mft)
{
    if (!module_in_use)
        return 0;

    /*
     * Allow blocking getrandom(2) calls (flags == 0) of at most
     * SOLO5_ENTROPY_MAX bytes, matching the Solo5 API. Such calls return the
     * full amount and are not interrupted by signals.
     */
    int rc = seccomp_rule_add(spt->sc_ctx, SCMP_ACT_ALLOW, SCMP_SYS(getrandom),
                              2, SCMP_A1(SCMP_CMP_LE, SOLO5_ENTROPY_MAX),
                              SCMP_A2(SCMP_CMP_EQ, 0));
    if (rc != 0)
        errx(1, "seccomp_rule_add(getrandom) failed: %s", strerror(-rc));

    return 0;
}

static const char *usage(void)
{
    return "--entropy:NAME=host (attach the host's random source as entropy "
           "device NAME)";
}

DECLARE_MODULE(entropy, .setup = setup, .handle_cmdarg = handle_cmdarg,
               .usage = usage)
