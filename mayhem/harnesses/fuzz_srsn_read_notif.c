/* Subscribed-notifications pipe frame reader (sysrepo/subscribed_notifications.h,
 * srsn_read_notif): [struct timespec][u32 size][LYB notification] frames, as a subscription's
 * writer produces them, then the LYB notification parse. The input is written to a fresh pipe
 * whose write end is then closed, so a truncated frame is a writer that died mid-frame (the
 * case upstream fixed in d94e7f3ea3). Frames are read until EOF or an error. */
#include <stdint.h>
#include <time.h>
#include <unistd.h>

#include <sysrepo/subscribed_notifications.h>
#include "fuzz_common.h"

static struct ly_ctx *ctx;

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    ctx = fuzz_notif_ctx();
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    int p[2];
    size_t wr = 0;
    struct timespec ts;
    struct lyd_node *notif;

    /* the whole input is written before reading; it must fit in the pipe buffer (64 KiB on Linux)
     * or write() would block */
    if (size > 65536) {
        return -1;
    }
    if (pipe(p)) {
        abort();
    }
    while (wr < size) {
        ssize_t r = write(p[1], data + wr, size - wr);

        if (r <= 0) {
            abort();
        }
        wr += r;
    }
    close(p[1]);

    for (int i = 0; i < 64; ++i) {
        notif = NULL;
        if (srsn_read_notif(p[0], ctx, &ts, &notif) != SR_ERR_OK) {
            break;
        }
        char *str = NULL;
        lyd_print_mem(&str, notif, LYD_XML, LYD_PRINT_SIBLINGS);
        free(str);
        lyd_free_all(notif);
    }
    close(p[0]);
    return 0;
}
