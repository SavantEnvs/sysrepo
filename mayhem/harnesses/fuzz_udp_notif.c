/* UDP-Notif collector (sysrepo/udp_notif.h): datagram header, options, segment reassembly and
 * the XML/JSON/CBOR notification parse, fed through a real loopback UDP socket.
 *
 * Input: a sequence of records [u16 big-endian length][datagram bytes]; each record is sent as
 * one datagram to a collector opened for this input only (so no reassembly state survives into
 * the next input). Then every complete message is read and parsed. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <sysrepo/udp_notif.h>
#include "fuzz_common.h"

static struct ly_ctx *ctx;
static int tx = -1;

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    ctx = fuzz_notif_ctx();
    tx = socket(AF_INET, SOCK_DGRAM, 0);
    if (tx == -1) {
        abort();
    }
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    srudpn_t *udp = NULL;
    srudpn_msg_t *msg;
    srudpn_notif_t *notif;
    struct sockaddr_in addr;
    size_t off = 0;
    int ndgrams = 0;

    /* the datagrams must all fit in the default socket receive buffer, or the kernel drops some
     * and the result would depend on timing instead of the input */
    if (size > 32768) {
        return -1;
    }
    if (srudpn_open("127.0.0.1", 0, &udp)) {
        abort();
    }
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(srudpn_get_port(udp));
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    while ((off + 2 <= size) && (ndgrams < 32)) {
        size_t len = ((size_t)data[off] << 8) | data[off + 1];

        off += 2;
        if (len > size - off) {
            len = size - off;
        }
        if (sendto(tx, data + off, len, 0, (struct sockaddr *)&addr, sizeof addr) == -1) {
            abort();
        }
        off += len;
        ++ndgrams;
    }

    while (srudpn_read_msg(udp, 0, &msg) == SR_ERR_OK) {
        const uint8_t *payload;
        uint32_t payload_len;
        char src[64];
        uint16_t port;

        (void)srudpn_msg_get_hdr(msg);
        (void)srudpn_msg_get_media_type(msg);
        srudpn_msg_get_payload(msg, &payload, &payload_len);
        srudpn_msg_get_source(msg, src, &port);
        if (srudpn_msg_parse(msg, ctx, &notif) == SR_ERR_OK) {
            char *str = NULL;
            const struct lyd_node *tree = srudpn_notif_get_tree(notif);

            if (tree) {
                lyd_print_mem(&str, tree, LYD_JSON, LYD_PRINT_SIBLINGS);
                free(str);
            }
            (void)srudpn_notif_get_envelope(notif);
            (void)srudpn_notif_get_event_time(notif);
            (void)srudpn_notif_get_hostname(notif);
            (void)srudpn_notif_get_sequence_number(notif);
            srudpn_notif_free(notif);
        }
        srudpn_msg_free(msg);
    }
    srudpn_close(udp);
    return 0;
}
