/* sysrepo XPath string helpers (sysrepo/xpath.h): the in-place tokenizer behind sr_xpath_*.
 *
 * Input: [n][n op bytes] then NUL-separated strings: xpath, node name, key name. Each op byte
 * selects one helper (low 4 bits), whether it restarts on the xpath buffer or continues from the
 * saved state (bit 4), and a small index (bits 5-7). sr_xpath_recover() restores the buffer. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <sysrepo/xpath.h>

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    sr_xpath_ctx_t st = {0};
    char *buf, *xpath, *name, *key, *end;
    size_t n, i;

    if (size < 1) {
        return 0;
    }
    n = data[0] % 17;
    if (size < 1 + n) {
        return 0;
    }
    const uint8_t *ops = data + 1;

    buf = calloc(1, size - 1 - n + 3);
    memcpy(buf, data + 1 + n, size - 1 - n);
    end = buf + (size - 1 - n);
    xpath = buf;
    name = xpath + strlen(xpath) + 1;
    if (name > end) {
        name = end;
    }
    key = name + strlen(name) + 1;
    if (key > end + 1) {
        key = end + 1;
    }

    /* free-standing helpers that do not modify the string */
    (void)sr_xpath_node_name(xpath);
    (void)sr_xpath_node_name_eq(xpath, name);

    for (i = 0; i < n; ++i) {
        char *x = (ops[i] & 0x10) ? NULL : xpath;
        size_t idx = ops[i] >> 5;

        if (!x && !st.begining) {
            x = xpath;
        }
        if (x) {
            /* restarting on the buffer: undo the previous in-place termination first */
            sr_xpath_recover(&st);
        }
        switch (ops[i] & 0x0f) {
        case 0: sr_xpath_next_node(x, &st); break;
        case 1: sr_xpath_last_node(x, &st); break;
        case 2: sr_xpath_next_node_with_ns(x, &st); break;
        case 3: sr_xpath_next_key_name(x, &st); break;
        case 4: sr_xpath_next_key_value(x, &st); break;
        case 5: sr_xpath_node(x, name, &st); break;
        case 6: sr_xpath_node_rel(x, name, &st); break;
        case 7: sr_xpath_node_idx(x, idx, &st); break;
        case 8: sr_xpath_node_idx_rel(x, idx, &st); break;
        case 9: sr_xpath_node_key_value(x, key, &st); break;
        case 10: sr_xpath_node_key_value_idx(x, idx, &st); break;
        case 11: sr_xpath_key_value(x, name, key, &st); break;
        case 12: sr_xpath_key_value_idx(x, idx, idx >> 1, &st); break;
        default: sr_xpath_recover(&st); break;
        }
    }
    sr_xpath_recover(&st);
    free(buf);
    return 0;
}
