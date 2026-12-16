/* Shared setup for the harnesses that drive a real sysrepo connection: a fresh repository and SHM
 * directory under $TMPDIR per process (via the SYSREPO_* environment overrides sysrepo documents),
 * upstream's test modules from tests/files installed, and a running-datastore session.
 * SR_SRC_DIR is the source tree (read-only at run time). */
#ifndef FUZZ_SR_SETUP_H
#define FUZZ_SR_SETUP_H

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>

#include <libyang/libyang.h>
#include <sysrepo.h>

static sr_conn_ctx_t *conn;
static sr_session_ctx_t *sess;

static void
fuzz_sr_setup(void)
{
    char dir[1024], shm[1100], search[1100];
    const char *tmp = getenv("TMPDIR");
    const char *files[] = {"iana-if-type.yang", "ietf-interfaces.yang", "ietf-ip.yang", "test.yang",
            "test-module.yang", "list-test.yang", "defaults.yang", "ops-ref.yang", "ops.yang", NULL};
    const char *paths[16] = {0};
    char pathbuf[16][1100];
    int i;

    snprintf(dir, sizeof dir, "%s/sr_fuzz_XXXXXX", (tmp && *tmp) ? tmp : "/tmp");
    if (!mkdtemp(dir)) {
        perror("mkdtemp");
        abort();
    }
    snprintf(shm, sizeof shm, "%s/shm", dir);
    mkdir(shm, 0700);
    setenv("SYSREPO_REPOSITORY_PATH", dir, 1);
    setenv("SYSREPO_SHM_DIR", shm, 1);
    setenv("SYSREPO_SHM_PREFIX", "srfz", 1);

    sr_log_stderr(SR_LL_NONE);
    ly_log_options(0);
    if (sr_connect(0, &conn)) {
        fprintf(stderr, "fuzz harness: sr_connect failed\n");
        abort();
    }
    for (i = 0; files[i]; ++i) {
        snprintf(pathbuf[i], sizeof pathbuf[i], "%s/tests/files/%s", SR_SRC_DIR, files[i]);
        paths[i] = pathbuf[i];
    }
    snprintf(search, sizeof search, "%s/tests/files", SR_SRC_DIR);
    if (sr_install_modules(conn, paths, search, NULL)) {
        fprintf(stderr, "fuzz harness: sr_install_modules failed\n");
        abort();
    }
    if (sr_session_start(conn, SR_DS_RUNNING, &sess)) {
        abort();
    }
}

/* Drop any pending edit and reset running to startup, which no input changes. */
static void
fuzz_sr_reset(void)
{
    sr_discard_changes(sess);
    sr_copy_config(sess, NULL, SR_DS_STARTUP, 0);
}

#endif
