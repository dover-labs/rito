/* SPDX-License-Identifier: Apache-2.0 */
/*
 * C99 tests for `rito_dispute.h`.
 */
#include "rito_dispute.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int eval_vector(const char *id, const char *kind, const int64_t p[12],
                       const char *exp_status, int64_t exp_a, int64_t exp_b, const char *exp_c) {
    char got_status[64] = {0};
    int64_t got_a = 0;
    int64_t got_b = 0;
    const char *got_c = "none";

    if (strcmp(kind, "ADVANCE") == 0) {
        rito_timing_t t = { p[1], p[2], p[3], (uint32_t)p[4], (uint32_t)p[5] };
        rito_case_state_t c;
        memset(&c, 0, sizeof(c));
        c.opened = p[0];
        c.deadline = rito_deadline(p[0], &t);
        c.round = (uint32_t)p[6];
        c.round_start = p[0];
        c.has_window = (p[7] >= 0) ? 1 : 0;
        c.window_start = (p[7] >= 0) ? p[7] : 0;
        c.suspended = 0;
        c.has_pending = (p[8] >= 0) ? 1 : 0;
        c.pending_filed = (p[8] >= 0) ? p[8] : 0;
        c.pending_is_outcome_step = 1;
        c.pending_claimed_ok = 0;
        c.outcome_ok = (int)p[10];
        c.status = c.has_pending ? RITO_STATUS_CHALLENGED
                 : (c.has_window ? RITO_STATUS_WINDOWED : RITO_STATUS_OPEN);
        c.final_at = 0;
        c.last_bond_action = RITO_BOND_NONE;

        rito_advance_case(&c, &t, (int)p[9], 1, p[11]);
        snprintf(got_status, sizeof(got_status), "%s", rito_status_name(c.status));
        got_a = c.final_at;
        got_b = (int64_t)c.round;
        got_c = rito_bond_name(c.last_bond_action);
    } else if (strcmp(kind, "TIMING") == 0) {
        rito_timing_t t = { p[0], p[1], p[2], (uint32_t)p[3], (uint32_t)p[4] };
        int ok = rito_validate_timing(&t, (int)p[5]);
        snprintf(got_status, sizeof(got_status), "%s", ok ? "VALID" : "INVALID");
        got_a = ok ? rito_deadline(1000, &t) : 0;
    } else if (strcmp(kind, "MAJORITY") == 0) {
        int ok = rito_validate_majority((uint32_t)p[0], (uint32_t)p[1]);
        snprintf(got_status, sizeof(got_status), "%s", ok ? "VALID" : "INVALID");
    } else if (strcmp(kind, "CONSEQUENCE") == 0) {
        int ok = rito_consequence_valid(p[0], p[1], p[2], (int)p[3]);
        snprintf(got_status, sizeof(got_status), "%s", ok ? "VALID" : "INVALID");
    } else if (strcmp(kind, "JEV_DISPUTE") == 0) {
        rito_jev_verdict_t v = rito_jev_dispute_verdict((uint16_t)p[0], (uint16_t)p[1]);
        snprintf(got_status, sizeof(got_status), "%s",
                 v == RITO_JEV_UPHELD_SLASH_CHALLENGER ? "UPHELD_SLASH_CHALLENGER"
                                                       : "REVERSED_SLASH_OPERATOR");
    } else {
        fprintf(stderr, "FAIL %s: unknown kind %s\n", id, kind);
        return 0;
    }

    if (strcmp(got_status, exp_status) != 0 || got_a != exp_a || got_b != exp_b ||
        strcmp(got_c, exp_c) != 0) {
        fprintf(stderr,
                "FAIL %s: got (%s, %" PRId64 ", %" PRId64 ", %s) != expected (%s, %" PRId64 ", %" PRId64 ", %s)\n",
                id, got_status, got_a, got_b, got_c, exp_status, exp_a, exp_b, exp_c);
        return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    const char *path = (argc > 1) ? argv[1] : "testvectors/rito_dispute_golden_v1.tsv";
    FILE *fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "FAIL: cannot open %s\n", path);
        return 1;
    }

    /* Unit invariant and int64 overflow boundary checks */
    if (!rito_validate_majority(4u, 3u) || rito_validate_majority(0u, 0u)) {
        fprintf(stderr, "FAIL: majority unit check\n");
        fclose(fp);
        return 1;
    }
    if (!rito_consequence_valid(1160, 60, 1160, 0) ||
        !rito_consequence_valid(1160, 60, 1219, 0) ||
        rito_consequence_valid(1160, 60, 1159, 0) ||
        rito_consequence_valid(1160, 60, 1220, 0) ||
        rito_consequence_valid(1160, 60, 1170, 1) ||
        !rito_consequence_valid(INT64_MAX - 5, 10, INT64_MAX, 0)) {
        fprintf(stderr, "FAIL: consequence unit check\n");
        fclose(fp);
        return 1;
    }
    if (rito_jev_dispute_verdict(1u, 1u) != RITO_JEV_UPHELD_SLASH_CHALLENGER) {
        fprintf(stderr, "FAIL: jev uphold unit check\n");
        fclose(fp);
        return 1;
    }
    {
        rito_timing_t big = { INT64_MAX, INT64_MAX, INT64_MAX, 8u, 16u };
        if (rito_deadline(INT64_MAX - 10, &big) != INT64_MAX) {
            fprintf(stderr, "FAIL: deadline saturation check\n");
            fclose(fp);
            return 1;
        }
        rito_case_state_t ov;
        memset(&ov, 0, sizeof(ov));
        ov.opened = INT64_MAX - 10;
        ov.deadline = INT64_MAX;
        ov.round = 1u;
        ov.round_start = INT64_MAX - 10;
        ov.has_window = 1;
        ov.window_start = INT64_MAX - 5;
        ov.suspended = 100;
        ov.status = RITO_STATUS_WINDOWED;
        rito_advance_case(&ov, &big, 0, 1, INT64_MAX);
        if (ov.status != RITO_STATUS_EXPIRED) {
            fprintf(stderr, "FAIL: advance overflow expiry check\n");
            fclose(fp);
            return 1;
        }
        /* Deadline at or before silence expires without applying silence */
        rito_timing_t tight = { 60, 120, 30, 2u, 2u };
        rito_case_state_t dl;
        memset(&dl, 0, sizeof(dl));
        dl.opened = 1000;
        dl.deadline = 1120;
        dl.round = 1u;
        dl.round_start = 1000;
        dl.has_window = 1;
        dl.window_start = 1040;
        dl.has_pending = 1;
        dl.pending_filed = 1100;
        dl.status = RITO_STATUS_CHALLENGED;
        dl.last_bond_action = RITO_BOND_NONE;
        rito_advance_case(&dl, &tight, 1, 1, 1150);
        if (dl.status != RITO_STATUS_EXPIRED || dl.last_bond_action != RITO_BOND_NONE) {
            fprintf(stderr, "FAIL: deadline-before-silence check\n");
            fclose(fp);
            return 1;
        }
    }

    char line[1024];
    int count = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        char id[64], kind[32], exp_status[64], exp_c[32];
        int64_t p[12], exp_a, exp_b;
        int n = sscanf(line,
                       "%63[^\t]\t%31[^\t]\t%" SCNd64 "\t%" SCNd64 "\t%" SCNd64 "\t%" SCNd64
                       "\t%" SCNd64 "\t%" SCNd64 "\t%" SCNd64 "\t%" SCNd64 "\t%" SCNd64
                       "\t%" SCNd64 "\t%" SCNd64 "\t%" SCNd64 "\t%63[^\t]\t%" SCNd64
                       "\t%" SCNd64 "\t%31[^\r\n]",
                       id, kind, &p[0], &p[1], &p[2], &p[3], &p[4], &p[5], &p[6], &p[7],
                       &p[8], &p[9], &p[10], &p[11], exp_status, &exp_a, &exp_b, exp_c);
        if (n != 18) {
            fprintf(stderr, "FAIL: malformed line (parsed %d fields): %s", n, line);
            fclose(fp);
            return 1;
        }
        if (!eval_vector(id, kind, p, exp_status, exp_a, exp_b, exp_c)) {
            fclose(fp);
            return 1;
        }
        count++;
    }
    fclose(fp);

    if (count != 14) {
        fprintf(stderr, "FAIL: expected 14 vectors, got %d\n", count);
        return 1;
    }
    printf("PASS: rito_dispute_c99 (%d/14 golden vectors + unit checks)\n", count);
    return 0;
}
