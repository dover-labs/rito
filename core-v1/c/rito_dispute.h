/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RITO_DISPUTE_H
#define RITO_DISPUTE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    RITO_STATUS_OPEN = 0,
    RITO_STATUS_WINDOWED = 1,
    RITO_STATUS_CHALLENGED = 2,
    RITO_STATUS_FINAL_OK = 3,
    RITO_STATUS_FINAL_FAILED = 4,
    RITO_STATUS_STALLED = 5,
    RITO_STATUS_EXPIRED = 6
} rito_status_t;

typedef enum {
    RITO_BOND_NONE = 0,
    RITO_BOND_RETURNED = 1,
    RITO_BOND_FORFEITED = 2
} rito_bond_action_t;

typedef enum {
    RITO_JEV_UPHELD_SLASH_CHALLENGER = 0,
    RITO_JEV_REVERSED_SLASH_OPERATOR = 1
} rito_jev_verdict_t;

typedef struct {
    int64_t  step_seconds;
    int64_t  window_seconds;
    int64_t  adjudication_seconds;
    uint32_t max_rounds;
    uint32_t max_challenges;
} rito_timing_t;

typedef struct {
    int64_t            opened;
    int64_t            deadline;
    uint32_t           round;
    int64_t            round_start;
    int                has_window;
    int64_t            window_start;
    int64_t            suspended;
    int                has_pending;
    int64_t            pending_filed;
    int                pending_is_outcome_step;
    int                pending_claimed_ok;
    int                outcome_ok;
    rito_status_t      status;
    int64_t            final_at;
    rito_bond_action_t last_bond_action;
} rito_case_state_t;

static inline int64_t rito_sat_add_i64(int64_t a, int64_t b) {
    if (b > 0 && a > INT64_MAX - b) return INT64_MAX;
    if (b < 0 && a < INT64_MIN - b) return INT64_MIN;
    return a + b;
}

static inline int64_t rito_sat_sub_i64(int64_t a, int64_t b) {
    if (b < 0 && a > INT64_MAX + b) return INT64_MAX;
    if (b > 0 && a < INT64_MIN + b) return INT64_MIN;
    return a - b;
}

static inline int64_t rito_sat_mul_u32_i64(uint32_t k, int64_t v) {
    if (k == 0u || v == 0) return 0;
    if (v > 0) {
        if (v > INT64_MAX / (int64_t)k) return INT64_MAX;
    } else {
        if (v < INT64_MIN / (int64_t)k) return INT64_MIN;
    }
    return (int64_t)k * v;
}

static inline int rito_validate_timing(const rito_timing_t *t, int any_adjudicator) {
    if (!t) return 0;
    if (t->step_seconds < 1) return 0;
    if (t->window_seconds < 0) return 0;
    if (t->adjudication_seconds < 0) return 0;
    if (t->max_rounds < 1u || t->max_rounds > 8u) return 0;
    if (t->max_challenges < 1u || t->max_challenges > 16u) return 0;
    if (any_adjudicator && (t->window_seconds < 1 || t->adjudication_seconds < 1)) return 0;
    return 1;
}

static inline int64_t rito_deadline(int64_t opened, const rito_timing_t *t) {
    if (!t) return opened;
    int64_t adj_budget = rito_sat_mul_u32_i64(t->max_challenges, t->adjudication_seconds);
    int64_t round_budget = rito_sat_add_i64(
        rito_sat_add_i64(t->step_seconds, t->window_seconds),
        adj_budget
    );
    return rito_sat_add_i64(opened, rito_sat_mul_u32_i64(t->max_rounds, round_budget));
}

static inline int rito_validate_majority(uint32_t size, uint32_t threshold) {
    if (size == 0u || threshold > size) return 0;
    return (2ULL * (uint64_t)threshold > (uint64_t)size) ? 1 : 0;
}

static inline void rito_advance_case(
    rito_case_state_t *c,
    const rito_timing_t *t,
    int uphold_on_silence,
    int has_bond,
    int64_t now
) {
    if (!c || !t) return;
    for (;;) {
        if (c->status == RITO_STATUS_FINAL_OK ||
            c->status == RITO_STATUS_FINAL_FAILED ||
            c->status == RITO_STATUS_EXPIRED) {
            return;
        }
        if (c->has_pending) {
            int64_t silence_at = rito_sat_add_i64(c->pending_filed, t->adjudication_seconds);
            if (now >= c->deadline && c->deadline <= silence_at) {
                c->status = RITO_STATUS_EXPIRED;
                return;
            }
            if (now >= silence_at) {
                int64_t filed = c->pending_filed;
                c->has_pending = 0;
                if (uphold_on_silence) {
                    if (has_bond) c->last_bond_action = RITO_BOND_RETURNED;
                    if (c->round >= t->max_rounds) {
                        c->status = RITO_STATUS_EXPIRED;
                        return;
                    }
                    c->round += 1u;
                    c->round_start = silence_at;
                    c->suspended = 0;
                    if (c->pending_is_outcome_step) {
                        c->outcome_ok = c->pending_claimed_ok;
                        c->has_window = 1;
                        c->window_start = silence_at;
                        c->status = RITO_STATUS_WINDOWED;
                    } else {
                        c->has_window = 0;
                        c->status = RITO_STATUS_OPEN;
                    }
                } else {
                    if (has_bond) c->last_bond_action = RITO_BOND_FORFEITED;
                    c->suspended = rito_sat_add_i64(c->suspended, rito_sat_sub_i64(silence_at, filed));
                    c->status = RITO_STATUS_WINDOWED;
                }
                continue;
            }
            if (now >= c->deadline) {
                c->status = RITO_STATUS_EXPIRED;
            }
            return;
        }
        if (c->has_window) {
            int64_t end = rito_sat_add_i64(
                rito_sat_add_i64(c->window_start, t->window_seconds),
                c->suspended
            );
            if (now >= end || (t->window_seconds == 0 && now >= c->window_start)) {
                if (end < c->deadline) {
                    c->final_at = end;
                    c->status = c->outcome_ok ? RITO_STATUS_FINAL_OK : RITO_STATUS_FINAL_FAILED;
                } else {
                    c->status = RITO_STATUS_EXPIRED;
                }
            } else if (now >= c->deadline) {
                c->status = RITO_STATUS_EXPIRED;
            }
            return;
        }
        if (now >= c->deadline) {
            c->status = RITO_STATUS_EXPIRED;
        } else if (now >= rito_sat_add_i64(c->round_start, t->step_seconds)) {
            c->status = RITO_STATUS_STALLED;
        }
        return;
    }
}

static inline int rito_consequence_valid(
    int64_t final_at,
    int64_t lifetime_seconds,
    int64_t now,
    int already_consumed
) {
    if (lifetime_seconds < 1 || already_consumed) return 0;
    if (now < final_at) return 0;
    return ((uint64_t)now - (uint64_t)final_at < (uint64_t)lifetime_seconds) ? 1 : 0;
}

static inline rito_jev_verdict_t rito_jev_dispute_verdict(
    uint16_t claimed_discriminant,
    uint16_t authoritative_discriminant
) {
    return (claimed_discriminant == authoritative_discriminant)
        ? RITO_JEV_UPHELD_SLASH_CHALLENGER
        : RITO_JEV_REVERSED_SLASH_OPERATOR;
}

static inline const char *rito_status_name(rito_status_t s) {
    switch (s) {
        case RITO_STATUS_OPEN: return "open";
        case RITO_STATUS_WINDOWED: return "windowed";
        case RITO_STATUS_CHALLENGED: return "challenged";
        case RITO_STATUS_FINAL_OK: return "final";
        case RITO_STATUS_FINAL_FAILED: return "final-failed";
        case RITO_STATUS_STALLED: return "stalled";
        case RITO_STATUS_EXPIRED: return "expired";
        default: return "unknown";
    }
}

static inline const char *rito_bond_name(rito_bond_action_t b) {
    switch (b) {
        case RITO_BOND_NONE: return "none";
        case RITO_BOND_RETURNED: return "returned";
        case RITO_BOND_FORFEITED: return "forfeited";
        default: return "unknown";
    }
}

#ifdef __cplusplus
}
#endif

#endif
