/- SPDX-License-Identifier: Apache-2.0 -/

namespace RitoDisputeWindow

structure Timing where
  stepSeconds : Nat
  windowSeconds : Nat
  adjudicationSeconds : Nat
  maxRounds : Nat
  maxChallenges : Nat
  deriving DecidableEq, Repr

def validTiming (t : Timing) (anyAdj : Bool) : Prop :=
  t.stepSeconds ≥ 1 ∧
  1 ≤ t.maxRounds ∧ t.maxRounds ≤ 8 ∧
  1 ≤ t.maxChallenges ∧ t.maxChallenges ≤ 16 ∧
  (anyAdj = true → t.windowSeconds ≥ 1 ∧ t.adjudicationSeconds ≥ 1)

def roundBudget (t : Timing) : Nat :=
  t.stepSeconds + t.windowSeconds + t.maxChallenges * t.adjudicationSeconds

def deadline (opened : Nat) (t : Timing) : Nat :=
  opened + t.maxRounds * roundBudget t

def windowClose (windowStart windowSeconds suspended : Nat) : Nat :=
  windowStart + windowSeconds + suspended

theorem roundBudget_pos (t : Timing) (anyAdj : Bool) (h : validTiming t anyAdj) :
    roundBudget t ≥ 1 := by
  unfold roundBudget validTiming at *
  omega

theorem deadline_gt_opened (opened : Nat) (t : Timing) (anyAdj : Bool) (h : validTiming t anyAdj) :
    deadline opened t > opened := by
  have hb : roundBudget t ≥ 1 := roundBudget_pos t anyAdj h
  have hr : t.maxRounds ≥ 1 := h.2.1
  unfold deadline
  have hmul : t.maxRounds * roundBudget t ≥ 1 := Nat.mul_pos hr hb
  omega

theorem deadline_monotone_rounds (opened : Nat) (t1 t2 : Timing)
    (hs : t1.stepSeconds = t2.stepSeconds)
    (hw : t1.windowSeconds = t2.windowSeconds)
    (ha : t1.adjudicationSeconds = t2.adjudicationSeconds)
    (hc : t1.maxChallenges = t2.maxChallenges)
    (hr : t1.maxRounds ≤ t2.maxRounds) :
    deadline opened t1 ≤ deadline opened t2 := by
  unfold deadline roundBudget
  rw [hs, hw, ha, hc]
  have hmul : t1.maxRounds * (t2.stepSeconds + t2.windowSeconds + t2.maxChallenges * t2.adjudicationSeconds)
            ≤ t2.maxRounds * (t2.stepSeconds + t2.windowSeconds + t2.maxChallenges * t2.adjudicationSeconds) :=
    Nat.mul_le_mul_right _ hr
  omega

theorem deadline_monotone_challenges (opened : Nat) (t1 t2 : Timing)
    (hs : t1.stepSeconds = t2.stepSeconds)
    (hw : t1.windowSeconds = t2.windowSeconds)
    (ha : t1.adjudicationSeconds = t2.adjudicationSeconds)
    (hr : t1.maxRounds = t2.maxRounds)
    (hc : t1.maxChallenges ≤ t2.maxChallenges) :
    deadline opened t1 ≤ deadline opened t2 := by
  unfold deadline roundBudget
  rw [hs, hw, ha, hr]
  have h1 : t1.maxChallenges * t2.adjudicationSeconds ≤ t2.maxChallenges * t2.adjudicationSeconds :=
    Nat.mul_le_mul_right _ hc
  have h2 : t2.stepSeconds + t2.windowSeconds + t1.maxChallenges * t2.adjudicationSeconds
          ≤ t2.stepSeconds + t2.windowSeconds + t2.maxChallenges * t2.adjudicationSeconds := by
    omega
  have h3 := Nat.mul_le_mul_left t2.maxRounds h2
  omega

theorem round1_liveness_before_deadline
    (opened ws suspended : Nat) (t : Timing) (anyAdj : Bool)
    (hv : validTiming t anyAdj)
    (hstep : ws < opened + t.stepSeconds)
    (hsusp : suspended ≤ t.maxChallenges * t.adjudicationSeconds) :
    windowClose ws t.windowSeconds suspended < deadline opened t := by
  have hr : 1 ≤ t.maxRounds := hv.2.1
  have h1 : 1 * roundBudget t ≤ t.maxRounds * roundBudget t :=
    Nat.mul_le_mul_right (roundBudget t) hr
  unfold windowClose deadline roundBudget at *
  omega

theorem window_never_closes_early (ws w susp now : Nat)
    (h : now < windowClose ws w susp) :
    ¬ (now ≥ ws + w + susp) := by
  unfold windowClose at h
  omega

theorem rejected_challenge_preserves_remaining_window
    (ws w susp filed atTime : Nat)
    (hf : filed ≤ windowClose ws w susp)
    (ha : filed ≤ atTime) :
    windowClose ws w (susp + (atTime - filed)) - atTime =
    windowClose ws w susp - filed := by
  unfold windowClose at *
  omega

theorem rejected_challenge_extends_window (ws w susp filed atTime : Nat) (h : filed < atTime) :
    windowClose ws w susp < windowClose ws w (susp + (atTime - filed)) := by
  unfold windowClose
  omega

theorem silence_strictly_after_filing (filed : Nat) (t : Timing)
    (h : validTiming t true) :
    filed < filed + t.adjudicationSeconds := by
  have hadj : t.adjudicationSeconds ≥ 1 := (h.2.2.2.2.2 rfl).2
  omega

def canStartNextRound (round maxRounds : Nat) : Bool :=
  decide (round < maxRounds)

theorem upheld_at_max_rounds_exhausted (round maxRounds : Nat) (h : round ≥ maxRounds) :
    canStartNextRound round maxRounds = false := by
  unfold canStartNextRound
  exact decide_eq_false (by omega)

def validMajority (n k : Nat) : Prop :=
  n > 0 ∧ k ≤ n ∧ 2 * k > n

theorem majority_quorum_intersection (n k : Nat) (h : validMajority n k) :
    k + k > n := by
  unfold validMajority at h
  omega

theorem majority_threshold_pos (n k : Nat) (h : validMajority n k) :
    k ≥ 1 := by
  unfold validMajority at h
  omega

def consequenceValid (finalAt lifetime now : Nat) (consumed : Bool) : Bool :=
  (!consumed) && decide (lifetime ≥ 1) && decide (finalAt ≤ now) && decide (now < finalAt + lifetime)

theorem consequence_valid_at_finality (finalAt lifetime : Nat) (hl : lifetime ≥ 1) :
    consequenceValid finalAt lifetime finalAt false = true := by
  unfold consequenceValid
  simp [Bool.and_eq_true]
  omega

theorem consequence_invalid_before_finality (finalAt lifetime now : Nat)
    (h : now < finalAt) :
    consequenceValid finalAt lifetime now false = false := by
  unfold consequenceValid
  have hf : decide (finalAt ≤ now) = false := decide_eq_false (by omega)
  simp [hf]

theorem consequence_expired_at_boundary (finalAt lifetime now : Nat)
    (h : now ≥ finalAt + lifetime) :
    consequenceValid finalAt lifetime now false = false := by
  unfold consequenceValid
  have hf : decide (now < finalAt + lifetime) = false := decide_eq_false (by omega)
  simp [hf]

inductive JevVerdict where
  | claimUpheldSlashChallenger
  | claimReversedSlashOperator
  deriving DecidableEq, Repr

def jevVerdict (claimed authoritative : Nat) : JevVerdict :=
  if claimed == authoritative then .claimUpheldSlashChallenger
  else .claimReversedSlashOperator

theorem jevVerdict_upheld_iff_equal (claimed authoritative : Nat) :
    jevVerdict claimed authoritative = .claimUpheldSlashChallenger ↔ claimed = authoritative := by
  unfold jevVerdict
  by_cases h : claimed = authoritative
  · subst h; simp
  · simp [h]

end RitoDisputeWindow
