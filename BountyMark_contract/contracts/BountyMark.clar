;; title: BountyMark
;; version: 1.0.0
;; summary: Security researcher scoring system
;; description: BountyMark scores security researchers on finding severity,
;;   report quality, and responsible-disclosure track records.

;; ============================================================
;; CONSTANTS
;; ============================================================

(define-constant CONTRACT-OWNER tx-sender)

;; Error codes
(define-constant ERR-NOT-OWNER          (err u100))
(define-constant ERR-NOT-AUTHORIZED     (err u101))
(define-constant ERR-ALREADY-EXISTS     (err u102))
(define-constant ERR-NOT-FOUND          (err u103))
(define-constant ERR-INVALID-SEVERITY   (err u104))
(define-constant ERR-INVALID-QUALITY    (err u105))
(define-constant ERR-INVALID-STATUS     (err u106))
(define-constant ERR-ALREADY-RESOLVED   (err u107))
(define-constant ERR-SELF-REVIEW        (err u108))
(define-constant ERR-ALREADY-REVIEWED   (err u109))
(define-constant ERR-RESEARCHER-BANNED  (err u110))
(define-constant ERR-DISCLOSURE-WINDOW  (err u111))

;; Severity levels (1=Low, 2=Medium, 3=High, 4=Critical)
(define-constant SEVERITY-LOW      u1)
(define-constant SEVERITY-MEDIUM   u2)
(define-constant SEVERITY-HIGH     u3)
(define-constant SEVERITY-CRITICAL u4)

;; Report quality tiers (1=Poor, 2=Acceptable, 3=Good, 4=Excellent)
(define-constant QUALITY-POOR       u1)
(define-constant QUALITY-ACCEPTABLE u2)
(define-constant QUALITY-GOOD       u3)
(define-constant QUALITY-EXCELLENT  u4)

;; Report status codes
(define-constant STATUS-PENDING    u1)
(define-constant STATUS-ACCEPTED   u2)
(define-constant STATUS-REJECTED   u3)
(define-constant STATUS-DUPLICATE  u4)

;; Disclosure window: ~30 days at ~10 min per block
(define-constant DISCLOSURE-WINDOW-BLOCKS u4320)

;; Score weights in basis points (10000 = 100%)
;; Severity: 50%, Quality: 30%, Disclosure: 20%
(define-constant WEIGHT-SEVERITY    u5000)
(define-constant WEIGHT-QUALITY     u3000)

;; Base score values per severity tier
(define-constant SEVERITY-LOW-SCORE      u25)
(define-constant SEVERITY-MEDIUM-SCORE   u50)
(define-constant SEVERITY-HIGH-SCORE     u100)
(define-constant SEVERITY-CRITICAL-SCORE u200)

;; Base score values per quality tier
(define-constant QUALITY-POOR-SCORE       u10)
(define-constant QUALITY-ACCEPTABLE-SCORE u25)
(define-constant QUALITY-GOOD-SCORE       u50)
(define-constant QUALITY-EXCELLENT-SCORE  u100)

;; Responsible disclosure bonus and early disclosure penalty (flat points)
(define-constant DISCLOSURE-BONUS   u50)
(define-constant DISCLOSURE-PENALTY u100)

;; ============================================================
;; DATA VARS
;; ============================================================

;; Auto-incrementing report ID counter
(define-data-var next-report-id uint u1)

;; ============================================================
;; DATA MAPS
;; ============================================================

;; Authorized reviewers (program managers / triagers)
(define-map reviewers
  { reviewer: principal }
  { active: bool, added-at: uint }
)

;; Researcher profiles and aggregate stats
(define-map researchers
  { researcher: principal }
  {
    total-score:          uint,
    reports-submitted:    uint,
    reports-accepted:     uint,
    reports-rejected:     uint,
    reports-duplicate:    uint,
    critical-findings:    uint,
    high-findings:        uint,
    medium-findings:      uint,
    low-findings:         uint,
    disclosure-bonuses:   uint,
    disclosure-penalties: uint,
    banned:               bool,
    registered-at:        uint
  }
)

;; Individual vulnerability reports
(define-map reports
  { report-id: uint }
  {
    researcher:             principal,
    severity:               uint,   ;; 1-4
    quality:                uint,   ;; 1-4, set by reviewer
    status:                 uint,   ;; 1=pending 2=accepted 3=rejected 4=duplicate
    title:                  (string-ascii 128),
    description-hash:       (buff 32),    ;; sha256 of full off-chain description
    target:                 (string-ascii 128),
    submitted-at:           uint,
    resolved-at:            uint,         ;; 0 while pending
    reviewer:               (optional principal),
    score-awarded:          uint,
    responsible-disclosure: bool,
    disclosed-early:        bool
  }
)

;; Prevents a reviewer from reviewing the same report twice
(define-map review-log
  { report-id: uint, reviewer: principal }
  { reviewed-at: uint }
)

;; Top-N leaderboard slots (owner refreshes rankings off-chain then writes here)
(define-map leaderboard
  { rank: uint }
  { researcher: principal, score: uint, snapshot-block: uint }
)

;; ============================================================
;; PRIVATE HELPERS
;; ============================================================

(define-private (is-owner)
  (is-eq tx-sender CONTRACT-OWNER)
)

(define-private (is-reviewer (addr principal))
  (match (map-get? reviewers { reviewer: addr })
    entry (get active entry)
    false
  )
)

(define-private (severity-valid (s uint))
  (and (>= s u1) (<= s u4))
)

(define-private (quality-valid (q uint))
  (and (>= q u1) (<= q u4))
)

(define-private (severity-base-score (s uint))
  (if (is-eq s SEVERITY-CRITICAL)
    SEVERITY-CRITICAL-SCORE
    (if (is-eq s SEVERITY-HIGH)
      SEVERITY-HIGH-SCORE
      (if (is-eq s SEVERITY-MEDIUM)
        SEVERITY-MEDIUM-SCORE
        SEVERITY-LOW-SCORE
      )
    )
  )
)

(define-private (quality-base-score (q uint))
  (if (is-eq q QUALITY-EXCELLENT)
    QUALITY-EXCELLENT-SCORE
    (if (is-eq q QUALITY-GOOD)
      QUALITY-GOOD-SCORE
      (if (is-eq q QUALITY-ACCEPTABLE)
        QUALITY-ACCEPTABLE-SCORE
        QUALITY-POOR-SCORE
      )
    )
  )
)

;; Compute the score for a single accepted report.
;; score = (severity_base * WEIGHT-SEVERITY / 10000)
;;       + (quality_base  * WEIGHT-QUALITY  / 10000)
;;       + disclosure_bonus
;;       - disclosure_penalty
(define-private (compute-report-score
    (severity uint)
    (quality  uint)
    (responsible-disclosure bool)
    (disclosed-early bool))
  (let (
    (sev-component  (/ (* (severity-base-score severity) WEIGHT-SEVERITY)  u10000))
    (qual-component (/ (* (quality-base-score  quality)  WEIGHT-QUALITY)   u10000))
    (base-score     (+ sev-component qual-component))
    (after-bonus    (if responsible-disclosure
                      (+ base-score DISCLOSURE-BONUS)
                      base-score))
    (final-score    (if disclosed-early
                      (if (>= after-bonus DISCLOSURE-PENALTY)
                        (- after-bonus DISCLOSURE-PENALTY)
                        u0)
                      after-bonus))
  )
    final-score
  )
)

;; Apply a resolved report's outcome to the researcher's aggregate profile.
(define-private (update-researcher-stats
    (researcher principal)
    (status     uint)
    (severity   uint)
    (score      uint)
    (responsible-disclosure bool)
    (disclosed-early bool))
  (match (map-get? researchers { researcher: researcher })
    profile
      (map-set researchers
        { researcher: researcher }
        (merge profile {
          total-score:
            (+ (get total-score profile) score),
          reports-accepted:
            (if (is-eq status STATUS-ACCEPTED)
              (+ (get reports-accepted profile) u1)
              (get reports-accepted profile)),
          reports-rejected:
            (if (is-eq status STATUS-REJECTED)
              (+ (get reports-rejected profile) u1)
              (get reports-rejected profile)),
          reports-duplicate:
            (if (is-eq status STATUS-DUPLICATE)
              (+ (get reports-duplicate profile) u1)
              (get reports-duplicate profile)),
          critical-findings:
            (if (and (is-eq status STATUS-ACCEPTED) (is-eq severity SEVERITY-CRITICAL))
              (+ (get critical-findings profile) u1)
              (get critical-findings profile)),
          high-findings:
            (if (and (is-eq status STATUS-ACCEPTED) (is-eq severity SEVERITY-HIGH))
              (+ (get high-findings profile) u1)
              (get high-findings profile)),
          medium-findings:
            (if (and (is-eq status STATUS-ACCEPTED) (is-eq severity SEVERITY-MEDIUM))
              (+ (get medium-findings profile) u1)
              (get medium-findings profile)),
          low-findings:
            (if (and (is-eq status STATUS-ACCEPTED) (is-eq severity SEVERITY-LOW))
              (+ (get low-findings profile) u1)
              (get low-findings profile)),
          disclosure-bonuses:
            (if responsible-disclosure
              (+ (get disclosure-bonuses profile) u1)
              (get disclosure-bonuses profile)),
          disclosure-penalties:
            (if disclosed-early
              (+ (get disclosure-penalties profile) u1)
              (get disclosure-penalties profile))
        })
      )
    false   ;; researcher not registered - no-op
  )
)

;; ============================================================
;; OWNER / ADMIN FUNCTIONS
;; ============================================================

;; Grant reviewer role to a principal.
(define-public (add-reviewer (reviewer principal))
  (begin
    (asserts! (is-owner) ERR-NOT-OWNER)
    (asserts! (is-none (map-get? reviewers { reviewer: reviewer })) ERR-ALREADY-EXISTS)
    (map-set reviewers
      { reviewer: reviewer }
      { active: true, added-at: stacks-block-height }
    )
    (ok true)
  )
)

;; Revoke reviewer role (soft delete).
(define-public (remove-reviewer (reviewer principal))
  (begin
    (asserts! (is-owner) ERR-NOT-OWNER)
    (match (map-get? reviewers { reviewer: reviewer })
      entry (begin
        (map-set reviewers
          { reviewer: reviewer }
          (merge entry { active: false })
        )
        (ok true)
      )
      ERR-NOT-FOUND
    )
  )
)

;; Ban a researcher to block future submissions (e.g. spam or bad-faith reports).
(define-public (ban-researcher (researcher principal))
  (begin
    (asserts! (is-owner) ERR-NOT-OWNER)
    (match (map-get? researchers { researcher: researcher })
      profile (begin
        (map-set researchers
          { researcher: researcher }
          (merge profile { banned: true })
        )
        (ok true)
      )
      ERR-NOT-FOUND
    )
  )
)

;; Lift a researcher's ban.
(define-public (unban-researcher (researcher principal))
  (begin
    (asserts! (is-owner) ERR-NOT-OWNER)
    (match (map-get? researchers { researcher: researcher })
      profile (begin
        (map-set researchers
          { researcher: researcher }
          (merge profile { banned: false })
        )
        (ok true)
      )
      ERR-NOT-FOUND
    )
  )
)

;; Write a leaderboard entry at a given rank slot (1-based).
;; The owner is expected to compute the ranking off-chain and push it here.
(define-public (set-leaderboard-entry
    (rank       uint)
    (researcher principal)
    (score      uint))
  (begin
    (asserts! (is-owner) ERR-NOT-OWNER)
    (map-set leaderboard
      { rank: rank }
      { researcher: researcher, score: score, snapshot-block: stacks-block-height }
    )
    (ok true)
  )
)

;; ============================================================
;; RESEARCHER FUNCTIONS
;; ============================================================

;; Self-register as a security researcher.
(define-public (register-researcher)
  (begin
    (asserts! (is-none (map-get? researchers { researcher: tx-sender })) ERR-ALREADY-EXISTS)
    (map-set researchers
      { researcher: tx-sender }
      {
        total-score:          u0,
        reports-submitted:    u0,
        reports-accepted:     u0,
        reports-rejected:     u0,
        reports-duplicate:    u0,
        critical-findings:    u0,
        high-findings:        u0,
        medium-findings:      u0,
        low-findings:         u0,
        disclosure-bonuses:   u0,
        disclosure-penalties: u0,
        banned:               false,
        registered-at:        stacks-block-height
      }
    )
    (ok true)
  )
)

;; Submit a vulnerability report.
;;
;; Parameters:
;;   title                - short human-readable title (max 128 chars)
;;   target               - affected system, contract address, or product name
;;   severity             - 1=Low, 2=Medium, 3=High, 4=Critical
;;   description-hash     - sha256 of the full off-chain report document
;;   responsible-disclosure - true if the researcher attests to following
;;                            coordinated disclosure policy
;;
;; Returns the assigned report-id on success.
(define-public (submit-report
    (title                (string-ascii 128))
    (target               (string-ascii 128))
    (severity             uint)
    (description-hash     (buff 32))
    (responsible-disclosure bool))
  (let (
    (report-id (var-get next-report-id))
    (profile   (unwrap! (map-get? researchers { researcher: tx-sender }) ERR-NOT-FOUND))
  )
    (asserts! (not (get banned profile)) ERR-RESEARCHER-BANNED)
    (asserts! (severity-valid severity) ERR-INVALID-SEVERITY)
    (map-set reports
      { report-id: report-id }
      {
        researcher:             tx-sender,
        severity:               severity,
        quality:                u0,
        status:                 STATUS-PENDING,
        title:                  title,
        description-hash:       description-hash,
        target:                 target,
        submitted-at:           stacks-block-height,
        resolved-at:            u0,
        reviewer:               none,
        score-awarded:          u0,
        responsible-disclosure: responsible-disclosure,
        disclosed-early:        false
      }
    )
    (map-set researchers
      { researcher: tx-sender }
      (merge profile {
        reports-submitted: (+ (get reports-submitted profile) u1)
      })
    )
    (var-set next-report-id (+ report-id u1))
    (ok report-id)
  )
)

;; ============================================================
;; REVIEWER FUNCTIONS
;; ============================================================

;; Mark a pending report as having been disclosed prematurely / irresponsibly.
;; Must be called before the report is resolved.
(define-public (flag-early-disclosure (report-id uint))
  (begin
    (asserts! (or (is-owner) (is-reviewer tx-sender)) ERR-NOT-AUTHORIZED)
    (match (map-get? reports { report-id: report-id })
      report (begin
        (asserts! (is-eq (get status report) STATUS-PENDING) ERR-ALREADY-RESOLVED)
        (map-set reports
          { report-id: report-id }
          (merge report { disclosed-early: true })
        )
        (ok true)
      )
      ERR-NOT-FOUND
    )
  )
)

;; Resolve a report.
;;
;; Parameters:
;;   report-id - the report to triage
;;   status    - 2=accepted, 3=rejected, 4=duplicate
;;   quality   - 1=Poor, 2=Acceptable, 3=Good, 4=Excellent
;;               (meaningful for accepted reports; still recorded for rejected)
;;
;; Score is only awarded for STATUS-ACCEPTED reports.
;; A reviewer cannot review their own submission.
;; Each (report-id, reviewer) pair may only be used once.
;;
;; Returns the score awarded (0 for non-accepted outcomes).
(define-public (resolve-report
    (report-id uint)
    (status    uint)
    (quality   uint))
  (let (
    (report (unwrap! (map-get? reports { report-id: report-id }) ERR-NOT-FOUND))
  )
    (asserts! (is-reviewer tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq tx-sender (get researcher report))) ERR-SELF-REVIEW)
    (asserts! (is-eq (get status report) STATUS-PENDING) ERR-ALREADY-RESOLVED)
    (asserts!
      (or (is-eq status STATUS-ACCEPTED)
          (is-eq status STATUS-REJECTED)
          (is-eq status STATUS-DUPLICATE))
      ERR-INVALID-STATUS)
    (asserts! (quality-valid quality) ERR-INVALID-QUALITY)
    (asserts!
      (is-none (map-get? review-log { report-id: report-id, reviewer: tx-sender }))
      ERR-ALREADY-REVIEWED)
    (let (
      (score (if (is-eq status STATUS-ACCEPTED)
               (compute-report-score
                 (get severity report)
                 quality
                 (get responsible-disclosure report)
                 (get disclosed-early report))
               u0))
    )
      (map-set review-log
        { report-id: report-id, reviewer: tx-sender }
        { reviewed-at: stacks-block-height }
      )
      (map-set reports
        { report-id: report-id }
        (merge report {
          quality:       quality,
          status:        status,
          resolved-at:   stacks-block-height,
          reviewer:      (some tx-sender),
          score-awarded: score
        })
      )
      (update-researcher-stats
        (get researcher report)
        status
        (get severity report)
        score
        (get responsible-disclosure report)
        (get disclosed-early report)
      )
      (ok score)
    )
  )
)

;; ============================================================
;; READ-ONLY FUNCTIONS
;; ============================================================

;; Full researcher profile including all aggregate stats.
(define-read-only (get-researcher-profile (researcher principal))
  (map-get? researchers { researcher: researcher })
)

;; Current cumulative score for a researcher.
(define-read-only (get-researcher-score (researcher principal))
  (match (map-get? researchers { researcher: researcher })
    profile (ok (get total-score profile))
    ERR-NOT-FOUND
  )
)

;; Full details of a single report.
(define-read-only (get-report (report-id uint))
  (map-get? reports { report-id: report-id })
)

;; Status code of a report.
(define-read-only (get-report-status (report-id uint))
  (match (map-get? reports { report-id: report-id })
    report (ok (get status report))
    ERR-NOT-FOUND
  )
)

;; Check whether a principal holds an active reviewer role.
(define-read-only (is-active-reviewer (addr principal))
  (is-reviewer addr)
)

;; Next report ID (useful for clients constructing a submission).
(define-read-only (get-next-report-id)
  (var-get next-report-id)
)

;; Leaderboard entry at a given rank position (1-based).
(define-read-only (get-leaderboard-entry (rank uint))
  (map-get? leaderboard { rank: rank })
)

;; Preview the score that would be awarded for hypothetical report parameters.
(define-read-only (preview-score
    (severity             uint)
    (quality              uint)
    (responsible-disclosure bool)
    (disclosed-early      bool))
  (if (and (severity-valid severity) (quality-valid quality))
    (ok (compute-report-score severity quality responsible-disclosure disclosed-early))
    (err u0)
  )
)

;; Detailed score breakdown for a resolved accepted report.
;; Returns individual components so callers can audit the calculation.
(define-read-only (get-report-score-breakdown (report-id uint))
  (match (map-get? reports { report-id: report-id })
    report
      (if (is-eq (get status report) STATUS-ACCEPTED)
        (let (
          (sev            (get severity report))
          (qual           (get quality  report))
          (rd             (get responsible-disclosure report))
          (de             (get disclosed-early report))
          (sev-component  (/ (* (severity-base-score sev)  WEIGHT-SEVERITY) u10000))
          (qual-component (/ (* (quality-base-score  qual) WEIGHT-QUALITY)  u10000))
          (base-score     (+ sev-component qual-component))
          (bonus          (if rd DISCLOSURE-BONUS   u0))
          (penalty        (if de DISCLOSURE-PENALTY u0))
        )
          (ok {
            severity-component:  sev-component,
            quality-component:   qual-component,
            base-score:          base-score,
            disclosure-bonus:    bonus,
            disclosure-penalty:  penalty,
            total-awarded:       (get score-awarded report)
          })
        )
        (err u0)
      )
    ERR-NOT-FOUND
  )
)

;; Returns true if the report is still within the coordinated disclosure window.
(define-read-only (within-disclosure-window (report-id uint))
  (match (map-get? reports { report-id: report-id })
    report
      (ok (< (- stacks-block-height (get submitted-at report))
             DISCLOSURE-WINDOW-BLOCKS))
    ERR-NOT-FOUND
  )
)

;; Compare two researchers by score.
;; Returns: (ok u1) if a > b, (ok u0) if equal, (ok u2) if a < b.
(define-read-only (compare-scores
    (researcher-a principal)
    (researcher-b principal))
  (let (
    (score-a (default-to u0
               (match (map-get? researchers { researcher: researcher-a })
                 p (some (get total-score p))
                 none)))
    (score-b (default-to u0
               (match (map-get? researchers { researcher: researcher-b })
                 p (some (get total-score p))
                 none)))
  )
    (ok (if (> score-a score-b) u1 (if (is-eq score-a score-b) u0 u2)))
  )
)
