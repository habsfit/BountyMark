# BountyMark

BountyMark is a Clarity smart contract deployed on the Stacks blockchain that provides an on-chain scoring system for security researchers. It tracks vulnerability report submissions, triages them through an authorized reviewer network, and computes composite scores based on finding severity, report quality, and responsible-disclosure behavior. Aggregate researcher statistics and a ranked leaderboard are stored fully on-chain, making the reputation system transparent and tamper-evident.

---

## Table of Contents

- [Features](#features)
- [Scoring Model](#scoring-model)
- [Error Codes](#error-codes)
- [Contract Functions](#contract-functions)
  - [Owner / Admin Functions](#owner--admin-functions)
  - [Researcher Functions](#researcher-functions)
  - [Reviewer Functions](#reviewer-functions)
  - [Read-Only Functions](#read-only-functions)
- [Data Structures](#data-structures)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Running Tests](#running-tests)
- [Deployment](#deployment)
- [Security Considerations](#security-considerations)
- [License](#license)

---

## Features

- **Researcher registration** — Any principal can self-register to receive a persistent profile that accumulates stats across all submissions.
- **Vulnerability report submission** — Registered, non-banned researchers submit reports with a severity level, an affected target, and a SHA-256 hash anchoring a full off-chain description document.
- **Authorized reviewer network** — The contract owner grants and revokes the reviewer role. Reviewers triage pending reports and cannot review their own submissions.
- **Composite scoring** — Each accepted report earns a score calculated from severity (50% weight), report quality (30% weight), a responsible-disclosure bonus (flat +50 pts), and an early-disclosure penalty (flat -100 pts).
- **Score preview** — Any caller can dry-run the scoring formula before submitting a report.
- **Score breakdown** — Accepted reports expose a full audit trail of each scoring component on-chain.
- **Researcher banning** — The owner can ban or unban researchers to block bad-faith or spam submissions.
- **Coordinated disclosure window** — Reports are considered within the 30-day (~4 320 block) coordinated disclosure window. Premature public disclosure can be flagged, triggering a score penalty.
- **On-chain leaderboard** — The owner writes ranked leaderboard snapshots on-chain after computing rankings off-chain against the stored profile scores.
- **Duplicate and rejection tracking** — Non-accepted outcomes are recorded against the researcher's profile without awarding score points.

---

## Scoring Model

The score awarded for a single accepted report is computed as follows:

```
severity_component  = severity_base_score  * 0.50
quality_component   = quality_base_score   * 0.30
base_score          = severity_component + quality_component

after_bonus         = base_score + 50   (if responsible_disclosure = true)
                    = base_score        (otherwise)

final_score         = after_bonus - 100 (if disclosed_early = true, floored at 0)
                    = after_bonus       (otherwise)
```

### Severity Base Scores

| Level    | Constant          | Base Score |
|----------|-------------------|------------|
| Low      | SEVERITY-LOW (1)  | 25         |
| Medium   | SEVERITY-MEDIUM (2)| 50        |
| High     | SEVERITY-HIGH (3) | 100        |
| Critical | SEVERITY-CRITICAL (4)| 200     |

### Quality Base Scores

| Tier       | Constant               | Base Score |
|------------|------------------------|------------|
| Poor       | QUALITY-POOR (1)       | 10         |
| Acceptable | QUALITY-ACCEPTABLE (2) | 25         |
| Good       | QUALITY-GOOD (3)       | 50         |
| Excellent  | QUALITY-EXCELLENT (4)  | 100        |

### Example

A Critical severity report with Excellent quality and responsible disclosure, not disclosed early:

```
severity_component = 200 * 0.50 = 100
quality_component  = 100 * 0.30 =  30
base_score                       = 130
after_bonus        = 130 + 50   = 180
final_score        = 180            (no early-disclosure penalty)
```

---

## Error Codes

| Code | Constant              | Meaning                                                    |
|------|-----------------------|------------------------------------------------------------|
| u100 | ERR-NOT-OWNER         | Caller is not the contract owner                           |
| u101 | ERR-NOT-AUTHORIZED    | Caller lacks the required role (e.g., reviewer)            |
| u102 | ERR-ALREADY-EXISTS    | Entity being created already exists                        |
| u103 | ERR-NOT-FOUND         | Entity does not exist in the relevant map                  |
| u104 | ERR-INVALID-SEVERITY  | Severity value is outside the 1–4 range                    |
| u105 | ERR-INVALID-QUALITY   | Quality value is outside the 1–4 range                     |
| u106 | ERR-INVALID-STATUS    | Status value is not one of the accepted resolution codes   |
| u107 | ERR-ALREADY-RESOLVED  | Report has already been resolved                           |
| u108 | ERR-SELF-REVIEW       | Reviewer is attempting to review their own submission      |
| u109 | ERR-ALREADY-REVIEWED  | This (report-id, reviewer) pair has already been used      |
| u110 | ERR-RESEARCHER-BANNED | Researcher account is currently banned                     |
| u111 | ERR-DISCLOSURE-WINDOW | (Reserved for future disclosure-window enforcement)        |

---

## Contract Functions

### Owner / Admin Functions

All functions in this section require `tx-sender` to equal the `CONTRACT-OWNER` value set at deployment time.

---

#### `add-reviewer`

```clarity
(define-public (add-reviewer (reviewer principal)) (response bool uint))
```

Grants the reviewer role to a principal. The principal must not already have a reviewer entry. Stores the block height at which the role was granted.

| Parameter  | Type      | Description                              |
|------------|-----------|------------------------------------------|
| `reviewer` | principal | Address to be granted the reviewer role  |

Returns `(ok true)` on success, or `ERR-NOT-OWNER` / `ERR-ALREADY-EXISTS`.

---

#### `remove-reviewer`

```clarity
(define-public (remove-reviewer (reviewer principal)) (response bool uint))
```

Soft-deletes a reviewer by setting their `active` flag to `false`. The entry is retained for audit purposes.

| Parameter  | Type      | Description                              |
|------------|-----------|------------------------------------------|
| `reviewer` | principal | Address whose reviewer role is revoked   |

Returns `(ok true)` on success, or `ERR-NOT-OWNER` / `ERR-NOT-FOUND`.

---

#### `ban-researcher`

```clarity
(define-public (ban-researcher (researcher principal)) (response bool uint))
```

Sets the `banned` flag on a registered researcher's profile, preventing further report submissions.

| Parameter    | Type      | Description                        |
|--------------|-----------|------------------------------------|
| `researcher` | principal | Address of the researcher to ban   |

Returns `(ok true)` on success, or `ERR-NOT-OWNER` / `ERR-NOT-FOUND`.

---

#### `unban-researcher`

```clarity
(define-public (unban-researcher (researcher principal)) (response bool uint))
```

Clears the `banned` flag on a researcher's profile, restoring submission privileges.

| Parameter    | Type      | Description                          |
|--------------|-----------|--------------------------------------|
| `researcher` | principal | Address of the researcher to unban   |

Returns `(ok true)` on success, or `ERR-NOT-OWNER` / `ERR-NOT-FOUND`.

---

#### `set-leaderboard-entry`

```clarity
(define-public (set-leaderboard-entry (rank uint) (researcher principal) (score uint)) (response bool uint))
```

Writes a ranked leaderboard slot. Rankings are expected to be computed off-chain against the `total-score` values stored in researcher profiles, then pushed on-chain via repeated calls to this function. The `snapshot-block` field is set automatically to the current block height.

| Parameter    | Type      | Description                                      |
|--------------|-----------|--------------------------------------------------|
| `rank`       | uint      | 1-based rank position to write                   |
| `researcher` | principal | Address of the researcher at this rank           |
| `score`      | uint      | Score value to record in the leaderboard slot    |

Returns `(ok true)` on success, or `ERR-NOT-OWNER`.

---

### Researcher Functions

---

#### `register-researcher`

```clarity
(define-public (register-researcher) (response bool uint))
```

Self-registers the calling principal as a researcher. Creates a profile with all counters initialized to zero. A principal can only register once.

Takes no parameters. Returns `(ok true)` on success, or `ERR-ALREADY-EXISTS`.

---

#### `submit-report`

```clarity
(define-public (submit-report
    (title                (string-ascii 128))
    (target               (string-ascii 128))
    (severity             uint)
    (description-hash     (buff 32))
    (responsible-disclosure bool))
  (response uint uint))
```

Submits a new vulnerability report. The caller must be a registered, non-banned researcher. The full report document is stored off-chain; only its SHA-256 hash is committed on-chain to create a tamper-evident link.

| Parameter                | Type              | Description                                                                                      |
|--------------------------|-------------------|--------------------------------------------------------------------------------------------------|
| `title`                  | string-ascii 128  | Short human-readable title for the vulnerability                                                 |
| `target`                 | string-ascii 128  | Affected system, contract address, or product name                                               |
| `severity`               | uint              | Claimed severity: 1 = Low, 2 = Medium, 3 = High, 4 = Critical                                   |
| `description-hash`       | buff 32           | SHA-256 hash of the full off-chain report document                                               |
| `responsible-disclosure` | bool              | `true` if the researcher attests to following the coordinated disclosure policy                  |

Returns `(ok report-id)` where `report-id` is the auto-incremented identifier assigned to this submission, or one of `ERR-NOT-FOUND` (not registered) / `ERR-RESEARCHER-BANNED` / `ERR-INVALID-SEVERITY`.

---

### Reviewer Functions

---

#### `flag-early-disclosure`

```clarity
(define-public (flag-early-disclosure (report-id uint)) (response bool uint))
```

Marks a pending report as having been publicly disclosed before the coordinated disclosure window (~30 days / 4 320 blocks) elapsed. This flag causes the `DISCLOSURE-PENALTY` (-100 pts) to be applied when the report is subsequently resolved as accepted. Can be called by the owner or any active reviewer.

| Parameter   | Type | Description                        |
|-------------|------|------------------------------------|
| `report-id` | uint | ID of the pending report to flag   |

Returns `(ok true)` on success, or `ERR-NOT-AUTHORIZED` / `ERR-NOT-FOUND` / `ERR-ALREADY-RESOLVED`.

---

#### `resolve-report`

```clarity
(define-public (resolve-report
    (report-id uint)
    (status    uint)
    (quality   uint))
  (response uint uint))
```

Triages a pending report by setting its final status and quality rating, computing and awarding the score (for accepted reports), and updating the researcher's aggregate profile. A reviewer cannot resolve their own submitted report, and each `(report-id, reviewer)` pair is enforced to be unique.

| Parameter   | Type | Description                                                                   |
|-------------|------|-------------------------------------------------------------------------------|
| `report-id` | uint | ID of the pending report to resolve                                           |
| `status`    | uint | Resolution outcome: 2 = Accepted, 3 = Rejected, 4 = Duplicate                |
| `quality`   | uint | Reviewer's quality assessment: 1 = Poor, 2 = Acceptable, 3 = Good, 4 = Excellent |

Returns `(ok score-awarded)` where `score-awarded` is 0 for non-accepted outcomes, or one of `ERR-NOT-AUTHORIZED` / `ERR-NOT-FOUND` / `ERR-ALREADY-RESOLVED` / `ERR-SELF-REVIEW` / `ERR-ALREADY-REVIEWED` / `ERR-INVALID-STATUS` / `ERR-INVALID-QUALITY`.

---

### Read-Only Functions

---

#### `get-researcher-profile`

```clarity
(define-read-only (get-researcher-profile (researcher principal)) (optional {...}))
```

Returns the full profile tuple for a researcher, including all aggregate statistics, or `none` if not registered.

---

#### `get-researcher-score`

```clarity
(define-read-only (get-researcher-score (researcher principal)) (response uint uint))
```

Returns `(ok total-score)` for a registered researcher, or `ERR-NOT-FOUND`.

---

#### `get-report`

```clarity
(define-read-only (get-report (report-id uint)) (optional {...}))
```

Returns the full report tuple for the given ID, or `none` if the report does not exist.

---

#### `get-report-status`

```clarity
(define-read-only (get-report-status (report-id uint)) (response uint uint))
```

Returns `(ok status-code)` for the given report, or `ERR-NOT-FOUND`.

---

#### `is-active-reviewer`

```clarity
(define-read-only (is-active-reviewer (addr principal)) bool)
```

Returns `true` if the given address holds an active reviewer role, `false` otherwise.

---

#### `get-next-report-id`

```clarity
(define-read-only (get-next-report-id) uint)
```

Returns the next report ID that will be assigned on the following successful `submit-report` call. Useful for clients that need the ID before the transaction confirms.

---

#### `get-leaderboard-entry`

```clarity
(define-read-only (get-leaderboard-entry (rank uint)) (optional {...}))
```

Returns the leaderboard entry at the given 1-based rank position, including the researcher address, score, and the block height at which the snapshot was written. Returns `none` if no entry exists at that rank.

---

#### `preview-score`

```clarity
(define-read-only (preview-score
    (severity             uint)
    (quality              uint)
    (responsible-disclosure bool)
    (disclosed-early      bool))
  (response uint uint))
```

Runs the scoring formula against hypothetical inputs and returns the projected score without modifying any state. Returns `(err u0)` if either `severity` or `quality` is out of the valid range.

| Parameter                | Type | Description                                              |
|--------------------------|------|----------------------------------------------------------|
| `severity`               | uint | 1 = Low, 2 = Medium, 3 = High, 4 = Critical             |
| `quality`                | uint | 1 = Poor, 2 = Acceptable, 3 = Good, 4 = Excellent        |
| `responsible-disclosure` | bool | Whether the responsible-disclosure bonus applies         |
| `disclosed-early`        | bool | Whether the early-disclosure penalty applies             |

---

#### `get-report-score-breakdown`

```clarity
(define-read-only (get-report-score-breakdown (report-id uint))
  (response {
    severity-component:  uint,
    quality-component:   uint,
    base-score:          uint,
    disclosure-bonus:    uint,
    disclosure-penalty:  uint,
    total-awarded:       uint
  } uint))
```

Returns a detailed breakdown of each scoring component for a resolved, accepted report. Returns `(err u0)` if the report is not accepted, or `ERR-NOT-FOUND` if it does not exist.

---

#### `within-disclosure-window`

```clarity
(define-read-only (within-disclosure-window (report-id uint)) (response bool uint))
```

Returns `(ok true)` if the report was submitted fewer than 4 320 blocks ago (approximately 30 days), `(ok false)` otherwise. Returns `ERR-NOT-FOUND` if the report does not exist.

---

#### `compare-scores`

```clarity
(define-read-only (compare-scores
    (researcher-a principal)
    (researcher-b principal))
  (response uint uint))
```

Compares the total scores of two researchers. Returns:

- `(ok u1)` if researcher-a score is greater than researcher-b score
- `(ok u0)` if both scores are equal
- `(ok u2)` if researcher-a score is less than researcher-b score

Unregistered principals are treated as having a score of 0.

---

## Data Structures

### `researchers` map

Key: `{ researcher: principal }`

| Field                | Type | Description                                         |
|----------------------|------|-----------------------------------------------------|
| `total-score`        | uint | Cumulative score across all accepted reports        |
| `reports-submitted`  | uint | Total reports ever submitted                        |
| `reports-accepted`   | uint | Reports resolved with STATUS-ACCEPTED               |
| `reports-rejected`   | uint | Reports resolved with STATUS-REJECTED               |
| `reports-duplicate`  | uint | Reports resolved with STATUS-DUPLICATE              |
| `critical-findings`  | uint | Accepted reports at SEVERITY-CRITICAL               |
| `high-findings`      | uint | Accepted reports at SEVERITY-HIGH                   |
| `medium-findings`    | uint | Accepted reports at SEVERITY-MEDIUM                 |
| `low-findings`       | uint | Accepted reports at SEVERITY-LOW                    |
| `disclosure-bonuses` | uint | Count of responsible-disclosure bonuses earned      |
| `disclosure-penalties`| uint| Count of early-disclosure penalties incurred        |
| `banned`             | bool | Whether the researcher is currently banned          |
| `registered-at`      | uint | Block height at which the profile was created       |

### `reports` map

Key: `{ report-id: uint }`

| Field                   | Type              | Description                                              |
|-------------------------|-------------------|----------------------------------------------------------|
| `researcher`            | principal         | Submitting researcher's address                          |
| `severity`              | uint              | Claimed severity level (1–4)                             |
| `quality`               | uint              | Reviewer-assigned quality tier (0 while pending)         |
| `status`                | uint              | Current status code (1–4)                                |
| `title`                 | string-ascii 128  | Short report title                                       |
| `description-hash`      | buff 32           | SHA-256 hash of the off-chain report document            |
| `target`                | string-ascii 128  | Affected system or product                               |
| `submitted-at`          | uint              | Block height of submission                               |
| `resolved-at`           | uint              | Block height of resolution (0 while pending)             |
| `reviewer`              | optional principal| Address of the reviewer who resolved the report          |
| `score-awarded`         | uint              | Final score awarded (0 for non-accepted reports)         |
| `responsible-disclosure`| bool              | Researcher's disclosure attestation at submission time   |
| `disclosed-early`       | bool              | Whether an early-disclosure flag has been applied        |

### `reviewers` map

Key: `{ reviewer: principal }`

| Field      | Type | Description                                |
|------------|------|--------------------------------------------|
| `active`   | bool | Whether the reviewer role is currently active |
| `added-at` | uint | Block height at which the role was granted |

### `review-log` map

Key: `{ report-id: uint, reviewer: principal }`

| Field         | Type | Description                                    |
|---------------|------|------------------------------------------------|
| `reviewed-at` | uint | Block height at which the review was submitted |

### `leaderboard` map

Key: `{ rank: uint }`

| Field            | Type      | Description                                      |
|------------------|-----------|--------------------------------------------------|
| `researcher`     | principal | Researcher address at this rank position         |
| `score`          | uint      | Score recorded in the snapshot                   |
| `snapshot-block` | uint      | Block height when the owner wrote this entry     |

---

## Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) v2.x or later
- [Node.js](https://nodejs.org/) v18 or later (for Clarinet's test runner)
- [Stacks CLI](https://github.com/stacks-network/stacks-blockchain) (optional, for manual broadcast)
- A funded Stacks wallet (STX) for mainnet or testnet deployment

---

## Installation

### 1. Install Clarinet

Using Homebrew (macOS / Linux):

```bash
brew install clarinet
```

Using the installer script:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
cargo install clarinet
```

Verify the installation:

```bash
clarinet --version
```

### 2. Clone the repository

```bash
git clone https://github.com/your-org/bountymark.git
cd bountymark
```

### 3. Verify the project structure

```
bountymark/
  Clarinet.toml
  contracts/
    bountymark.clar
  tests/
    bountymark_test.ts
  settings/
    Devnet.toml
    Testnet.toml
    Mainnet.toml
```

### 4. Check contract syntax

```bash
clarinet check
```

A successful check prints no errors and confirms all contract dependencies are resolved.

---

## Running Tests

Clarinet uses Deno under the hood for TypeScript-based unit tests.

```bash
clarinet test
```

To run tests with verbose output:

```bash
clarinet test --watch
```

To launch the interactive REPL for manual exploration:

```bash
clarinet console
```

Inside the REPL you can call any public or read-only function directly:

```clarity
(contract-call? .bountymark register-researcher)
(contract-call? .bountymark preview-score u4 u4 true false)
```

---

## Deployment

### Devnet (local)

Start a local Stacks devnet node:

```bash
clarinet integrate
```

This launches a local Bitcoin regtest node, a Stacks node, and the Hiro Platform explorer. The contract is deployed automatically using the configuration in `settings/Devnet.toml`.

### Testnet

1. Export your testnet deployer private key or mnemonic as an environment variable:

   ```bash
   export STACKS_PRIVATE_KEY=<your-testnet-private-key>
   ```

2. Ensure the deployer account has sufficient testnet STX (available from the [Stacks Testnet Faucet](https://explorer.hiro.so/sandbox/faucet?chain=testnet)).

3. Deploy using Clarinet:

   ```bash
   clarinet deploy --testnet
   ```

   Clarinet serializes and broadcasts the deployment transaction, then prints the resulting contract identifier in the form `ST<address>.bountymark`.

4. Confirm deployment by querying the contract on the [Testnet Explorer](https://explorer.hiro.so/?chain=testnet).

### Mainnet

1. Verify the contract thoroughly on testnet before proceeding.

2. Export your mainnet deployer private key:

   ```bash
   export STACKS_PRIVATE_KEY=<your-mainnet-private-key>
   ```

3. Deploy:

   ```bash
   clarinet deploy --mainnet
   ```

4. After deployment, record the contract identifier and update any client applications or integrations that need to reference it.

### Post-Deployment Setup

After the contract is live, perform the following steps in order:

1. **Add at least one reviewer** so reports can be triaged:

   ```clarity
   (contract-call? 'SP<owner>.bountymark add-reviewer 'SP<reviewer-address>)
   ```

2. **Communicate the contract address** to security researchers so they can call `register-researcher` and begin submitting reports.

3. **Establish a leaderboard refresh schedule** — periodically read all researcher profiles, rank them by `total-score` off-chain, and push the results with `set-leaderboard-entry`.

---

## Security Considerations

- **CONTRACT-OWNER is set at deploy time** to the `tx-sender` of the deployment transaction. There is no ownership transfer mechanism; deploy from a key whose long-term custody is assured.
- **Description hashes** anchor reports to off-chain documents. Store the original documents in a content-addressable system (e.g., IPFS) so the SHA-256 hash can always be verified independently.
- **Reviewer collusion** — the contract does not enforce multi-reviewer consensus. Program operators should establish off-chain policies requiring multiple independent reviewers for high-severity reports.
- **Score integrity** — scores are computed deterministically on-chain. However, the severity level is self-reported by the researcher at submission time and is not validated against the off-chain document. Reviewers should cross-check severity claims before accepting a report.
- **Leaderboard trust** — leaderboard entries are written by the owner and are not automatically derived from on-chain data. Consumers should independently verify leaderboard positions against `get-researcher-profile` data.
- **Ban misuse** — the ban function has no time-lock or appeal mechanism. Governance policies around banning should be documented and communicated to researchers.

---

## License

This project is released under the MIT License. See [LICENSE](./LICENSE) for details.