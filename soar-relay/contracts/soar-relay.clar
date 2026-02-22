;; SOAR Relay - Decentralized Identity and Reputation Protocol

;; ============================================================
;; CONSTANTS
;; ============================================================

(define-constant CONTRACT-OWNER tx-sender)

;; Error codes
(define-constant ERR-NOT-AUTHORIZED        (err u100))
(define-constant ERR-ALREADY-REGISTERED   (err u101))
(define-constant ERR-NOT-REGISTERED       (err u102))
(define-constant ERR-INVALID-SCORE        (err u103))
(define-constant ERR-INVALID-ATTESTATION  (err u104))
(define-constant ERR-SELF-ATTEST          (err u105))
(define-constant ERR-INSUFFICIENT-STAKE   (err u106))
(define-constant ERR-ATTESTATION-EXISTS   (err u107))
(define-constant ERR-VALIDATOR-NOT-FOUND  (err u108))

;; Reputation constants
(define-constant MAX-SCORE          u1000)
(define-constant MIN-STAKE          u100)   ;; minimum tokens staked to become validator
(define-constant DECAY-PERIOD       u144)   ;; ~1 day in blocks (144 blocks)
(define-constant DECAY-RATE         u995)   ;; 0.5% decay per period (995/1000)
(define-constant ATTESTATION-REWARD u10)    ;; tokens rewarded per honest attestation

;; Credential type identifiers
(define-constant CRED-SOCIAL     u1)
(define-constant CRED-BIOMETRIC  u2)
(define-constant CRED-PROFESSIONAL u3)

;; ============================================================
;; DATA MAPS AND VARS
;; ============================================================

;; Token fungible for staking and rewards
(define-fungible-token soar-token)

;; Total number of registered identities
(define-data-var total-identities uint u0)

;; Identity registry
;; Maps principal -> identity metadata
(define-map identities
  principal
  {
    registered-at:    uint,   ;; block height of registration
    reputation-score: uint,   ;; aggregate score 0-1000
    last-decay-block: uint,   ;; last block where decay was applied
    is-active:        bool,
    credential-flags: uint    ;; bitmask: bit0=social, bit1=biometric, bit2=professional
  }
)

;; Attestations: (attester, subject) -> attestation details
(define-map attestations
  { attester: principal, subject: principal }
  {
    score:       uint,   ;; score assigned by attester (0-100)
    cred-type:   uint,   ;; credential type being attested
    block-height: uint,  ;; block when attestation was made
    is-valid:    bool
  }
)

;; Validators: principals who have staked tokens to provide attestations
(define-map validators
  principal
  {
    staked-amount:        uint,
    total-attestations:   uint,
    honest-attestations:  uint,
    registered-at:        uint
  }
)

;; Privacy policies: subject -> disclosure settings
(define-map privacy-policies
  principal
  {
    public-score:       bool,   ;; whether score is publicly visible
    public-credentials: bool,   ;; whether credential types are visible
    allow-attestations: bool    ;; whether new attestations are accepted
  }
)

;; ============================================================
;; READ-ONLY FUNCTIONS
;; ============================================================

;; Get identity information for a principal
(define-read-only (get-identity (user principal))
  (map-get? identities user)
)

;; Get reputation score if allowed by privacy policy
(define-read-only (get-reputation-score (user principal))
  (let (
    (identity (unwrap! (map-get? identities user) (err u0)))
    (policy   (default-to
                { public-score: true, public-credentials: true, allow-attestations: true }
                (map-get? privacy-policies user)))
  )
    (if (get public-score policy)
      (ok (get reputation-score identity))
      (err u0)
    )
  )
)

;; Get attestation between two principals
(define-read-only (get-attestation (attester principal) (subject principal))
  (map-get? attestations { attester: attester, subject: subject })
)

;; Get validator info
(define-read-only (get-validator (validator principal))
  (map-get? validators validator)
)

;; Get privacy policy for a user
(define-read-only (get-privacy-policy (user principal))
  (default-to
    { public-score: true, public-credentials: true, allow-attestations: true }
    (map-get? privacy-policies user)
  )
)

;; Check if a principal is a registered validator
(define-read-only (is-validator (user principal))
  (is-some (map-get? validators user))
)

;; Get total number of registered identities
(define-read-only (get-total-identities)
  (var-get total-identities)
)

;; Calculate decayed score based on blocks elapsed
(define-read-only (calculate-decayed-score (score uint) (last-decay-block uint))
  (let (
    (blocks-elapsed (- block-height last-decay-block))
    (periods        (/ blocks-elapsed DECAY-PERIOD))
  )
    ;; Simple linear approximation: reduce by 0.5% per period
    ;; For full exponential decay, an off-chain indexer is recommended
    (if (> periods u0)
      (let ((reduction (/ (* score (* periods u5)) u1000)))
        (if (> score reduction) (- score reduction) u0)
      )
      score
    )
  )
)

;; ============================================================
;; PUBLIC FUNCTIONS
;; ============================================================

;; Register a new identity
(define-public (register-identity)
  (let ((caller tx-sender))
    (asserts! (is-none (map-get? identities caller)) ERR-ALREADY-REGISTERED)
    (map-set identities caller
      {
        registered-at:    block-height,
        reputation-score: u0,
        last-decay-block: block-height,
        is-active:        true,
        credential-flags: u0
      }
    )
    (map-set privacy-policies caller
      {
        public-score:       true,
        public-credentials: true,
        allow-attestations: true
      }
    )
    (var-set total-identities (+ (var-get total-identities) u1))
    (ok true)
  )
)

;; Update privacy policy for caller
(define-public (set-privacy-policy
    (public-score       bool)
    (public-credentials bool)
    (allow-attestations bool))
  (let ((caller tx-sender))
    (asserts! (is-some (map-get? identities caller)) ERR-NOT-REGISTERED)
    (map-set privacy-policies caller
      {
        public-score:       public-score,
        public-credentials: public-credentials,
        allow-attestations: allow-attestations
      }
    )
    (ok true)
  )
)

;; Stake tokens to become a validator
(define-public (register-validator (stake-amount uint))
  (let ((caller tx-sender))
    (asserts! (is-some (map-get? identities caller)) ERR-NOT-REGISTERED)
    (asserts! (>= stake-amount MIN-STAKE) ERR-INSUFFICIENT-STAKE)
    (asserts! (is-none (map-get? validators caller)) ERR-ALREADY-REGISTERED)
    (try! (ft-transfer? soar-token stake-amount caller (as-contract tx-sender)))
    (map-set validators caller
      {
        staked-amount:       stake-amount,
        total-attestations:  u0,
        honest-attestations: u0,
        registered-at:       block-height
      }
    )
    (ok true)
  )
)

;; Withdraw stake and deregister as validator
(define-public (deregister-validator)
  (let (
    (caller    tx-sender)
    (validator (unwrap! (map-get? validators caller) ERR-VALIDATOR-NOT-FOUND))
    (stake     (get staked-amount validator))
  )
    (map-delete validators caller)
    (as-contract (ft-transfer? soar-token stake tx-sender caller))
  )
)

;; Submit an attestation for a subject (only validators)
(define-public (submit-attestation
    (subject   principal)
    (score     uint)
    (cred-type uint))
  (let (
    (caller    tx-sender)
    (validator (unwrap! (map-get? validators caller) ERR-VALIDATOR-NOT-FOUND))
    (subject-identity (unwrap! (map-get? identities subject) ERR-NOT-REGISTERED))
    (subject-policy   (get-privacy-policy subject))
  )
    ;; Validations
    (asserts! (not (is-eq caller subject))     ERR-SELF-ATTEST)
    (asserts! (<= score u100)                  ERR-INVALID-SCORE)
    (asserts! (get allow-attestations subject-policy) ERR-NOT-AUTHORIZED)
    (asserts! (is-none (map-get? attestations { attester: caller, subject: subject }))
              ERR-ATTESTATION-EXISTS)

    ;; Record attestation
    (map-set attestations
      { attester: caller, subject: subject }
      {
        score:        score,
        cred-type:    cred-type,
        block-height: block-height,
        is-valid:     true
      }
    )

    ;; Update validator stats
    (map-set validators caller
      (merge validator {
        total-attestations: (+ (get total-attestations validator) u1)
      })
    )

    ;; Update subject reputation score (weighted average with new attestation)
    (let (
      (current-score  (get reputation-score subject-identity))
      (decayed-score  (calculate-decayed-score current-score (get last-decay-block subject-identity)))
      ;; New score = 90% existing + 10% new attestation scaled to 1000
      (new-score      (/ (+ (* decayed-score u9) (* score u10)) u10))
      (capped-score   (if (> new-score MAX-SCORE) MAX-SCORE new-score))
    )
      (map-set identities subject
        (merge subject-identity {
          reputation-score: capped-score,
          last-decay-block: block-height
        })
      )
    )

    ;; Reward validator with tokens (minted as reputation mining reward)
    (ft-mint? soar-token ATTESTATION-REWARD caller)
  )
)

;; Add a verified credential flag to caller's identity
;; In production this would verify a ZK proof; here we record the credential type
(define-public (add-credential (cred-type uint))
  (let (
    (caller   tx-sender)
    (identity (unwrap! (map-get? identities caller) ERR-NOT-REGISTERED))
  )
    (asserts! (or (is-eq cred-type CRED-SOCIAL)
                  (or (is-eq cred-type CRED-BIOMETRIC)
                      (is-eq cred-type CRED-PROFESSIONAL)))
              ERR-INVALID-ATTESTATION)
    (let (
      (flag         (if (is-eq cred-type CRED-SOCIAL) u1
                    (if (is-eq cred-type CRED-BIOMETRIC) u2 u4)))
      (current-flags (get credential-flags identity))
      (new-flags     (bit-or current-flags flag))
    )
      (map-set identities caller
        (merge identity { credential-flags: new-flags })
      )
      (ok true)
    )
  )
)

;; Apply reputation decay manually (can be called by anyone for any user)
;; This settles the decayed score into storage
(define-public (apply-decay (user principal))
  (let (
    (identity (unwrap! (map-get? identities user) ERR-NOT-REGISTERED))
    (decayed  (calculate-decayed-score
                (get reputation-score identity)
                (get last-decay-block identity)))
  )
    (map-set identities user
      (merge identity {
        reputation-score: decayed,
        last-decay-block: block-height
      })
    )
    (ok decayed)
  )
)

;; Mint initial tokens (owner only) - for bootstrapping the network
(define-public (mint-tokens (recipient principal) (amount uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (ft-mint? soar-token amount recipient)
  )
)

;; ============================================================
;; CONTRACT INITIALIZATION
;; ============================================================

;; Mint initial supply to contract owner for bootstrapping
(begin
  (ft-mint? soar-token u1000000 CONTRACT-OWNER)
)
