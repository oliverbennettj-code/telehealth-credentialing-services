
(define-constant ERR-UNAUTHORIZED (err u100))
(define-constant ERR-INVALID-STATE (err u101))
(define-constant ERR-PROVIDER-EXISTS (err u102))
(define-constant ERR-PROVIDER-NOT-FOUND (err u103))
(define-constant ERR-INVALID-LICENSE (err u104))

(define-data-var admin principal tx-sender)
(define-data-var credential-nonce uint u0)

(define-map providers
  { provider: principal }
  {
    name: (string-ascii 256),
    license-number: (string-ascii 128),
    state: (string-ascii 2),
    specialty: (string-ascii 128),
    verification-status: (string-ascii 32),
    enrollment-date: uint,
    privilege-level: uint
  }
)

(define-map state-licenses
  { provider: principal, state-code: (string-ascii 2) }
  {
    license-number: (string-ascii 128),
    status: (string-ascii 32),
    expiration: uint
  }
)

(define-map compliance-records
  { provider: principal }
  {
    last-audit: uint,
    violations: uint,
    approved: bool
  }
)

(define-read-only (is-admin (caller principal))
  (is-eq caller (var-get admin))
)

(define-public (register-provider 
  (provider principal)
  (name (string-ascii 256))
  (license-number (string-ascii 128))
  (state (string-ascii 2))
  (specialty (string-ascii 128)))
  (begin
    (asserts! (is-admin tx-sender) ERR-UNAUTHORIZED)
    (asserts! (is-none (map-get? providers { provider: provider })) ERR-PROVIDER-EXISTS)
    (map-set providers
      { provider: provider }
      {
        name: name,
        license-number: license-number,
        state: state,
        specialty: specialty,
        verification-status: "pending",
        enrollment-date: u0,
        privilege-level: u1
      }
    )
    (map-set compliance-records
      { provider: provider }
      {
        last-audit: u0,
        violations: u0,
        approved: false
      }
    )
    (ok true)
  )
)

(define-public (verify-provider (provider principal) (status (string-ascii 32)))
  (begin
    (asserts! (is-admin tx-sender) ERR-UNAUTHORIZED)
    (asserts! (is-some (map-get? providers { provider: provider })) ERR-PROVIDER-NOT-FOUND)
    (let ((provider-data (unwrap! (map-get? providers { provider: provider }) ERR-PROVIDER-NOT-FOUND)))
      (map-set providers
        { provider: provider }
        (merge provider-data { verification-status: status })
      )
      (if (is-eq status "verified")
        (map-set compliance-records
          { provider: provider }
          (merge
            (unwrap! (map-get? compliance-records { provider: provider }) ERR-PROVIDER-NOT-FOUND)
            { approved: true }
          )
        )
        true
      )
      (ok true)
    )
  )
)

(define-public (add-state-license 
  (provider principal)
  (state-code (string-ascii 2))
  (license-number (string-ascii 128))
  (expiration uint))
  (begin
    (asserts! (is-admin tx-sender) ERR-UNAUTHORIZED)
    (asserts! (is-some (map-get? providers { provider: provider })) ERR-PROVIDER-NOT-FOUND)
    (map-set state-licenses
      { provider: provider, state-code: state-code }
      {
        license-number: license-number,
        status: "active",
        expiration: expiration
      }
    )
    (ok true)
  )
)

(define-public (update-privilege-level (provider principal) (level uint))
  (begin
    (asserts! (is-admin tx-sender) ERR-UNAUTHORIZED)
    (asserts! (is-some (map-get? providers { provider: provider })) ERR-PROVIDER-NOT-FOUND)
    (asserts! (and (>= level u1) (<= level u5)) ERR-INVALID-STATE)
    (let ((provider-data (unwrap! (map-get? providers { provider: provider }) ERR-PROVIDER-NOT-FOUND)))
      (map-set providers
        { provider: provider }
        (merge provider-data { privilege-level: level })
      )
      (ok true)
    )
  )
)

(define-read-only (get-provider-info (provider principal))
  (map-get? providers { provider: provider })
)

(define-read-only (get-state-license 
  (provider principal)
  (state-code (string-ascii 2)))
  (map-get? state-licenses { provider: provider, state-code: state-code })
)

(define-read-only (get-compliance-record (provider principal))
  (map-get? compliance-records { provider: provider })
)

(define-read-only (is-provider-verified (provider principal))
  (match (map-get? providers { provider: provider })
    provider-data (is-eq (get verification-status provider-data) "verified")
    false
  )
)

(define-public (record-compliance-audit (provider principal) (violations uint))
  (begin
    (asserts! (is-admin tx-sender) ERR-UNAUTHORIZED)
    (asserts! (is-some (map-get? compliance-records { provider: provider })) ERR-PROVIDER-NOT-FOUND)
    (let ((compliance (unwrap! (map-get? compliance-records { provider: provider }) ERR-PROVIDER-NOT-FOUND)))
      (map-set compliance-records
        { provider: provider }
        {
          last-audit: u0,
          violations: violations,
          approved: (is-eq violations u0)
        }
      )
      (ok true)
    )
  )
)

