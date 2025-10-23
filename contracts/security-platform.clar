(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-invalid-status (err u103))

(define-map visitors
  { visitor-id: uint }
  {
    name: (string-ascii 100),
    purpose: (string-ascii 200),
    check-in-time: uint,
    check-out-time: (optional uint),
    status: (string-ascii 20)
  }
)

(define-map threats
  { threat-id: uint }
  {
    threat-type: (string-ascii 50),
    severity: (string-ascii 20),
    description: (string-ascii 500),
    reported-by: principal,
    reported-at: uint,
    status: (string-ascii 20)
  }
)

(define-map staff-training
  { staff-id: principal }
  {
    training-type: (string-ascii 100),
    completion-date: uint,
    expiry-date: uint,
    certified: bool
  }
)

(define-data-var visitor-nonce uint u0)
(define-data-var threat-nonce uint u0)

(define-public (register-visitor (name (string-ascii 100)) (purpose (string-ascii 200)))
  (let
    (
      (visitor-id (+ (var-get visitor-nonce) u1))
      (current-height stacks-block-height)
    )
    (map-set visitors
      { visitor-id: visitor-id }
      {
        name: name,
        purpose: purpose,
        check-in-time: current-height,
        check-out-time: none,
        status: "checked-in"
      }
    )
    (var-set visitor-nonce visitor-id)
    (ok visitor-id)
  )
)

(define-public (check-out-visitor (visitor-id uint))
  (let
    (
      (visitor-data (unwrap! (map-get? visitors { visitor-id: visitor-id }) err-not-found))
      (current-height stacks-block-height)
    )
    (map-set visitors
      { visitor-id: visitor-id }
      (merge visitor-data { check-out-time: (some current-height), status: "checked-out" })
    )
    (ok true)
  )
)

(define-public (report-threat (threat-type (string-ascii 50)) (severity (string-ascii 20)) (description (string-ascii 500)))
  (let
    (
      (threat-id (+ (var-get threat-nonce) u1))
      (current-height stacks-block-height)
    )
    (map-set threats
      { threat-id: threat-id }
      {
        threat-type: threat-type,
        severity: severity,
        description: description,
        reported-by: tx-sender,
        reported-at: current-height,
        status: "open"
      }
    )
    (var-set threat-nonce threat-id)
    (ok threat-id)
  )
)

(define-public (update-threat-status (threat-id uint) (new-status (string-ascii 20)))
  (let
    (
      (threat-data (unwrap! (map-get? threats { threat-id: threat-id }) err-not-found))
    )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (map-set threats
      { threat-id: threat-id }
      (merge threat-data { status: new-status })
    )
    (ok true)
  )
)

(define-public (record-staff-training (staff-id principal) (training-type (string-ascii 100)) (expiry-date uint))
  (let
    (
      (current-height stacks-block-height)
    )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (map-set staff-training
      { staff-id: staff-id }
      {
        training-type: training-type,
        completion-date: current-height,
        expiry-date: expiry-date,
        certified: true
      }
    )
    (ok true)
  )
)

(define-read-only (get-visitor (visitor-id uint))
  (map-get? visitors { visitor-id: visitor-id })
)

(define-read-only (get-threat (threat-id uint))
  (map-get? threats { threat-id: threat-id })
)

(define-read-only (get-staff-training (staff-id principal))
  (map-get? staff-training { staff-id: staff-id })
)

(define-read-only (get-visitor-count)
  (ok (var-get visitor-nonce))
)

(define-read-only (get-threat-count)
  (ok (var-get threat-nonce))
)

