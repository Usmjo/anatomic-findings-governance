;; anatomic-findings-governance-protocol

(define-constant admin-address tx-sender)

(define-data-var record-sequence-id uint u0)

(define-map data-vault-storage
  { record-id: uint }
  {
    reference-key: (string-ascii 64),
    owner-address: principal,
    data-size: uint,
    created-at-block: uint,
    description-text: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

(define-map permission-ledger
  { record-id: uint, viewer-address: principal }
  { authorized: bool }
)

(define-constant err-deployer-only (err u400))
(define-constant err-record-not-found (err u401))
(define-constant err-record-already-exists (err u402))
(define-constant err-invalid-parameters (err u403))
(define-constant err-limit-exceeded (err u404))
(define-constant err-unauthorized-caller (err u405))
(define-constant err-credential-mismatch (err u406))
(define-constant err-label-structure-invalid (err u407))
(define-constant err-insufficient-clearance (err u408))


;; Private helper validates complete tag collection structure
(define-private (validate-tag-list (tag-array (list 10 (string-ascii 32))))
  (and
    (> (len tag-array) u0)
    (<= (len tag-array) u10)
    (is-eq (len (filter validate-tag-string tag-array)) (len tag-array))
  )
)


;; Private helper scans records for integrity anomalies
(define-private (scan-record-integrity 
  (record-id uint) 
  (scan-state { checked: uint, anomalies: uint, max-size: uint, end-id: uint })
)
  (if (> record-id (get end-id scan-state))
    scan-state
    (let
      (
        (record-info (map-get? data-vault-storage { record-id: record-id }))
      )
      (match record-info
        found-record
        (let
          (
            (size-value (get data-size found-record))
            (creation-time (get created-at-block found-record))
            (is-anomaly (or 
              (> size-value (get max-size scan-state))
              (< creation-time (- block-height u1000))
              (< (len (get reference-key found-record)) u5)
            ))
          )
          { 
            checked: (+ (get checked scan-state) u1),
            anomalies: (if is-anomaly 
              (+ (get anomalies scan-state) u1)
              (get anomalies scan-state)),
            max-size: (get max-size scan-state),
            end-id: (get end-id scan-state)
          }
        )
        { 
          checked: (+ (get checked scan-state) u1),
          anomalies: (+ (get anomalies scan-state) u1),
          max-size: (get max-size scan-state),
          end-id: (get end-id scan-state)
        }
      )
    )
  )
)

;; Private helper checks record existence in storage
(define-private (does-record-exist (record-id uint))
  (is-some (map-get? data-vault-storage { record-id: record-id }))
)

;; Private helper validates individual tag format
(define-private (validate-tag-string (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)


;; Private helper retrieves data size for given record
(define-private (fetch-data-size (record-id uint))
  (default-to u0
    (get data-size
      (map-get? data-vault-storage { record-id: record-id })
    )
  )
)

;; Private helper validates ownership match
(define-private (verify-ownership (record-id uint) (owner-address principal))
  (match (map-get? data-vault-storage { record-id: record-id })
    vault-data (is-eq (get owner-address vault-data) owner-address)
    false
  )
)


;; Public function grants temporal access with clearance levels
;; Implements hierarchical permission system with risk scoring
;; Validates duration, clearance, and size thresholds
;; Returns comprehensive authorization metadata
(define-public (assign-temporary-access 
  (record-id uint)
  (recipient-address principal)
  (duration-blocks uint)
  (clearance-level uint)
)
  (let
    (
      (record-data (unwrap! (map-get? data-vault-storage { record-id: record-id }) err-record-not-found))
      (record-owner (get owner-address record-data))
      (expiry-block (+ block-height duration-blocks))
    )
    (asserts! (does-record-exist record-id) err-record-not-found)
    (asserts! (or 
      (is-eq tx-sender record-owner) 
      (is-eq tx-sender admin-address)
    ) err-unauthorized-caller)

    (asserts! (> duration-blocks u0) err-invalid-parameters)
    (asserts! (<= duration-blocks u1440) err-invalid-parameters)
    (asserts! (and (>= clearance-level u1) (<= clearance-level u3)) err-insufficient-clearance)

    (asserts! (not (is-eq recipient-address tx-sender)) err-credential-mismatch)

    (let
      (
        (can-view (>= clearance-level u1))
        (can-modify (>= clearance-level u2))
        (can-admin (>= clearance-level u3))
      )

      (if can-admin
        (asserts! (is-eq tx-sender admin-address) err-deployer-only)
        true
      )

      (map-set permission-ledger
        { record-id: record-id, viewer-address: recipient-address }
        { authorized: can-view }
      )

      (let
        (
          (access-metadata {
            grantor-address: tx-sender,
            granted-at-block: block-height,
            expires-at-block: expiry-block,
            level: clearance-level,
            record-size: (get data-size record-data)
          })
        )

        (let
          (
            (size-threshold (if (is-eq clearance-level u3) 
              u1000000000
              (if (is-eq clearance-level u2)
                u100000
                u10000
              )
            ))
            (current-size (get data-size record-data))
          )

          (asserts! (<= current-size size-threshold) err-limit-exceeded)

          (asserts! (> expiry-block block-height) err-invalid-parameters)

          (let
            (
              (risk-score (+ 
                (* clearance-level u10)
                (if (> duration-blocks u720) u50 u0)
                (if (> current-size u50000) u30 u0)
              ))
            )

            (asserts! (< risk-score u150) err-insufficient-clearance)

            (ok { 
              authorization-confirmed: true,
              beneficiary-address: recipient-address,
              tier-level: clearance-level,
              duration-blocks: duration-blocks,
              termination-block: expiry-block,
              hazard-score: risk-score,
              grant-block: block-height,
              grantor-address: tx-sender
            })
          )
        )
      )
    )
  )
)


;; Public function creates new vault record with metadata
;; Validates all parameters and initializes owner permissions
;; Returns new record identifier on success
(define-public (create-new-record 
  (reference-key (string-ascii 64))
  (data-size uint)
  (description-text (string-ascii 128))
  (tag-collection (list 10 (string-ascii 32)))
)
  (let
    (
      (next-id (+ (var-get record-sequence-id) u1))
    )
    (asserts! (> (len reference-key) u0) err-invalid-parameters)
    (asserts! (< (len reference-key) u65) err-invalid-parameters)
    (asserts! (> data-size u0) err-limit-exceeded)
    (asserts! (< data-size u1000000000) err-limit-exceeded)
    (asserts! (> (len description-text) u0) err-invalid-parameters)
    (asserts! (< (len description-text) u129) err-invalid-parameters)
    (asserts! (validate-tag-list tag-collection) err-label-structure-invalid)

    (map-insert data-vault-storage
      { record-id: next-id }
      {
        reference-key: reference-key,
        owner-address: tx-sender,
        data-size: data-size,
        created-at-block: block-height,
        description-text: description-text,
        tag-collection: tag-collection
      }
    )

    (map-insert permission-ledger
      { record-id: next-id, viewer-address: tx-sender }
      { authorized: true }
    )

    (var-set record-sequence-id next-id)
    (ok next-id)
  )
)

;; Public function updates existing record metadata
;; Requires caller to be record owner
;; Validates all new parameters before updating
(define-public (modify-record-data 
  (record-id uint)
  (new-reference-key (string-ascii 64))
  (new-data-size uint)
  (new-description-text (string-ascii 128))
  (new-tag-collection (list 10 (string-ascii 32)))
)
  (let
    (
      (current-record (unwrap! (map-get? data-vault-storage { record-id: record-id }) err-record-not-found))
    )
    (asserts! (does-record-exist record-id) err-record-not-found)
    (asserts! (is-eq (get owner-address current-record) tx-sender) err-unauthorized-caller)
    (asserts! (> (len new-reference-key) u0) err-invalid-parameters)
    (asserts! (< (len new-reference-key) u65) err-invalid-parameters)
    (asserts! (> new-data-size u0) err-limit-exceeded)
    (asserts! (< new-data-size u1000000000) err-limit-exceeded)
    (asserts! (> (len new-description-text) u0) err-invalid-parameters)
    (asserts! (< (len new-description-text) u129) err-invalid-parameters)
    (asserts! (validate-tag-list new-tag-collection) err-label-structure-invalid)

    (map-set data-vault-storage
      { record-id: record-id }
      (merge current-record { 
        reference-key: new-reference-key, 
        data-size: new-data-size, 
        description-text: new-description-text, 
        tag-collection: new-tag-collection 
      })
    )
    (ok true)
  )
)

;; Public function transfers record ownership
;; Current owner can delegate to new principal
;; Updates ownership mapping atomically
(define-public (delegate-ownership (record-id uint) (new-owner principal))
  (let
    (
      (current-record (unwrap! (map-get? data-vault-storage { record-id: record-id }) err-record-not-found))
    )
    (asserts! (does-record-exist record-id) err-record-not-found)
    (asserts! (is-eq (get owner-address current-record) tx-sender) err-unauthorized-caller)

    (map-set data-vault-storage
      { record-id: record-id }
      (merge current-record { owner-address: new-owner })
    )
    (ok true)
  )
)

;; Public function performs integrity validation check
;; Compares verification token against computed hash
;; Updates permission status on successful validation
(define-public (perform-integrity-check 
  (record-id uint)
  (verification-token uint)
  (expected-size-range uint)
)
  (let
    (
      (record-data (unwrap! (map-get? data-vault-storage { record-id: record-id }) err-record-not-found))
      (current-size (get data-size record-data))
      (record-owner (get owner-address record-data))
      (creation-block (get created-at-block record-data))
      (computed-hash (+ record-id current-size block-height))
    )
    (asserts! (does-record-exist record-id) err-record-not-found)
    (asserts! (is-eq record-owner tx-sender) err-unauthorized-caller)

    (asserts! (> verification-token u0) err-invalid-parameters)
    (asserts! (< verification-token u999999) err-invalid-parameters)
    (asserts! (> expected-size-range u0) err-limit-exceeded)

    (asserts! 
      (and 
        (>= current-size (- expected-size-range u1000))
        (<= current-size (+ expected-size-range u1000))
      ) 
      err-limit-exceeded
    )

    (asserts! (> block-height creation-block) err-invalid-parameters)

    (asserts! 
      (is-eq 
        (mod verification-token u1000) 
        (mod computed-hash u1000)
      ) 
      err-credential-mismatch
    )

    (map-set permission-ledger
      { record-id: record-id, viewer-address: tx-sender }
      { authorized: true }
    )

    (ok { 
      validation-successful: true, 
      checksum-value: computed-hash, 
      validation-block: block-height 
    })
  )
)

