;; Registry-Authorization-Core
;; Manages digital asset registration and authorization controls

;; Response codes for operation outcomes
(define-constant STATUS_RECORD_NOT_FOUND (err u301))
(define-constant STATUS_RECORD_DUPLICATE (err u302))
(define-constant STATUS_LABEL_MALFORMED (err u303))
(define-constant STATUS_METRIC_OUT_OF_RANGE (err u304))
(define-constant STATUS_UNAUTHORIZED_CALLER (err u305))
(define-constant STATUS_COORDINATES_INVALID (err u306))
(define-constant STATUS_PROCESS_HALTED (err u307))
(define-constant STATUS_PERMISSION_VOID (err u308))
(define-constant STATUS_VALIDATION_ERROR (err u309))
(define-constant STATUS_PRINCIPAL_REJECTED (err u310))
(define-constant STATUS_MONITOR_REGISTERED (err u311))
(define-constant STATUS_MONITOR_UNREGISTERED (err u312))

;; Primary authority principal
(define-constant PROTOCOL_AUTHORITY tx-sender)

;; Auto-incrementing record identifier
(define-data-var registry-sequence uint u0)

;; Permission authorization mapping
(define-map authorization-registry
  { record-id: uint, requesting-principal: principal }
  { 
    authorization-status: bool,
    issuing-principal: principal,
    issued-at-height: uint
  }
)

;; Monitoring relationship mapping
(define-map monitoring-registry
  { monitoring-principal: principal, monitored-record: uint }
  {
    monitor-established: uint,
    monitor-last-ping: uint
  }
)

;; Core record storage mapping
(define-map record-storage
  { record-id: uint }
  {
    record-label: (string-ascii 64),
    controlling-principal: principal,
    magnitude-metric: uint,
    established-at-height: uint,
    spatial-coordinate: (string-ascii 32),
    record-description: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)

;; Transfers control to different principal
(define-public (transfer-control-rights (identifier uint) (successor-principal principal))
  (let
    (
      (record-data (unwrap! (map-get? record-storage { record-id: identifier }) STATUS_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists-check identifier) STATUS_RECORD_NOT_FOUND)
    (asserts! (confirm-controller identifier tx-sender) STATUS_UNAUTHORIZED_CALLER)
    (asserts! (not (is-eq successor-principal tx-sender)) STATUS_VALIDATION_ERROR)
    (asserts! (validate-principal-format successor-principal) STATUS_PRINCIPAL_REJECTED)

    (map-set record-storage
      { record-id: identifier }
      (merge record-data { controlling-principal: successor-principal })
    )
    (map-set authorization-registry
      { record-id: identifier, requesting-principal: successor-principal }
      {
        authorization-status: true,
        issuing-principal: tx-sender,
        issued-at-height: block-height
      }
    )
    (ok true)
  )
)

;; Grants authorization to third party
(define-public (grant-authorization-rights (identifier uint) (recipient-principal principal))
  (let
    (
      (record-data (unwrap! (map-get? record-storage { record-id: identifier }) STATUS_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists-check identifier) STATUS_RECORD_NOT_FOUND)
    (asserts! (confirm-controller identifier tx-sender) STATUS_UNAUTHORIZED_CALLER)
    (asserts! (not (is-eq recipient-principal tx-sender)) STATUS_VALIDATION_ERROR)

    (map-set authorization-registry
      { record-id: identifier, requesting-principal: recipient-principal }
      { 
        authorization-status: true,
        issuing-principal: tx-sender,
        issued-at-height: block-height
      }
    )
    (ok true)
  )
)

;; Revokes previously granted authorization
(define-public (revoke-authorization-rights (identifier uint) (target-principal principal))
  (let
    (
      (record-data (unwrap! (map-get? record-storage { record-id: identifier }) STATUS_RECORD_NOT_FOUND))
      (auth-data (unwrap! (map-get? authorization-registry { record-id: identifier, requesting-principal: target-principal }) STATUS_UNAUTHORIZED_CALLER))
    )
    (asserts! (record-exists-check identifier) STATUS_RECORD_NOT_FOUND)
    (asserts! (confirm-controller identifier tx-sender) STATUS_UNAUTHORIZED_CALLER)
    (asserts! (not (is-eq target-principal tx-sender)) STATUS_VALIDATION_ERROR)

    (map-delete authorization-registry { record-id: identifier, requesting-principal: target-principal })
    (if (check-monitoring-exists identifier target-principal)
      (map-delete monitoring-registry { monitoring-principal: target-principal, monitored-record: identifier })
      true
    )
    (ok true)
  )
)

;; Establishes monitoring relationship
(define-public (establish-monitoring-link (identifier uint))
  (let
    (
      (record-data (unwrap! (map-get? record-storage { record-id: identifier }) STATUS_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists-check identifier) STATUS_RECORD_NOT_FOUND)
    (asserts! (verify-authorization-status identifier tx-sender) STATUS_PERMISSION_VOID)
    (asserts! (not (check-monitoring-exists identifier tx-sender)) STATUS_MONITOR_REGISTERED)

    (map-insert monitoring-registry
      { monitoring-principal: tx-sender, monitored-record: identifier }
      {
        monitor-established: block-height,
        monitor-last-ping: block-height
      }
    )
    (ok true)
  )
)


;; Validates individual classification label format
(define-private (validate-single-label (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Validates complete classification label set
(define-private (validate-label-set (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter validate-single-label labels)) (len labels))
  )
)

;; Checks if record exists in storage
(define-private (record-exists-check (identifier uint))
  (is-some (map-get? record-storage { record-id: identifier }))
)

;; Confirms principal controls specified record
(define-private (confirm-controller (identifier uint) (principal-address principal))
  (match (map-get? record-storage { record-id: identifier })
    record-data (is-eq (get controlling-principal record-data) principal-address)
    false
  )
)

;; Validates principal address format
(define-private (validate-principal-format (principal-address principal))
  (not (is-eq principal-address 'ST000000000000000000002AMW42H))
)

;; Verifies authorization grant status
(define-private (verify-authorization-status (identifier uint) (principal-address principal))
  (match (map-get? authorization-registry { record-id: identifier, requesting-principal: principal-address })
    auth-data (get authorization-status auth-data)
    false
  )
)

;; Checks monitoring relationship existence
(define-private (check-monitoring-exists (identifier uint) (principal-address principal))
  (is-some (map-get? monitoring-registry { monitoring-principal: principal-address, monitored-record: identifier }))
)

;; Public query for authorization status
(define-read-only (query-authorization-status (identifier uint) (principal-address principal))
  (ok (verify-authorization-status identifier principal-address))
)

;; Establishes new record in registry
(define-public (establish-registry-record (label (string-ascii 64)) (magnitude uint) (coordinates (string-ascii 32)) 
                                  (description (string-ascii 128)) (labels (list 10 (string-ascii 32))))
  (let
    (
      (next-identifier (+ (var-get registry-sequence) u1))
    )
    (asserts! (> (len label) u0) STATUS_LABEL_MALFORMED)
    (asserts! (< (len label) u65) STATUS_LABEL_MALFORMED)
    (asserts! (> magnitude u0) STATUS_METRIC_OUT_OF_RANGE)
    (asserts! (< magnitude u1000000000) STATUS_METRIC_OUT_OF_RANGE)
    (asserts! (> (len coordinates) u0) STATUS_COORDINATES_INVALID)
    (asserts! (< (len coordinates) u33) STATUS_COORDINATES_INVALID)
    (asserts! (> (len description) u0) STATUS_LABEL_MALFORMED)
    (asserts! (< (len description) u129) STATUS_LABEL_MALFORMED)
    (asserts! (validate-label-set labels) STATUS_LABEL_MALFORMED)

    (map-insert record-storage
      { record-id: next-identifier }
      {
        record-label: label,
        controlling-principal: tx-sender,
        magnitude-metric: magnitude,
        established-at-height: block-height,
        spatial-coordinate: coordinates,
        record-description: description,
        classification-labels: labels
      }
    )
    (map-insert authorization-registry
      { record-id: next-identifier, requesting-principal: tx-sender }
      { 
        authorization-status: true,
        issuing-principal: tx-sender,
        issued-at-height: block-height
      }
    )
    (var-set registry-sequence next-identifier)
    (ok next-identifier)
  )
)

;; Updates existing record metadata
(define-public (update-record-metadata (identifier uint) (new-label (string-ascii 64)) (new-magnitude uint) 
                                 (new-coordinates (string-ascii 32)) (new-description (string-ascii 128)) 
                                 (new-labels (list 10 (string-ascii 32))))
  (let
    (
      (record-data (unwrap! (map-get? record-storage { record-id: identifier }) STATUS_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists-check identifier) STATUS_RECORD_NOT_FOUND)
    (asserts! (is-eq (get controlling-principal record-data) tx-sender) STATUS_UNAUTHORIZED_CALLER)
    (asserts! (> (len new-label) u0) STATUS_LABEL_MALFORMED)
    (asserts! (< (len new-label) u65) STATUS_LABEL_MALFORMED)
    (asserts! (> new-magnitude u0) STATUS_METRIC_OUT_OF_RANGE)
    (asserts! (< new-magnitude u1000000000) STATUS_METRIC_OUT_OF_RANGE)
    (asserts! (> (len new-coordinates) u0) STATUS_COORDINATES_INVALID)
    (asserts! (< (len new-coordinates) u33) STATUS_COORDINATES_INVALID)
    (asserts! (> (len new-description) u0) STATUS_LABEL_MALFORMED)
    (asserts! (< (len new-description) u129) STATUS_LABEL_MALFORMED)
    (asserts! (validate-label-set new-labels) STATUS_LABEL_MALFORMED)

    (map-set record-storage
      { record-id: identifier }
      (merge record-data { 
        record-label: new-label, 
        magnitude-metric: new-magnitude, 
        spatial-coordinate: new-coordinates, 
        record-description: new-description, 
        classification-labels: new-labels 
      })
    )
    (ok true)
  )
)

;; Performs comprehensive record validation
(define-public (perform-integrity-validation (identifier uint))
  (let
    (
      (record-data (unwrap! (map-get? record-storage { record-id: identifier }) STATUS_RECORD_NOT_FOUND))
      (controller-auth (map-get? authorization-registry { record-id: identifier, requesting-principal: (get controlling-principal record-data) }))
    )
    (asserts! (record-exists-check identifier) STATUS_RECORD_NOT_FOUND)
    (asserts! (confirm-controller identifier tx-sender) STATUS_UNAUTHORIZED_CALLER)
    (asserts! (is-some controller-auth) STATUS_PERMISSION_VOID)
    (asserts! (and (> (len (get record-label record-data)) u0) (< (len (get record-label record-data)) u65)) STATUS_LABEL_MALFORMED)
    (asserts! (and (> (get magnitude-metric record-data) u0) (< (get magnitude-metric record-data) u1000000000)) STATUS_METRIC_OUT_OF_RANGE)
    (asserts! (and (> (len (get spatial-coordinate record-data)) u0) (< (len (get spatial-coordinate record-data)) u33)) STATUS_COORDINATES_INVALID)
    (asserts! (and (> (len (get record-description record-data)) u0) (< (len (get record-description record-data)) u129)) STATUS_LABEL_MALFORMED)
    (asserts! (validate-label-set (get classification-labels record-data)) STATUS_LABEL_MALFORMED)
    (ok true)
  )
)

;; Executes challenge-response protocol
(define-public (execute-challenge-protocol (identifier uint) (challenge-value uint) (protocol-identifier (string-ascii 32)))
  (let
    (
      (record-data (unwrap! (map-get? record-storage { record-id: identifier }) STATUS_RECORD_NOT_FOUND))
      (auth-data (unwrap! (map-get? authorization-registry { record-id: identifier, requesting-principal: tx-sender }) STATUS_PERMISSION_VOID))
      (computed-response (+ identifier block-height (get magnitude-metric record-data)))
    )
    (asserts! (record-exists-check identifier) STATUS_RECORD_NOT_FOUND)
    (asserts! (verify-authorization-status identifier tx-sender) STATUS_PERMISSION_VOID)
    (asserts! (> (len protocol-identifier) u0) STATUS_LABEL_MALFORMED)
    (asserts! (< (len protocol-identifier) u33) STATUS_LABEL_MALFORMED)
    (asserts! (> challenge-value u0) STATUS_VALIDATION_ERROR)
    (asserts! (is-eq (mod computed-response u1000) (mod challenge-value u1000)) STATUS_VALIDATION_ERROR)

    (map-set authorization-registry
      { record-id: identifier, requesting-principal: tx-sender }
      (merge auth-data { issued-at-height: block-height })
    )
    (ok computed-response)
  )
)

;; Records operational activity log
(define-public (record-operational-log (identifier uint) (log-category (string-ascii 32)) (log-content (string-ascii 96)))
  (let
    (
      (record-data (unwrap! (map-get? record-storage { record-id: identifier }) STATUS_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists-check identifier) STATUS_RECORD_NOT_FOUND)
    (asserts! (verify-authorization-status identifier tx-sender) STATUS_PERMISSION_VOID)
    (asserts! (> (len log-category) u0) STATUS_LABEL_MALFORMED)
    (asserts! (< (len log-category) u33) STATUS_LABEL_MALFORMED)
    (asserts! (> (len log-content) u0) STATUS_LABEL_MALFORMED)
    (asserts! (< (len log-content) u97) STATUS_LABEL_MALFORMED)

    (map-set authorization-registry
      { record-id: identifier, requesting-principal: tx-sender }
      { 
        authorization-status: true,
        issuing-principal: tx-sender,
        issued-at-height: block-height
      }
    )
    (ok block-height)
  )
)

;; Administrative override for control transfer
(define-public (administrative-control-override (identifier uint) (override-successor principal) (override-rationale (string-ascii 64)))
  (let
    (
      (record-data (unwrap! (map-get? record-storage { record-id: identifier }) STATUS_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender PROTOCOL_AUTHORITY) STATUS_UNAUTHORIZED_CALLER)
    (asserts! (record-exists-check identifier) STATUS_RECORD_NOT_FOUND)
    (asserts! (validate-principal-format override-successor) STATUS_PRINCIPAL_REJECTED)
    (asserts! (> (len override-rationale) u0) STATUS_LABEL_MALFORMED)
    (asserts! (< (len override-rationale) u65) STATUS_LABEL_MALFORMED)
    (asserts! (not (is-eq override-successor (get controlling-principal record-data))) STATUS_VALIDATION_ERROR)

    (map-set record-storage
      { record-id: identifier }
      (merge record-data { controlling-principal: override-successor })
    )
    (map-set authorization-registry
      { record-id: identifier, requesting-principal: override-successor }
      {
        authorization-status: true,
        issuing-principal: PROTOCOL_AUTHORITY,
        issued-at-height: block-height
      }
    )
    (ok true)
  )
)

