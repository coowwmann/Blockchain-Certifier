;; SecureDocChain - Digital Document Notarization System
;; A comprehensive blockchain-based notarization platform that provides
;; cryptographic proof of document existence, integrity verification,
;; and timestamped authentication through authorized digital notaries

;; ERROR CONSTANTS

(define-constant ERR-UNAUTHORIZED-ACCESS (err u100))
(define-constant ERR-DOCUMENT-ALREADY-EXISTS (err u101))
(define-constant ERR-DOCUMENT-NOT-FOUND (err u102))
(define-constant ERR-INVALID-DOCUMENT-HASH (err u103))
(define-constant ERR-DOCUMENT-ALREADY-NOTARIZED (err u104))
(define-constant ERR-INVALID-DIGITAL-SIGNATURE (err u105))
(define-constant ERR-NOTARY-NOT-AUTHORIZED (err u106))
(define-constant ERR-CONTRACT-IS-PAUSED (err u107))
(define-constant ERR-DOCUMENT-IS-REVOKED (err u108))

;; VALIDATION CONSTANTS

(define-constant VALID-HASH-LENGTH u32)
(define-constant MAX-METADATA-LENGTH u256)
(define-constant MAX-BATCH-SIZE u10)

;; ADMINISTRATIVE CONSTANTS

(define-constant contract-deployer tx-sender)

;; DATA STRUCTURES

;; Core notarized document registry
(define-map notarized-document-registry
  { document-hash: (buff 32) }
  {
    document-owner: principal,
    certifying-notary: principal,
    notarization-timestamp: uint,
    blockchain-height: uint,
    cryptographic-signature: (optional (buff 65)),
    document-metadata: (string-utf8 256),
    revocation-status: bool,
    last-updated: uint
  }
)

;; Certified notary authority registry
(define-map certified-notary-registry
  { notary-principal: principal }
  { 
    authorization-status: bool,
    certification-timestamp: uint,
    authorizing-principal: principal,
    total-documents-notarized: uint
  }
)

;; User document ownership tracking
(define-map document-ownership-index
  { owner-principal: principal, document-hash: (buff 32) }
  { 
    ownership-confirmed: bool,
    registration-timestamp: uint
  }
)

;; STATE VARIABLES

(define-data-var total-notarized-documents uint u0)
(define-data-var total-certified-notaries uint u0)
(define-data-var system-operational-status bool true)
(define-data-var contract-version (string-ascii 10) "v1.0.0")

;; VALIDATION HELPER FUNCTIONS

(define-private (validate-document-hash-format (document-hash (buff 32)))
  (is-eq (len document-hash) VALID-HASH-LENGTH)
)

(define-private (verify-notary-authorization-status (notary-principal principal))
  (match (map-get? certified-notary-registry { notary-principal: notary-principal })
    notary-record (get authorization-status notary-record)
    false
  )
)

(define-private (check-document-existence (document-hash (buff 32)))
  (is-some (map-get? notarized-document-registry { document-hash: document-hash }))
)

(define-private (verify-system-operational-status)
  (var-get system-operational-status)
)

(define-private (validate-contract-access-permissions (required-principal principal))
  (is-eq tx-sender required-principal)
)

(define-private (validate-principal-not-deployer (principal-to-check principal))
  (not (is-eq principal-to-check contract-deployer))
)

(define-private (validate-metadata-length (metadata (string-utf8 256)))
  (<= (len metadata) MAX-METADATA-LENGTH)
)

(define-private (validate-digital-signature (signature (optional (buff 65))))
  (match signature
    sig (and (>= (len sig) u64) (<= (len sig) u65))
    true
  )
)

(define-private (validate-version-string (version-str (string-ascii 10)))
  (and (> (len version-str) u0) (<= (len version-str) u10))
)

;; NOTARY MANAGEMENT FUNCTIONS

(define-public (register-certified-notary (new-notary-principal principal))
  (begin
    (asserts! (verify-system-operational-status) ERR-CONTRACT-IS-PAUSED)
    (asserts! (validate-contract-access-permissions contract-deployer) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (validate-principal-not-deployer new-notary-principal) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (not (verify-notary-authorization-status new-notary-principal)) ERR-DOCUMENT-ALREADY-EXISTS)
    
    (map-set certified-notary-registry
      { notary-principal: new-notary-principal }
      {
        authorization-status: true,
        certification-timestamp: stacks-block-height,
        authorizing-principal: tx-sender,
        total-documents-notarized: u0
      }
    )
    (var-set total-certified-notaries (+ (var-get total-certified-notaries) u1))
    (ok new-notary-principal)
  )
)

(define-public (revoke-notary-certification (target-notary-principal principal))
  (begin
    (asserts! (verify-system-operational-status) ERR-CONTRACT-IS-PAUSED)
    (asserts! (validate-contract-access-permissions contract-deployer) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (verify-notary-authorization-status target-notary-principal) ERR-DOCUMENT-NOT-FOUND)
    
    (match (map-get? certified-notary-registry { notary-principal: target-notary-principal })
      existing-notary-record 
      (begin
        (map-set certified-notary-registry
          { notary-principal: target-notary-principal }
          (merge existing-notary-record { authorization-status: false })
        )
        (ok target-notary-principal)
      )
      ERR-DOCUMENT-NOT-FOUND
    )
  )
)

;; DOCUMENT NOTARIZATION FUNCTIONS

(define-public (execute-document-notarization 
  (document-hash (buff 32))
  (document-owner-principal principal)
  (supplementary-metadata (string-utf8 256))
  (digital-signature (optional (buff 65))))
  (let
    (
      (current-timestamp stacks-block-height)
    )
    (begin
      ;; System and authorization validations
      (asserts! (verify-system-operational-status) ERR-CONTRACT-IS-PAUSED)
      (asserts! (validate-document-hash-format document-hash) ERR-INVALID-DOCUMENT-HASH)
      (asserts! (verify-notary-authorization-status tx-sender) ERR-NOTARY-NOT-AUTHORIZED)
      (asserts! (not (check-document-existence document-hash)) ERR-DOCUMENT-ALREADY-EXISTS)
      
      ;; Input validation
      (asserts! (validate-metadata-length supplementary-metadata) ERR-INVALID-DOCUMENT-HASH)
      (asserts! (validate-digital-signature digital-signature) ERR-INVALID-DIGITAL-SIGNATURE)
      (asserts! (not (is-eq document-owner-principal contract-deployer)) ERR-UNAUTHORIZED-ACCESS)
      
      ;; Register notarized document
      (map-set notarized-document-registry
        { document-hash: document-hash }
        {
          document-owner: document-owner-principal,
          certifying-notary: tx-sender,
          notarization-timestamp: current-timestamp,
          blockchain-height: current-timestamp,
          cryptographic-signature: digital-signature,
          document-metadata: supplementary-metadata,
          revocation-status: false,
          last-updated: current-timestamp
        }
      )
      
      ;; Update ownership index
      (map-set document-ownership-index
        { owner-principal: document-owner-principal, document-hash: document-hash }
        { 
          ownership-confirmed: true,
          registration-timestamp: current-timestamp
        }
      )
      
      ;; Update notary statistics
      (match (map-get? certified-notary-registry { notary-principal: tx-sender })
        notary-record
        (map-set certified-notary-registry
          { notary-principal: tx-sender }
          (merge notary-record { 
            total-documents-notarized: (+ (get total-documents-notarized notary-record) u1)
          })
        )
        false
      )
      
      ;; Update global counters
      (var-set total-notarized-documents (+ (var-get total-notarized-documents) u1))
      (ok document-hash)
    )
  )
)

(define-public (revoke-document-certification (document-hash (buff 32)))
  (let
    (
      (document-record (unwrap! (map-get? notarized-document-registry { document-hash: document-hash }) ERR-DOCUMENT-NOT-FOUND))
      (current-timestamp stacks-block-height)
    )
    (begin
      (asserts! (verify-system-operational-status) ERR-CONTRACT-IS-PAUSED)
      (asserts! (validate-document-hash-format document-hash) ERR-INVALID-DOCUMENT-HASH)
      (asserts! (or 
        (validate-contract-access-permissions (get document-owner document-record))
        (validate-contract-access-permissions (get certifying-notary document-record))
        (validate-contract-access-permissions contract-deployer)
      ) ERR-UNAUTHORIZED-ACCESS)
      
      (map-set notarized-document-registry
        { document-hash: document-hash }
        (merge document-record { 
          revocation-status: true,
          last-updated: current-timestamp
        })
      )
      (ok document-hash)
    )
  )
)

(define-public (update-document-supplementary-metadata 
  (document-hash (buff 32)) 
  (updated-metadata (string-utf8 256)))
  (let
    (
      (document-record (unwrap! (map-get? notarized-document-registry { document-hash: document-hash }) ERR-DOCUMENT-NOT-FOUND))
      (current-timestamp stacks-block-height)
    )
    (begin
      (asserts! (verify-system-operational-status) ERR-CONTRACT-IS-PAUSED)
      (asserts! (validate-document-hash-format document-hash) ERR-INVALID-DOCUMENT-HASH)
      (asserts! (validate-contract-access-permissions (get document-owner document-record)) ERR-UNAUTHORIZED-ACCESS)
      (asserts! (not (get revocation-status document-record)) ERR-DOCUMENT-IS-REVOKED)
      
      (map-set notarized-document-registry
        { document-hash: document-hash }
        (merge document-record { 
          document-metadata: updated-metadata,
          last-updated: current-timestamp
        })
      )
      (ok document-hash)
    )
  )
)

;; DOCUMENT VERIFICATION FUNCTIONS

(define-public (verify-document-authenticity (document-hash (buff 32)))
  (begin
    (asserts! (validate-document-hash-format document-hash) ERR-INVALID-DOCUMENT-HASH)
    (match (map-get? notarized-document-registry { document-hash: document-hash })
      document-record (ok document-record)
      ERR-DOCUMENT-NOT-FOUND
    )
  )
)

(define-public (batch-verify-document-authenticity (document-hash-list (list 10 (buff 32))))
  (ok (map retrieve-document-record document-hash-list))
)

;; QUERY FUNCTIONS (READ-ONLY)

(define-read-only (retrieve-document-record (document-hash (buff 32)))
  (map-get? notarized-document-registry { document-hash: document-hash })
)

(define-read-only (check-document-ownership-status (user-principal principal) (document-hash (buff 32)))
  (match (map-get? notarized-document-registry { document-hash: document-hash })
    document-record (is-eq user-principal (get document-owner document-record))
    false
  )
)

(define-read-only (get-notary-authorization-status (notary-principal principal))
  (verify-notary-authorization-status notary-principal)
)

(define-read-only (retrieve-notary-profile (notary-principal principal))
  (map-get? certified-notary-registry { notary-principal: notary-principal })
)

(define-read-only (get-total-notarized-documents-count)
  (var-get total-notarized-documents)
)

(define-read-only (get-total-certified-notaries-count)
  (var-get total-certified-notaries)
)

(define-read-only (check-document-validity-status (document-hash (buff 32)))
  (match (map-get? notarized-document-registry { document-hash: document-hash })
    document-record (not (get revocation-status document-record))
    false
  )
)

(define-read-only (get-contract-deployer-address)
  contract-deployer
)

(define-read-only (retrieve-document-notarization-timestamp (document-hash (buff 32)))
  (match (map-get? notarized-document-registry { document-hash: document-hash })
    document-record (some (get notarization-timestamp document-record))
    none
  )
)

(define-read-only (get-contract-version-info)
  (var-get contract-version)
)

(define-read-only (check-system-operational-status)
  (verify-system-operational-status)
)

;; ADMINISTRATIVE SYSTEM FUNCTIONS

(define-public (suspend-system-operations)
  (begin
    (asserts! (validate-contract-access-permissions contract-deployer) ERR-UNAUTHORIZED-ACCESS)
    (var-set system-operational-status false)
    (ok true)
  )
)

(define-public (resume-system-operations)
  (begin
    (asserts! (validate-contract-access-permissions contract-deployer) ERR-UNAUTHORIZED-ACCESS)
    (var-set system-operational-status true)
    (ok true)
  )
)

(define-public (update-contract-version (new-version-string (string-ascii 10)))
  (begin
    (asserts! (validate-contract-access-permissions contract-deployer) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (validate-version-string new-version-string) ERR-INVALID-DOCUMENT-HASH)
    (var-set contract-version new-version-string)
    (ok new-version-string)
  )
)