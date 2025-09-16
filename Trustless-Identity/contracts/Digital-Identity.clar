;; Autonomous Identity Network (AIN) Smart Contract
;; A decentralized Web3 identity management system that enables complete user control over digital identities.
;; Features include cryptographically secure identity creation, peer-to-peer credential verification,
;; granular access delegation, community trust scoring, and emergency recovery mechanisms.
;; Designed to eliminate centralized identity provider dependencies while ensuring cross-platform interoperability.

;; Core system configuration constants
(define-constant contract-administrator tx-sender)
(define-constant max-text-length u256)
(define-constant max-permissions-per-delegation u10)
(define-constant credential-validity-period u2880) ;; 48 hours in blocks
(define-constant max-delegation-duration u52560) ;; 365 days in blocks
(define-constant standard-delegation-duration u8760) ;; 60 days in blocks

;; Comprehensive error definitions for robust error handling
(define-constant ERR-UNAUTHORIZED-ACCESS (err u100))
(define-constant ERR-IDENTITY-ALREADY-EXISTS (err u101))
(define-constant ERR-IDENTITY-NOT-FOUND (err u102))
(define-constant ERR-CREDENTIAL-NOT-FOUND (err u103))
(define-constant ERR-INVALID-VERIFIER (err u104))
(define-constant ERR-CREDENTIAL-EXPIRED (err u105))
(define-constant ERR-DELEGATION-TARGET-INVALID (err u106))
(define-constant ERR-TEXT-TOO-LONG (err u107))
(define-constant ERR-BLOCK-INFO-UNAVAILABLE (err u108))
(define-constant ERR-DELEGATION-EXPIRED (err u109))
(define-constant ERR-INVALID-PARAMETERS (err u110))

;; Primary identity registry storing user profile information and metadata
(define-map user-identity-registry
  principal ;; User's wallet address serves as unique identifier
  {
    is-active: bool, ;; Whether the identity is currently active
    display-name: (string-ascii 64), ;; User's chosen display name
    registration-block: uint, ;; Block height when identity was created
    last-update-block: uint, ;; Block height of most recent profile update
    recovery-contact: (optional principal), ;; Emergency recovery contact address
    trust-rating: uint, ;; Community-driven trust score
    verification-level: uint ;; Level of identity verification achieved
  }
)

;; Credential storage system for managing verifiable claims and attestations
(define-map digital-credential-store
  {holder-address: principal, credential-category: (string-ascii 32)} ;; Composite key: owner + credential type
  {
    claim-data: (string-ascii 256), ;; The actual credential claim or data
    is-verified: bool, ;; Whether credential has been third-party verified
    issuer-address: (optional principal), ;; Who verified this credential
    issued-at-block: (optional uint), ;; When the verification occurred
    expires-at-block: (optional uint), ;; When the verification expires
    verification-notes: (optional (string-ascii 256)) ;; Additional verification context
  }
)

;; Access delegation registry for managing permission grants between users
(define-map access-delegation-registry
  {grantor-address: principal, delegate-address: principal} ;; Who grants to whom
  {
    permitted-actions: (list 10 (string-ascii 32)), ;; List of actions the delegate can perform
    expiration-block: uint, ;; When this delegation expires
    delegation-context: (string-ascii 256), ;; Purpose or context of delegation
    is-transferable: bool ;; Whether delegate can transfer these permissions
  }
)

;; Activity logging system for maintaining complete audit trails
(define-map protocol-activity-log
  {actor-address: principal, timestamp-block: uint} ;; Who did what and when
  {
    action-type: (string-ascii 32), ;; Type of action performed
    additional-context: (optional (string-ascii 64)), ;; Extra context if needed
    originator-address: principal ;; Original actor (important for delegated actions)
  }
)

;; Read-only function to retrieve complete user profile information
(define-read-only (get-user-profile (target-address principal))
  (default-to
    {
      is-active: false,
      display-name: "",
      registration-block: u0,
      last-update-block: u0,
      recovery-contact: none,
      trust-rating: u0,
      verification-level: u0
    }
    (map-get? user-identity-registry target-address)
  )
)

;; Read-only function to retrieve specific credential details
(define-read-only (get-credential-info 
  (holder-address principal) 
  (credential-category (string-ascii 32)))
  (map-get? digital-credential-store 
    {holder-address: holder-address, 
     credential-category: credential-category})
)

;; Read-only function to retrieve delegation arrangement details
(define-read-only (get-delegation-details 
  (grantor-address principal) 
  (delegate-address principal))
  (map-get? access-delegation-registry 
    {grantor-address: grantor-address, 
     delegate-address: delegate-address})
)

;; Check if a specific identity exists and is active
(define-read-only (check-identity-exists (target-address principal))
  (match (map-get? user-identity-registry target-address)
    user-profile (get is-active user-profile)
    false
  )
)

;; Get current trust score for a user
(define-read-only (get-trust-score (target-address principal))
  (match (map-get? user-identity-registry target-address)
    user-profile (get trust-rating user-profile)
    u0
  )
)

;; Get current verification level for a user
(define-read-only (get-verification-level (target-address principal))
  (match (map-get? user-identity-registry target-address)
    user-profile (get verification-level user-profile)
    u0
  )
)

;; Validate that text input meets basic length requirements
(define-private (validate-text-length (input-text (string-ascii 256)))
  (and 
    (>= (len input-text) u1)
    (<= (len input-text) max-text-length)
  )
)

;; Validate text input against specified maximum length
(define-private (validate-bounded-text 
  (input-text (string-ascii 256)) 
  (max-length uint))
  (and 
    (>= (len input-text) u1)
    (<= (len input-text) max-length)
  )
)

;; Validate that a permission list meets requirements for delegation
(define-private (validate-permission-list 
  (action-list (list 10 (string-ascii 32))))
  (and
    (>= (len action-list) u1) ;; At least one permission
    (<= (len action-list) max-permissions-per-delegation) ;; Not too many permissions
    (is-eq (len action-list) 
           (len (filter validate-text-length action-list))) ;; All permissions are valid strings
  )
)

;; Internal function to log protocol actions for audit trail
(define-private (log-protocol-action 
  (action-type (string-ascii 32)) 
  (additional-context (optional (string-ascii 64))))
  (map-set protocol-activity-log
    {actor-address: tx-sender, 
     timestamp-block: block-height}
    {
      action-type: action-type,
      additional-context: additional-context,
      originator-address: tx-sender
    }
  )
)

;; Create a new identity in the system with specified display name
(define-public (create-identity (preferred-name (string-ascii 64)))
  (begin
    ;; Ensure user doesn't already have an active identity
    (asserts! (not (check-identity-exists tx-sender)) 
              ERR-IDENTITY-ALREADY-EXISTS)
    ;; Validate the provided display name
    (asserts! (validate-bounded-text preferred-name u64) 
              ERR-INVALID-PARAMETERS)
    ;; Log this action for audit purposes
    (log-protocol-action "identity-created" none)
    ;; Create the identity record
    (ok (map-set user-identity-registry
      tx-sender
      {
        is-active: true,
        display-name: preferred-name,
        registration-block: block-height,
        last-update-block: block-height,
        recovery-contact: none,
        trust-rating: u1, ;; Start with basic trust score
        verification-level: u0 ;; Start unverified
      }
    ))
  )
)

;; Update the display name for an existing identity
(define-public (update-display-name (new-name (string-ascii 64)))
  (begin
    ;; Ensure the user has an active identity
    (asserts! (check-identity-exists tx-sender) 
              ERR-IDENTITY-NOT-FOUND)
    ;; Validate the new display name
    (asserts! (validate-bounded-text new-name u64) 
              ERR-INVALID-PARAMETERS)
    ;; Log this update action
    (log-protocol-action "name-updated" none)
    ;; Update the identity record
    (ok (map-set user-identity-registry
      tx-sender
      (merge (unwrap! (map-get? user-identity-registry tx-sender) 
                      ERR-IDENTITY-NOT-FOUND)
        {
          display-name: new-name,
          last-update-block: block-height
        }
      )
    ))
  )
)

;; Deactivate an existing identity (soft delete)
(define-public (deactivate-identity)
  (begin
    ;; Ensure the user has an active identity to deactivate
    (asserts! (check-identity-exists tx-sender) 
              ERR-IDENTITY-NOT-FOUND)
    ;; Log this deactivation action
    (log-protocol-action "identity-deactivated" none)
    ;; Mark identity as inactive
    (ok (map-set user-identity-registry
      tx-sender
      (merge (unwrap! (map-get? user-identity-registry tx-sender) 
                      ERR-IDENTITY-NOT-FOUND)
        {
          is-active: false,
          last-update-block: block-height
        }
      )
    ))
  )
)

;; Issue a self-attested credential (user claims something about themselves)
(define-public (issue-self-credential 
  (credential-category (string-ascii 32)) 
  (claim-data (string-ascii 256)))
  (begin
    ;; Validate input parameters
    (asserts! (validate-bounded-text credential-category u32) 
              ERR-INVALID-PARAMETERS)
    (asserts! (validate-bounded-text claim-data u256) 
              ERR-INVALID-PARAMETERS)
    ;; Ensure user has an active identity
    (asserts! (check-identity-exists tx-sender) 
              ERR-IDENTITY-NOT-FOUND)
    ;; Log this credential issuance
    (log-protocol-action "credential-issued" (some credential-category))
    ;; Create the credential record
    (ok (map-set digital-credential-store
      {holder-address: tx-sender, 
       credential-category: credential-category}
      {
        claim-data: claim-data,
        is-verified: false, ;; Self-attested, not yet verified
        issuer-address: none,
        issued-at-block: none,
        expires-at-block: none,
        verification-notes: none
      }
    ))
  )
)

;; Third-party verification of an existing credential
(define-public (verify-credential 
  (holder-address principal) 
  (credential-category (string-ascii 32)) 
  (verification-notes (string-ascii 256)))
  (let
    (
      ;; Calculate when this verification will expire
      (expiration-time (+ block-height credential-validity-period))
    )
    ;; Validate all input parameters
    (asserts! (validate-bounded-text credential-category u32) 
              ERR-INVALID-PARAMETERS)
    (asserts! (validate-bounded-text verification-notes u256) 
              ERR-INVALID-PARAMETERS)
    ;; Ensure both holder and verifier have active identities
    (asserts! (check-identity-exists holder-address) 
              ERR-IDENTITY-NOT-FOUND)
    (asserts! (check-identity-exists tx-sender) 
              ERR-INVALID-VERIFIER)
    ;; Log this verification action
    (log-protocol-action "credential-verified" (some credential-category))
    ;; Update the credential with verification details
    (ok (map-set digital-credential-store
      {holder-address: holder-address, 
       credential-category: credential-category}
      (merge (unwrap! (map-get? digital-credential-store 
                               {holder-address: holder-address, 
                                credential-category: credential-category}) 
                      ERR-CREDENTIAL-NOT-FOUND)
        {
          is-verified: true,
          issuer-address: (some tx-sender),
          issued-at-block: (some block-height),
          expires-at-block: (some expiration-time),
          verification-notes: (some verification-notes)
        }
      )
    ))
  )
)

;; Permanently remove a credential from the system
(define-public (revoke-credential (credential-category (string-ascii 32)))
  (let
    (
      ;; Build the credential key for deletion
      (credential-key 
        {holder-address: tx-sender, 
         credential-category: credential-category})
    )
    ;; Validate the credential category
    (asserts! (validate-bounded-text credential-category u32) 
              ERR-INVALID-PARAMETERS)
    ;; Ensure user has an active identity
    (asserts! (check-identity-exists tx-sender) 
              ERR-IDENTITY-NOT-FOUND)
    ;; Ensure the credential actually exists
    (asserts! (is-some (map-get? digital-credential-store credential-key)) 
              ERR-CREDENTIAL-NOT-FOUND)
    ;; Log this revocation action
    (log-protocol-action "credential-revoked" (some credential-category))
    ;; Delete the credential record
    (ok (map-delete digital-credential-store credential-key))
  )
)

;; Grant access delegation to another user with specific permissions
(define-public (grant-access-delegation 
  (delegate-address principal) 
  (permitted-actions (list 10 (string-ascii 32))) 
  (duration-blocks uint)
  (is-transferable bool)
  (delegation-context (string-ascii 256)))
  (let
    (
      ;; Validate duration doesn't exceed maximum allowed
      (validated-duration 
        (if (<= duration-blocks max-delegation-duration)
          duration-blocks
          standard-delegation-duration))
      ;; Calculate when this delegation will expire
      (expiration-time (+ block-height validated-duration))
    )
    ;; Ensure both grantor and delegate have active identities
    (asserts! (check-identity-exists tx-sender) 
              ERR-IDENTITY-NOT-FOUND)
    (asserts! (check-identity-exists delegate-address) 
              ERR-DELEGATION-TARGET-INVALID)
    ;; Validate the permission list
    (asserts! (validate-permission-list permitted-actions) 
              ERR-INVALID-PARAMETERS)
    ;; Validate the delegation context description
    (asserts! (validate-bounded-text delegation-context u256) 
              ERR-INVALID-PARAMETERS)
    ;; Log this delegation grant
    (log-protocol-action "delegation-granted" none)
    ;; Create the delegation record
    (ok (map-set access-delegation-registry
      {grantor-address: tx-sender, 
       delegate-address: delegate-address}
      {
        permitted-actions: permitted-actions,
        expiration-block: expiration-time,
        delegation-context: delegation-context,
        is-transferable: is-transferable
      }
    ))
  )
)

;; Revoke an existing access delegation
(define-public (revoke-access-delegation (delegate-address principal))
  (let
    (
      ;; Build the delegation key for deletion
      (delegation-key 
        {grantor-address: tx-sender, 
         delegate-address: delegate-address})
    )
    ;; Ensure grantor has an active identity
    (asserts! (check-identity-exists tx-sender) 
              ERR-IDENTITY-NOT-FOUND)
    ;; Ensure the delegation actually exists
    (asserts! (is-some (map-get? access-delegation-registry delegation-key)) 
              ERR-DELEGATION-TARGET-INVALID)
    ;; Log this revocation action
    (log-protocol-action "delegation-revoked" none)
    ;; Delete the delegation record
    (ok (map-delete access-delegation-registry delegation-key))
  )
)

;; Set an emergency recovery contact for account recovery purposes
(define-public (set-recovery-contact 
  (recovery-address principal))
  (begin
    ;; Ensure user has an active identity
    (asserts! (check-identity-exists tx-sender) 
              ERR-IDENTITY-NOT-FOUND)
    ;; Ensure recovery contact also has an active identity
    (asserts! (check-identity-exists recovery-address) 
              ERR-IDENTITY-NOT-FOUND)
    ;; Log this recovery contact setup
    (log-protocol-action "recovery-contact-set" none)
    ;; Update the user's identity record with recovery contact
    (ok (map-set user-identity-registry
      tx-sender
      (merge (unwrap! (map-get? user-identity-registry tx-sender) 
                      ERR-IDENTITY-NOT-FOUND)
        {
          recovery-contact: (some recovery-address),
          last-update-block: block-height
        }
      )
    ))
  )
)

;; Increase the trust rating for another user (positive community feedback)
(define-public (increase-trust-rating (target-address principal))
  (begin
    ;; Ensure both target and rater have active identities
    (asserts! (check-identity-exists target-address) 
              ERR-IDENTITY-NOT-FOUND)
    (asserts! (check-identity-exists tx-sender) 
              ERR-IDENTITY-NOT-FOUND)
    ;; Log this trust increase action
    (log-protocol-action "trust-increased" none)
    ;; Apply the trust score modification
    (try! (modify-trust-score target-address 1))
    (ok true)
  )
)

;; Decrease the trust rating for another user (negative community feedback)
(define-public (decrease-trust-rating (target-address principal))
  (begin
    ;; Ensure both target and rater have active identities
    (asserts! (check-identity-exists target-address) 
              ERR-IDENTITY-NOT-FOUND)
    (asserts! (check-identity-exists tx-sender) 
              ERR-IDENTITY-NOT-FOUND)
    ;; Log this trust decrease action
    (log-protocol-action "trust-decreased" none)
    ;; Apply the trust score modification
    (try! (modify-trust-score target-address -1))
    (ok true)
  )
)

;; Check if a delegation is currently valid and includes required permission
(define-private (check-delegation-validity 
  (grantor-address principal) 
  (delegate-address principal) 
  (required-permission (string-ascii 32)))
  (match (map-get? access-delegation-registry 
                  {grantor-address: grantor-address, 
                   delegate-address: delegate-address})
    delegation-record (and
      ;; Check that delegation hasn't expired
      (<= block-height (get expiration-block delegation-record))
      ;; Check that required permission is included in delegation
      (is-some (index-of (get permitted-actions delegation-record) 
                         required-permission))
    )
    false ;; No delegation found
  )
)

;; Internal function to modify a user's trust score safely
(define-private (modify-trust-score 
  (target-address principal) 
  (adjustment-value int))
  (match (map-get? user-identity-registry target-address)
    user-profile 
    (let
      (
        (current-score (get trust-rating user-profile))
        ;; Calculate new score, preventing underflow below zero
        (new-score (if (> adjustment-value 0) 
                     (+ current-score u1) 
                     (if (> current-score u0) 
                       (- current-score u1) 
                       u0)))
      )
      ;; Update the user's profile with new trust score
      (ok (map-set user-identity-registry
        target-address
        (merge user-profile { trust-rating: new-score })
      ))
    )
    ERR-IDENTITY-NOT-FOUND ;; Target user not found
  )
)

;; Initialize the contract with system administrator identity
(begin
  (map-set user-identity-registry
    contract-administrator
    {
      is-active: true,
      display-name: "System Administrator",
      registration-block: block-height,
      last-update-block: block-height,
      recovery-contact: none,
      trust-rating: u1000, ;; High trust for system admin
      verification-level: u5 ;; Maximum verification level
    }
  )
  (ok true)
)