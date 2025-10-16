;; WorkSafe - Workplace Policies Contract
;; Automated HR policy enforcement and compliance management

;; =============================================================================
;; ERROR CONSTANTS
;; =============================================================================

(define-constant ERR-UNAUTHORIZED (err u100))
(define-constant ERR-INVALID-PARAMS (err u101))
(define-constant ERR-NOT-FOUND (err u102))
(define-constant ERR-POLICY-NOT-FOUND (err u103))
(define-constant ERR-VIOLATION-RESOLVED (err u104))
(define-constant ERR-INSUFFICIENT-PERMISSIONS (err u105))
(define-constant ERR-POLICY-INACTIVE (err u106))
(define-constant ERR-INVALID-SEVERITY (err u107))
(define-constant ERR-PENALTY-CALC-ERROR (err u108))
(define-constant ERR-DATA-VALIDATION-FAILED (err u109))
(define-constant ERR-ALREADY-EXISTS (err u110))

;; =============================================================================
;; DATA VARIABLES
;; =============================================================================

;; Contract admin (deployer by default)
(define-data-var contract-admin principal tx-sender)

;; Policy and violation counters
(define-data-var policy-counter uint u0)
(define-data-var violation-counter uint u0)

;; System configuration
(define-data-var min-compliance-score uint u75)
(define-data-var max-penalty-multiplier uint u3)
(define-data-var violation-decay-period uint u2592000) ;; 30 days in seconds

;; =============================================================================
;; DATA MAPS
;; =============================================================================

;; Policy storage
(define-map policies 
    { id: uint }
    {
        name: (string-ascii 100),
        description: (string-ascii 500),
        severity: uint, ;; 1=low, 2=medium, 3=high, 4=critical
        penalty-amount: uint,
        active: bool,
        created-by: principal,
        created-at: uint,
        updated-at: uint
    }
)

;; Violation records
(define-map violations
    { id: uint }
    {
        employee-id: uint,
        policy-id: uint,
        description: (string-ascii 300),
        severity: uint,
        penalty-applied: uint,
        resolved: bool,
        created-at: uint,
        resolved-at: (optional uint),
        resolved-by: (optional principal)
    }
)

;; Employee violation tracking
(define-map employee-violations
    { employee-id: uint }
    {
        total-violations: uint,
        active-violations: uint,
        total-penalty: uint,
        last-violation-at: uint,
        compliance-score: uint
    }
)

;; HR Admin permissions
(define-map hr-admins
    { admin: principal }
    { active: bool, added-at: uint }
)

;; Policy violation history by employee
(define-map employee-policy-violations
    { employee-id: uint, policy-id: uint }
    {
        violation-count: uint,
        last-violation-at: uint,
        total-penalty: uint
    }
)

;; =============================================================================
;; AUTHORIZATION FUNCTIONS
;; =============================================================================

;; Check if caller is contract admin
(define-private (is-contract-admin)
    (is-eq tx-sender (var-get contract-admin))
)

;; Check if caller is HR admin
(define-private (is-hr-admin (user principal))
    (default-to false 
        (get active (map-get? hr-admins { admin: user }))
    )
)

;; Check if caller has admin privileges (contract admin or HR admin)
(define-private (has-admin-privileges)
    (or (is-contract-admin) (is-hr-admin tx-sender))
)

;; =============================================================================
;; ADMIN FUNCTIONS
;; =============================================================================

;; Add HR admin
(define-public (add-hr-admin (admin principal))
    (begin
        (asserts! (is-contract-admin) ERR-UNAUTHORIZED)
        (ok (map-set hr-admins 
            { admin: admin }
            { active: true, added-at: burn-block-height }
        ))
    )
)

;; Remove HR admin
(define-public (remove-hr-admin (admin principal))
    (begin
        (asserts! (is-contract-admin) ERR-UNAUTHORIZED)
        (ok (map-set hr-admins 
            { admin: admin }
            { active: false, added-at: burn-block-height }
        ))
    )
)

;; Update contract admin
(define-public (update-contract-admin (new-admin principal))
    (begin
        (asserts! (is-contract-admin) ERR-UNAUTHORIZED)
        (ok (var-set contract-admin new-admin))
    )
)

;; =============================================================================
;; POLICY MANAGEMENT FUNCTIONS
;; =============================================================================

;; Create new workplace policy
(define-public (create-policy 
    (name (string-ascii 100))
    (description (string-ascii 500))
    (severity uint)
    (penalty-amount uint)
)
    (let
        (
            (policy-id (+ (var-get policy-counter) u1))
            (current-time burn-block-height)
        )
        (begin
            ;; Validation
            (asserts! (has-admin-privileges) ERR-UNAUTHORIZED)
            (asserts! (> (len name) u0) ERR-INVALID-PARAMS)
            (asserts! (> (len description) u0) ERR-INVALID-PARAMS)
            (asserts! (and (>= severity u1) (<= severity u4)) ERR-INVALID-SEVERITY)
            (asserts! (> penalty-amount u0) ERR-INVALID-PARAMS)
            
            ;; Store policy
            (map-set policies
                { id: policy-id }
                {
                    name: name,
                    description: description,
                    severity: severity,
                    penalty-amount: penalty-amount,
                    active: true,
                    created-by: tx-sender,
                    created-at: current-time,
                    updated-at: current-time
                }
            )
            
            ;; Update counter
            (var-set policy-counter policy-id)
            
            ;; Return policy ID
            (ok policy-id)
        )
    )
)

;; Update existing policy
(define-public (update-policy
    (policy-id uint)
    (name (string-ascii 100))
    (description (string-ascii 500))
    (severity uint)
    (penalty-amount uint)
)
    (let
        (
            (policy (unwrap! (map-get? policies { id: policy-id }) ERR-POLICY-NOT-FOUND))
            (current-time burn-block-height)
        )
        (begin
            ;; Validation
            (asserts! (has-admin-privileges) ERR-UNAUTHORIZED)
            (asserts! (> (len name) u0) ERR-INVALID-PARAMS)
            (asserts! (> (len description) u0) ERR-INVALID-PARAMS)
            (asserts! (and (>= severity u1) (<= severity u4)) ERR-INVALID-SEVERITY)
            (asserts! (> penalty-amount u0) ERR-INVALID-PARAMS)
            
            ;; Update policy
            (map-set policies
                { id: policy-id }
                {
                    name: name,
                    description: description,
                    severity: severity,
                    penalty-amount: penalty-amount,
                    active: (get active policy),
                    created-by: (get created-by policy),
                    created-at: (get created-at policy),
                    updated-at: current-time
                }
            )
            
            (ok true)
        )
    )
)

;; Activate/deactivate policy
(define-public (set-policy-status (policy-id uint) (active bool))
    (let
        (
            (policy (unwrap! (map-get? policies { id: policy-id }) ERR-POLICY-NOT-FOUND))
            (current-time burn-block-height)
        )
        (begin
            (asserts! (has-admin-privileges) ERR-UNAUTHORIZED)
            
            (map-set policies
                { id: policy-id }
                (merge policy { active: active, updated-at: current-time })
            )
            
            (ok true)
        )
    )
)

;; =============================================================================
;; VIOLATION MANAGEMENT FUNCTIONS
;; =============================================================================

;; Record policy violation
(define-public (record-violation
    (employee-id uint)
    (policy-id uint)
    (description (string-ascii 300))
)
    (let
        (
            (policy (unwrap! (map-get? policies { id: policy-id }) ERR-POLICY-NOT-FOUND))
            (violation-id (+ (var-get violation-counter) u1))
            (current-time burn-block-height)
            (penalty (calculate-violation-penalty employee-id policy-id))
            (emp-violations (default-to 
                { total-violations: u0, active-violations: u0, total-penalty: u0, 
                  last-violation-at: u0, compliance-score: u100 }
                (map-get? employee-violations { employee-id: employee-id })
            ))
        )
        (begin
            ;; Validation
            (asserts! (has-admin-privileges) ERR-UNAUTHORIZED)
            (asserts! (> employee-id u0) ERR-INVALID-PARAMS)
            (asserts! (get active policy) ERR-POLICY-INACTIVE)
            (asserts! (> (len description) u0) ERR-INVALID-PARAMS)
            
            ;; Store violation
            (map-set violations
                { id: violation-id }
                {
                    employee-id: employee-id,
                    policy-id: policy-id,
                    description: description,
                    severity: (get severity policy),
                    penalty-applied: penalty,
                    resolved: false,
                    created-at: current-time,
                    resolved-at: none,
                    resolved-by: none
                }
            )
            
            ;; Update employee violation tracking
            (map-set employee-violations
                { employee-id: employee-id }
                {
                    total-violations: (+ (get total-violations emp-violations) u1),
                    active-violations: (+ (get active-violations emp-violations) u1),
                    total-penalty: (+ (get total-penalty emp-violations) penalty),
                    last-violation-at: current-time,
                    compliance-score: (calculate-employee-compliance employee-id)
                }
            )
            
            ;; Update policy-specific violation tracking
            (update-employee-policy-violations employee-id policy-id penalty current-time)
            
            ;; Update counter
            (var-set violation-counter violation-id)
            
            (ok violation-id)
        )
    )
)

;; Resolve violation
(define-public (resolve-violation (violation-id uint))
    (let
        (
            (violation (unwrap! (map-get? violations { id: violation-id }) ERR-NOT-FOUND))
            (current-time burn-block-height)
            (employee-id (get employee-id violation))
            (emp-violations (unwrap! (map-get? employee-violations { employee-id: employee-id }) ERR-NOT-FOUND))
        )
        (begin
            ;; Validation
            (asserts! (has-admin-privileges) ERR-UNAUTHORIZED)
            (asserts! (not (get resolved violation)) ERR-VIOLATION-RESOLVED)
            
            ;; Update violation status
            (map-set violations
                { id: violation-id }
                (merge violation {
                    resolved: true,
                    resolved-at: (some current-time),
                    resolved-by: (some tx-sender)
                })
            )
            
            ;; Update employee violation tracking
            (map-set employee-violations
                { employee-id: employee-id }
                (merge emp-violations {
                    active-violations: (- (get active-violations emp-violations) u1),
                    compliance-score: (calculate-employee-compliance employee-id)
                })
            )
            
            (ok true)
        )
    )
)

;; =============================================================================
;; CALCULATION FUNCTIONS
;; =============================================================================

;; Calculate penalty for violation based on history and severity
(define-private (calculate-violation-penalty (employee-id uint) (policy-id uint))
    (let
        (
            (policy (unwrap! (map-get? policies { id: policy-id }) u0))
            (base-penalty (get penalty-amount policy))
            (severity (get severity policy))
            (emp-policy-violations (default-to 
                { violation-count: u0, last-violation-at: u0, total-penalty: u0 }
                (map-get? employee-policy-violations { employee-id: employee-id, policy-id: policy-id })
            ))
            (violation-count (get violation-count emp-policy-violations))
            (multiplier (if (> violation-count u0)
                (if (< (+ u1 (/ violation-count u2)) (var-get max-penalty-multiplier))
                    (+ u1 (/ violation-count u2))
                    (var-get max-penalty-multiplier)
                )
                u1
            ))
        )
        (* base-penalty multiplier severity)
    )
)

;; Calculate employee compliance score
(define-private (calculate-employee-compliance (employee-id uint))
    (let
        (
            (emp-violations (default-to 
                { total-violations: u0, active-violations: u0, total-penalty: u0, 
                  last-violation-at: u0, compliance-score: u100 }
                (map-get? employee-violations { employee-id: employee-id })
            ))
            (base-score u100)
            (active-violations (get active-violations emp-violations))
            (total-violations (get total-violations emp-violations))
            (penalty-deduction (if (< (* active-violations u10) u50) (* active-violations u10) u50))
            (history-deduction (if (< (* (/ total-violations u4) u5) u25) (* (/ total-violations u4) u5) u25))
        )
        (- base-score (+ penalty-deduction history-deduction))
    )
)

;; Update employee policy violation tracking
(define-private (update-employee-policy-violations 
    (employee-id uint) 
    (policy-id uint) 
    (penalty uint) 
    (timestamp uint)
)
    (let
        (
            (current-violations (default-to 
                { violation-count: u0, last-violation-at: u0, total-penalty: u0 }
                (map-get? employee-policy-violations { employee-id: employee-id, policy-id: policy-id })
            ))
        )
        (map-set employee-policy-violations
            { employee-id: employee-id, policy-id: policy-id }
            {
                violation-count: (+ (get violation-count current-violations) u1),
                last-violation-at: timestamp,
                total-penalty: (+ (get total-penalty current-violations) penalty)
            }
        )
    )
)

;; =============================================================================
;; READ-ONLY FUNCTIONS
;; =============================================================================

;; Get policy details
(define-read-only (get-policy (policy-id uint))
    (map-get? policies { id: policy-id })
)

;; Get violation details
(define-read-only (get-violation (violation-id uint))
    (map-get? violations { id: violation-id })
)

;; Get employee violation summary
(define-read-only (get-employee-violations (employee-id uint))
    (map-get? employee-violations { employee-id: employee-id })
)

;; Get employee policy-specific violations
(define-read-only (get-employee-policy-violations (employee-id uint) (policy-id uint))
    (map-get? employee-policy-violations { employee-id: employee-id, policy-id: policy-id })
)

;; Check if user is HR admin
(define-read-only (is-hr-admin-check (user principal))
    (is-hr-admin user)
)

;; Get contract admin
(define-read-only (get-contract-admin)
    (var-get contract-admin)
)

;; Get policy counter
(define-read-only (get-policy-counter)
    (var-get policy-counter)
)

;; Get violation counter
(define-read-only (get-violation-counter)
    (var-get violation-counter)
)

;; Get system configuration
(define-read-only (get-system-config)
    {
        min-compliance-score: (var-get min-compliance-score),
        max-penalty-multiplier: (var-get max-penalty-multiplier),
        violation-decay-period: (var-get violation-decay-period)
    }
)

