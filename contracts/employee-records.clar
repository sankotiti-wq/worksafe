;; WorkSafe - Employee Records Contract
;; Secure employee data management and compliance tracking

;; =============================================================================
;; ERROR CONSTANTS
;; =============================================================================

(define-constant ERR-UNAUTHORIZED (err u100))
(define-constant ERR-INVALID-PARAMS (err u101))
(define-constant ERR-EMPLOYEE-NOT-FOUND (err u102))
(define-constant ERR-ALREADY-EXISTS (err u103))
(define-constant ERR-INSUFFICIENT-PERMISSIONS (err u105))
(define-constant ERR-EMPLOYEE-INACTIVE (err u107))
(define-constant ERR-DATA-VALIDATION-FAILED (err u109))
(define-constant ERR-ACCESS-DENIED (err u111))
(define-constant ERR-ROLE-NOT-FOUND (err u112))
(define-constant ERR-INVALID-ROLE (err u113))
(define-constant ERR-CONSENT-REQUIRED (err u114))
(define-constant ERR-DATA-LOCKED (err u115))

;; =============================================================================
;; DATA VARIABLES
;; =============================================================================

;; Contract admin (deployer by default)
(define-data-var contract-admin principal tx-sender)

;; Employee counter
(define-data-var employee-counter uint u0)

;; Performance note counter
(define-data-var note-counter uint u0)

;; System configuration
(define-data-var data-retention-period uint u31536000) ;; 1 year in seconds
(define-data-var max-performance-notes uint u50)
(define-data-var privacy-enabled bool true)

;; =============================================================================
;; DATA MAPS
;; =============================================================================

;; Employee records
(define-map employees
    { id: uint }
    {
        wallet: principal,
        name: (string-ascii 100),
        department: (string-ascii 50),
        position: (string-ascii 100),
        employee-level: uint, ;; 1=entry, 2=mid, 3=senior, 4=lead, 5=executive
        hire-date: uint,
        active: bool,
        compliance-score: uint,
        total-violations: uint,
        last-review-date: uint,
        created-at: uint,
        updated-at: uint,
        created-by: principal
    }
)

;; Employee wallet to ID mapping
(define-map employee-wallet-mapping
    { wallet: principal }
    { employee-id: uint, active: bool }
)

;; Performance notes
(define-map performance-notes
    { id: uint }
    {
        employee-id: uint,
        note-type: uint, ;; 1=commendation, 2=improvement, 3=warning, 4=disciplinary
        title: (string-ascii 100),
        content: (string-ascii 500),
        severity: uint, ;; 1=low, 2=medium, 3=high, 4=critical
        author: principal,
        private: bool,
        created-at: uint,
        expires-at: (optional uint)
    }
)

;; Employee permissions and roles
(define-map employee-roles
    { employee-id: uint }
    {
        role: (string-ascii 30), ;; employee, manager, hr-admin, director
        permissions: (list 10 (string-ascii 20)),
        assigned-by: principal,
        assigned-at: uint,
        active: bool
    }
)

;; Access control for sensitive data
(define-map data-access-permissions
    { requester: principal, employee-id: uint }
    {
        granted: bool,
        granted-by: principal,
        granted-at: uint,
        expires-at: uint,
        access-type: (string-ascii 20) ;; "read", "write", "admin"
    }
)

;; Employee consent for data processing
(define-map employee-consent
    { employee-id: uint }
    {
        data-processing: bool,
        performance-tracking: bool,
        compliance-monitoring: bool,
        third-party-sharing: bool,
        consent-date: uint,
        updated-at: uint
    }
)

;; Department structure
(define-map departments
    { name: (string-ascii 50) }
    {
        head: (optional uint), ;; employee-id of department head
        budget: uint,
        employee-count: uint,
        active: bool,
        created-at: uint
    }
)

;; HR Admin permissions
(define-map hr-admins
    { admin: principal }
    { active: bool, added-at: uint }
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

;; Check if caller has admin privileges
(define-private (has-admin-privileges)
    (or (is-contract-admin) (is-hr-admin tx-sender))
)

;; Check if user can access employee data
(define-private (can-access-employee-data (employee-id uint) (access-type (string-ascii 20)))
    (let
        (
            (employee (unwrap! (map-get? employees { id: employee-id }) false))
            (permission (map-get? data-access-permissions { requester: tx-sender, employee-id: employee-id }))
            (consent (map-get? employee-consent { employee-id: employee-id }))
        )
        (or
            ;; Admin access
            (has-admin-privileges)
            ;; Self access
            (is-eq tx-sender (get wallet employee))
            ;; Granted access
            (and 
                (is-some permission)
                (get granted (unwrap-panic permission))
                (> (get expires-at (unwrap-panic permission)) burn-block-height)
                (is-eq access-type (get access-type (unwrap-panic permission)))
            )
            ;; Department head access
            (is-department-head-for-employee tx-sender employee-id)
        )
    )
)

;; Check if user is department head for employee
(define-private (is-department-head-for-employee (user principal) (employee-id uint))
    (let
        (
            (employee (unwrap! (map-get? employees { id: employee-id }) false))
            (department (map-get? departments { name: (get department employee) }))
            (user-employee-mapping (map-get? employee-wallet-mapping { wallet: user }))
        )
        (and
            (is-some department)
            (is-some user-employee-mapping)
            (is-some (get head (unwrap-panic department)))
            (is-eq (unwrap-panic (get head (unwrap-panic department))) 
                   (get employee-id (unwrap-panic user-employee-mapping)))
        )
    )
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
;; EMPLOYEE MANAGEMENT FUNCTIONS
;; =============================================================================

;; Register new employee
(define-public (register-employee
    (wallet principal)
    (name (string-ascii 100))
    (department (string-ascii 50))
    (position (string-ascii 100))
    (employee-level uint)
)
    (let
        (
            (employee-id (+ (var-get employee-counter) u1))
            (current-time burn-block-height)
            (existing-mapping (map-get? employee-wallet-mapping { wallet: wallet }))
        )
        (begin
            ;; Validation
            (asserts! (has-admin-privileges) ERR-UNAUTHORIZED)
            (asserts! (> (len name) u0) ERR-INVALID-PARAMS)
            (asserts! (> (len department) u0) ERR-INVALID-PARAMS)
            (asserts! (> (len position) u0) ERR-INVALID-PARAMS)
            (asserts! (and (>= employee-level u1) (<= employee-level u5)) ERR-INVALID-PARAMS)
            (asserts! (is-none existing-mapping) ERR-ALREADY-EXISTS)
            
            ;; Create employee record
            (map-set employees
                { id: employee-id }
                {
                    wallet: wallet,
                    name: name,
                    department: department,
                    position: position,
                    employee-level: employee-level,
                    hire-date: current-time,
                    active: true,
                    compliance-score: u100,
                    total-violations: u0,
                    last-review-date: current-time,
                    created-at: current-time,
                    updated-at: current-time,
                    created-by: tx-sender
                }
            )
            
            ;; Create wallet mapping
            (map-set employee-wallet-mapping
                { wallet: wallet }
                { employee-id: employee-id, active: true }
            )
            
            ;; Set default role
            (map-set employee-roles
                { employee-id: employee-id }
                {
                    role: "employee",
                    permissions: (list "read-own-data" "update-consent"),
                    assigned-by: tx-sender,
                    assigned-at: current-time,
                    active: true
                }
            )
            
            ;; Set default consent
            (map-set employee-consent
                { employee-id: employee-id }
                {
                    data-processing: true,
                    performance-tracking: true,
                    compliance-monitoring: true,
                    third-party-sharing: false,
                    consent-date: current-time,
                    updated-at: current-time
                }
            )
            
            ;; Update department employee count
            (update-department-employee-count department 1)
            
            ;; Update counter
            (var-set employee-counter employee-id)
            
            (ok employee-id)
        )
    )
)

;; Update employee information
(define-public (update-employee
    (employee-id uint)
    (name (string-ascii 100))
    (department (string-ascii 50))
    (position (string-ascii 100))
    (employee-level uint)
)
    (let
        (
            (employee (unwrap! (map-get? employees { id: employee-id }) ERR-EMPLOYEE-NOT-FOUND))
            (current-time burn-block-height)
            (old-department (get department employee))
        )
        (begin
            ;; Validation
            (asserts! (has-admin-privileges) ERR-UNAUTHORIZED)
            (asserts! (> (len name) u0) ERR-INVALID-PARAMS)
            (asserts! (> (len department) u0) ERR-INVALID-PARAMS)
            (asserts! (> (len position) u0) ERR-INVALID-PARAMS)
            (asserts! (and (>= employee-level u1) (<= employee-level u5)) ERR-INVALID-PARAMS)
            (asserts! (get active employee) ERR-EMPLOYEE-INACTIVE)
            
            ;; Update employee record
            (map-set employees
                { id: employee-id }
                (merge employee {
                    name: name,
                    department: department,
                    position: position,
                    employee-level: employee-level,
                    updated-at: current-time
                })
            )
            
            ;; Update department counts if department changed
            (if (not (is-eq old-department department))
                (begin
                    (update-department-employee-count old-department -1)
                    (update-department-employee-count department 1)
                )
                true
            )
            
            (ok true)
        )
    )
)

;; Deactivate employee
(define-public (deactivate-employee (employee-id uint))
    (let
        (
            (employee (unwrap! (map-get? employees { id: employee-id }) ERR-EMPLOYEE-NOT-FOUND))
            (current-time burn-block-height)
        )
        (begin
            (asserts! (has-admin-privileges) ERR-UNAUTHORIZED)
            (asserts! (get active employee) ERR-EMPLOYEE-INACTIVE)
            
            ;; Deactivate employee
            (map-set employees
                { id: employee-id }
                (merge employee { active: false, updated-at: current-time })
            )
            
            ;; Deactivate wallet mapping
            (map-set employee-wallet-mapping
                { wallet: (get wallet employee) }
                { employee-id: employee-id, active: false }
            )
            
            ;; Update department count
            (update-department-employee-count (get department employee) -1)
            
            (ok true)
        )
    )
)

;; Update employee compliance score
(define-public (update-compliance-score (employee-id uint) (score uint))
    (let
        (
            (employee (unwrap! (map-get? employees { id: employee-id }) ERR-EMPLOYEE-NOT-FOUND))
            (current-time burn-block-height)
        )
        (begin
            (asserts! (has-admin-privileges) ERR-UNAUTHORIZED)
            (asserts! (<= score u100) ERR-INVALID-PARAMS)
            (asserts! (get active employee) ERR-EMPLOYEE-INACTIVE)
            
            (map-set employees
                { id: employee-id }
                (merge employee {
                    compliance-score: score,
                    updated-at: current-time
                })
            )
            
            (ok true)
        )
    )
)

;; =============================================================================
;; PERFORMANCE MANAGEMENT FUNCTIONS
;; =============================================================================

;; Add performance note
(define-public (add-performance-note
    (employee-id uint)
    (note-type uint)
    (title (string-ascii 100))
    (content (string-ascii 500))
    (severity uint)
    (private bool)
    (expires-days (optional uint))
)
    (let
        (
            (note-id (+ (var-get note-counter) u1))
            (current-time burn-block-height)
            (expires-at (if (is-some expires-days)
                (some (+ current-time (* (unwrap-panic expires-days) u144))) ;; ~1 day in blocks
                none
            ))
        )
        (begin
            ;; Validation
            (asserts! (can-access-employee-data employee-id "write") ERR-ACCESS-DENIED)
            (asserts! (and (>= note-type u1) (<= note-type u4)) ERR-INVALID-PARAMS)
            (asserts! (> (len title) u0) ERR-INVALID-PARAMS)
            (asserts! (> (len content) u0) ERR-INVALID-PARAMS)
            (asserts! (and (>= severity u1) (<= severity u4)) ERR-INVALID-PARAMS)
            
            ;; Store performance note
            (map-set performance-notes
                { id: note-id }
                {
                    employee-id: employee-id,
                    note-type: note-type,
                    title: title,
                    content: content,
                    severity: severity,
                    author: tx-sender,
                    private: private,
                    created-at: current-time,
                    expires-at: expires-at
                }
            )
            
            ;; Update counter
            (var-set note-counter note-id)
            
            (ok note-id)
        )
    )
)

;; =============================================================================
;; CONSENT AND PRIVACY FUNCTIONS
;; =============================================================================

;; Update employee consent
(define-public (update-employee-consent
    (employee-id uint)
    (data-processing bool)
    (performance-tracking bool)
    (compliance-monitoring bool)
    (third-party-sharing bool)
)
    (let
        (
            (employee (unwrap! (map-get? employees { id: employee-id }) ERR-EMPLOYEE-NOT-FOUND))
            (current-time burn-block-height)
        )
        (begin
            ;; Only employee themselves or admin can update consent
            (asserts! (or 
                (is-eq tx-sender (get wallet employee))
                (has-admin-privileges)
            ) ERR-ACCESS-DENIED)
            
            (map-set employee-consent
                { employee-id: employee-id }
                {
                    data-processing: data-processing,
                    performance-tracking: performance-tracking,
                    compliance-monitoring: compliance-monitoring,
                    third-party-sharing: third-party-sharing,
                    consent-date: current-time,
                    updated-at: current-time
                }
            )
            
            (ok true)
        )
    )
)

;; =============================================================================
;; HELPER FUNCTIONS
;; =============================================================================

;; Update department employee count
(define-private (update-department-employee-count (department-name (string-ascii 50)) (change int))
    (let
        (
            (department (default-to 
                { head: none, budget: u0, employee-count: u0, active: true, created-at: burn-block-height }
                (map-get? departments { name: department-name })
            ))
            (new-count (if (>= change 0)
                (+ (get employee-count department) (to-uint change))
                (if (>= (get employee-count department) (to-uint (- 0 change)))
                    (- (get employee-count department) (to-uint (- 0 change)))
                    u0
                )
            ))
        )
        (map-set departments
            { name: department-name }
            (merge department { employee-count: new-count })
        )
    )
)

;; =============================================================================
;; READ-ONLY FUNCTIONS
;; =============================================================================

;; Get employee details
(define-read-only (get-employee (employee-id uint))
    (let
        (
            (employee (map-get? employees { id: employee-id }))
            (consent (map-get? employee-consent { employee-id: employee-id }))
        )
        (if (and (is-some employee) (can-access-employee-data employee-id "read"))
            employee
            none
        )
    )
)

;; Get employee by wallet
(define-read-only (get-employee-by-wallet (wallet principal))
    (let
        (
            (mapping (map-get? employee-wallet-mapping { wallet: wallet }))
        )
        (if (is-some mapping)
            (get-employee (get employee-id (unwrap-panic mapping)))
            none
        )
    )
)

;; Get employee consent
(define-read-only (get-employee-consent (employee-id uint))
    (if (can-access-employee-data employee-id "read")
        (map-get? employee-consent { employee-id: employee-id })
        none
    )
)

;; Get performance note
(define-read-only (get-performance-note (note-id uint))
    (let
        (
            (note (map-get? performance-notes { id: note-id }))
        )
        (if (and (is-some note) 
                 (can-access-employee-data (get employee-id (unwrap-panic note)) "read")
                 (or (not (get private (unwrap-panic note))) (has-admin-privileges)))
            note
            none
        )
    )
)

;; Get department info
(define-read-only (get-department (department-name (string-ascii 50)))
    (map-get? departments { name: department-name })
)

;; Get employee role
(define-read-only (get-employee-role (employee-id uint))
    (if (can-access-employee-data employee-id "read")
        (map-get? employee-roles { employee-id: employee-id })
        none
    )
)

;; Check if user is HR admin
(define-read-only (is-hr-admin-check (user principal))
    (is-hr-admin user)
)

;; Get contract admin
(define-read-only (get-contract-admin)
    (var-get contract-admin)
)

;; Get employee counter
(define-read-only (get-employee-counter)
    (var-get employee-counter)
)

;; Get note counter
(define-read-only (get-note-counter)
    (var-get note-counter)
)

;; Get system configuration
(define-read-only (get-system-config)
    {
        data-retention-period: (var-get data-retention-period),
        max-performance-notes: (var-get max-performance-notes),
        privacy-enabled: (var-get privacy-enabled)
    }
)

