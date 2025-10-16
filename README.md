
## Overview

WorkSafe is a blockchain-based smart contract system for automated HR policy enforcement and compliance management. The system provides transparent, immutable, and automated workplace governance through two complementary smart contracts.

## System Architecture

### Core Components

1. **Workplace Policies Contract** (`workplace-policies.clar`)
   - Policy definition and management
   - Violation tracking and penalties
   - Automated enforcement mechanisms
   - Policy compliance scoring

2. **Employee Records Contract** (`employee-records.clar`)
   - Employee data management
   - Performance tracking
   - Compliance history
   - Access control and privacy

## Features

### Policy Management
- **Dynamic Policy Creation**: HR administrators can create and modify workplace policies
- **Automated Enforcement**: Smart contracts automatically detect and penalize policy violations
- **Compliance Scoring**: Real-time calculation of employee compliance scores
- **Violation History**: Immutable record of all policy violations and resolutions

### Employee Management
- **Secure Record Keeping**: Encrypted and secure storage of employee data
- **Performance Tracking**: Automated performance metrics and evaluations
- **Access Control**: Role-based access to sensitive employee information
- **Privacy Protection**: GDPR-compliant data handling with consent management

### Automation Features
- **Real-time Monitoring**: Continuous monitoring of workplace activities
- **Automated Penalties**: Immediate application of penalties for policy violations
- **Escalation Management**: Automatic escalation of serious violations
- **Compliance Reporting**: Automated generation of compliance reports

## Smart Contract Details

### Data Types

#### Policy Structure
```clarity
{
  id: uint,
  name: (string-ascii 100),
  description: (string-ascii 500),
  severity: uint, ; 1=low, 2=medium, 3=high, 4=critical
  penalty-amount: uint,
  active: bool,
  created-by: principal,
  created-at: uint
}
```

#### Employee Record Structure
```clarity
{
  id: uint,
  wallet: principal,
  name: (string-ascii 100),
  department: (string-ascii 50),
  position: (string-ascii 100),
  compliance-score: uint,
  total-violations: uint,
  active: bool,
  created-at: uint
}
```

#### Violation Structure
```clarity
{
  id: uint,
  employee-id: uint,
  policy-id: uint,
  description: (string-ascii 300),
  severity: uint,
  penalty-applied: uint,
  resolved: bool,
  created-at: uint,
  resolved-at: (optional uint)
}
```

## Key Functions

### Workplace Policies Contract

#### Administrative Functions
- `create-policy`: Create new workplace policy
- `update-policy`: Modify existing policy
- `deactivate-policy`: Disable policy
- `get-policy`: Retrieve policy details

#### Enforcement Functions
- `record-violation`: Log policy violation
- `resolve-violation`: Mark violation as resolved
- `calculate-penalty`: Determine penalty amount
- `get-violation-history`: Retrieve employee violations

#### Compliance Functions
- `get-compliance-score`: Calculate employee compliance
- `get-policy-violations`: Get violations by policy
- `generate-compliance-report`: Create compliance summary

### Employee Records Contract

#### Employee Management
- `register-employee`: Add new employee to system
- `update-employee`: Modify employee information
- `deactivate-employee`: Mark employee as inactive
- `get-employee`: Retrieve employee details

#### Access Control
- `set-permission`: Grant/revoke access permissions
- `check-permission`: Verify user access rights
- `update-role`: Change employee role

#### Data Management
- `update-compliance-score`: Modify compliance rating
- `add-performance-note`: Record performance feedback
- `get-employee-summary`: Comprehensive employee overview

## Security Features

### Access Control
- **Role-Based Permissions**: Different access levels for HR, managers, and employees
- **Multi-signature Requirements**: Critical operations require multiple approvals
- **Audit Trail**: Complete logging of all system interactions

### Data Protection
- **Encryption**: Sensitive data encrypted before storage
- **Privacy Controls**: Employee consent required for data access
- **Compliance**: GDPR and other regulatory compliance built-in

## Usage Examples

### Creating a Policy
```clarity
(contract-call? .workplace-policies create-policy
  "Attendance Policy"
  "Employees must maintain 95% attendance rate"
  u2  ; medium severity
  u100  ; penalty amount
)
```

### Recording a Violation
```clarity
(contract-call? .workplace-policies record-violation
  u1  ; employee-id
  u1  ; policy-id
  "Employee was late 3 times this week"
  u2  ; severity
)
```

### Registering an Employee
```clarity
(contract-call? .employee-records register-employee
  'SP1234567890ABCDEF
  "John Doe"
  "Engineering"
  "Senior Developer"
)
```

## Installation and Setup

### Prerequisites
- Clarinet CLI installed
- Stacks wallet for testing
- Node.js and npm

### Installation Steps

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd worksafe
   ```

2. **Install dependencies**
   ```bash
   npm install
   ```

3. **Check contract syntax**
   ```bash
   clarinet check
   ```

4. **Run tests**
   ```bash
   clarinet test
   ```

5. **Deploy to testnet**
   ```bash
   clarinet deploy --testnet
   ```

## Configuration

### Clarinet.toml
The project includes pre-configured settings for:
- Local development environment
- Testnet deployment
- Mainnet deployment (when ready)

### Environment Variables
Set the following environment variables:
- `HR_ADMIN_ADDRESS`: Principal address for HR administrator
- `SYSTEM_ADMIN_ADDRESS`: Principal address for system administrator
- `COMPLIANCE_THRESHOLD`: Minimum compliance score (default: 75)

## Testing

The project includes comprehensive tests for:
- Policy creation and management
- Employee registration and updates
- Violation recording and resolution
- Access control mechanisms
- Compliance calculations

Run tests with:
```bash
clarinet test
```

## Deployment

### Local Development
```bash
clarinet console
```

### Testnet Deployment
```bash
clarinet deploy --testnet
```

### Mainnet Deployment
```bash
clarinet deploy --mainnet
```

## API Reference

### Error Codes
- `u100`: Unauthorized access
- `u101`: Invalid input parameters
- `u102`: Employee not found
- `u103`: Policy not found
- `u104`: Violation already resolved
- `u105`: Insufficient permissions
- `u106`: Policy inactive
- `u107`: Employee inactive
- `u108`: Invalid severity level
- `u109`: Penalty calculation error
- `u110`: Data validation failed

### Events
The contracts emit events for:
- Policy creation/updates
- Employee registration/updates
- Violation recording/resolution
- Permission changes
- Compliance score updates

## Support and Documentation

For additional support and documentation:
- Check the `tests/` directory for usage examples
- Review the inline comments in contract files
- Consult the Clarity language documentation
- Join the Stacks community forums

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Ensure all tests pass
6. Submit a pull request

## Changelog

### v1.0.0
- Initial release
- Basic policy management
- Employee record system
- Violation tracking
- Compliance scoring

## Roadmap

### Future Features
- Integration with external HR systems
- Advanced analytics and reporting
- Mobile application interface
- Multi-organization support
- AI-powered policy recommendations