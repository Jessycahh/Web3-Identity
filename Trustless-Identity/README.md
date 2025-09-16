# Autonomous Identity Network (AIN) Smart Contract

## Overview

The Autonomous Identity Network (AIN) is a decentralized Web3 identity management system built on the Stacks blockchain. It enables complete user control over digital identities without relying on centralized identity providers. The system features cryptographically secure identity creation, peer-to-peer credential verification, granular access delegation, community trust scoring, and emergency recovery mechanisms.

## Features

- **Decentralized Identity Management**: Users maintain full control over their digital identities
- **Self-Sovereign Credentials**: Issue and manage verifiable claims about yourself
- **Third-Party Verification**: Allow trusted parties to verify your credentials
- **Access Delegation**: Grant specific permissions to other users temporarily
- **Community Trust System**: Peer-reviewed trust scoring mechanism
- **Emergency Recovery**: Set trusted contacts for account recovery
- **Complete Audit Trail**: All actions are logged for transparency
- **Cross-Platform Interoperability**: Designed for integration across platforms

## Core Components

### Identity Registry
Each user's identity contains:
- Active status flag
- Display name (up to 64 characters)
- Registration and last update timestamps
- Optional recovery contact
- Community trust rating
- Verification level

### Credential System
Credentials support:
- Self-attested claims
- Third-party verification with expiration
- Categorical organization
- Verification notes and metadata
- Revocation capabilities

### Access Delegation
Delegation features include:
- Granular permission control (up to 10 permissions per delegation)
- Time-bound access (maximum 365 days)
- Transferable delegation options
- Context descriptions
- Easy revocation

### Trust System
Community-driven trust mechanism:
- Peer rating system
- Trust score modifications
- Identity verification levels
- Reputation tracking

## Constants and Limits

- Maximum text length: 256 characters
- Maximum permissions per delegation: 10
- Credential validity period: 48 hours (2,880 blocks)
- Maximum delegation duration: 365 days (52,560 blocks)
- Standard delegation duration: 60 days (8,760 blocks)

## Public Functions

### Identity Management

#### `create-identity`
```clarity
(create-identity (preferred-name (string-ascii 64)))
```
Creates a new identity with the specified display name. Each address can only have one identity.

#### `update-display-name`
```clarity
(update-display-name (new-name (string-ascii 64)))
```
Updates the display name for an existing identity.

#### `deactivate-identity`
```clarity
(deactivate-identity)
```
Deactivates the user's identity (soft delete). The identity remains in the system but is marked as inactive.

### Credential Management

#### `issue-self-credential`
```clarity
(issue-self-credential (credential-category (string-ascii 32)) (claim-data (string-ascii 256)))
```
Issues a self-attested credential. The credential is initially unverified until a third party verifies it.

#### `verify-credential`
```clarity
(verify-credential (holder-address principal) (credential-category (string-ascii 32)) (verification-notes (string-ascii 256)))
```
Verifies another user's credential. Sets an expiration time of 48 hours from verification.

#### `revoke-credential`
```clarity
(revoke-credential (credential-category (string-ascii 32)))
```
Permanently removes a credential from the system.

### Access Delegation

#### `grant-access-delegation`
```clarity
(grant-access-delegation (delegate-address principal) (permitted-actions (list 10 (string-ascii 32))) (duration-blocks uint) (is-transferable bool) (delegation-context (string-ascii 256)))
```
Grants specific permissions to another user for a specified duration.

#### `revoke-access-delegation`
```clarity
(revoke-access-delegation (delegate-address principal))
```
Revokes an existing access delegation.

### Recovery and Trust

#### `set-recovery-contact`
```clarity
(set-recovery-contact (recovery-address principal))
```
Sets an emergency recovery contact for account recovery purposes.

#### `increase-trust-rating`
```clarity
(increase-trust-rating (target-address principal))
```
Increases another user's trust rating by 1 point.

#### `decrease-trust-rating`
```clarity
(decrease-trust-rating (target-address principal))
```
Decreases another user's trust rating by 1 point (minimum 0).

## Read-Only Functions

### `get-user-profile`
Returns complete profile information for a specified user.

### `get-credential-info`
Retrieves details about a specific credential.

### `get-delegation-details`
Returns information about a delegation arrangement.

### `check-identity-exists`
Checks if an identity exists and is active.

### `get-trust-score`
Returns the current trust score for a user.

### `get-verification-level`
Returns the verification level for a user.

## Error Codes

- `u100`: ERR-UNAUTHORIZED-ACCESS
- `u101`: ERR-IDENTITY-ALREADY-EXISTS
- `u102`: ERR-IDENTITY-NOT-FOUND
- `u103`: ERR-CREDENTIAL-NOT-FOUND
- `u104`: ERR-INVALID-VERIFIER
- `u105`: ERR-CREDENTIAL-EXPIRED
- `u106`: ERR-DELEGATION-TARGET-INVALID
- `u107`: ERR-TEXT-TOO-LONG
- `u108`: ERR-BLOCK-INFO-UNAVAILABLE
- `u109`: ERR-DELEGATION-EXPIRED
- `u110`: ERR-INVALID-PARAMETERS

## Usage Examples

### Creating an Identity
```clarity
(contract-call? .ain-contract create-identity "Alice Developer")
```

### Issuing a Self-Credential
```clarity
(contract-call? .ain-contract issue-self-credential "email" "alice@example.com")
```

### Verifying Someone's Credential
```clarity
(contract-call? .ain-contract verify-credential 'SP123...ABC "email" "Verified via email confirmation")
```

### Granting Access Delegation
```clarity
(contract-call? .ain-contract grant-access-delegation 'SP456...DEF (list "read-profile" "update-status") u8760 false "Temporary project access")
```

## Security Considerations

1. **Identity Uniqueness**: Each principal can only have one identity
2. **Credential Expiration**: Third-party verifications automatically expire after 48 hours
3. **Delegation Limits**: Maximum delegation duration is capped at 365 days
4. **Input Validation**: All text inputs are validated for length and format
5. **Access Control**: Only identity owners can modify their own data
6. **Audit Trail**: All actions are logged with timestamps and actor information

## System Architecture

The contract uses four main data maps:
1. **user-identity-registry**: Stores user profile data
2. **digital-credential-store**: Manages credentials and verifications
3. **access-delegation-registry**: Handles permission delegations
4. **protocol-activity-log**: Maintains audit trail

## Deployment

The contract initializes with a system administrator identity that has maximum trust rating (1000) and verification level (5). The deploying address becomes the contract administrator.

## Integration

This contract is designed for integration with:
- Web3 applications requiring identity verification
- DeFi platforms needing KYC/AML compliance
- Social platforms requiring reputation systems
- Enterprise systems needing access control
- Cross-chain identity solutions