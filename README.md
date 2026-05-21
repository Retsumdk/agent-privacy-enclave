# Agent Privacy Enclave

Secure data processing layer for AI agents to work on sensitive information without exposure.

## Overview

The Agent Privacy Enclave provides a secure, auditable, and policy-governed environment for handling Personally Identifiable Information (PII) and other sensitive data within autonomous agent workflows. It ensures that agents can process necessary data while minimizing the risk of exposure through masking, encryption, and strict access controls.

## Features

- **Automated PII Scanning**: Detects emails, phone numbers, SSNs, and credit cards using regex patterns.
- **Robust Masking Service**: Intelligent masking for various data types (emails, names, phone numbers, etc.).
- **Military-Grade Encryption**: AES-256-CBC encryption for all stored sensitive data at rest.
- **RBAC Policy Engine**: Granular access control based on actor roles (Admin, System, Agent, Guest).
- **Secure Session Management**: Ephemeral sessions for controlled access to sensitive data.
- **Audit Logging**: Comprehensive logs of all data access and modifications.
- **Retention Management**: Automatic data expiration based on configurable policies.

## Installation

```bash
bun install
```

## Usage

### Basic Setup

```typescript
import { AgentPrivacyEnclave } from './src';

const enclave = new AgentPrivacyEnclave({
  masterKey: process.env.ENCLAVE_MASTER_KEY,
  defaultPolicy: {
    level: 'MEDIUM',
    allowMasked: true,
    retentionDays: 30
  }
});
```

### Storing and Retrieving Data

```typescript
// Store sensitive email
await enclave.store("user-123", { 
  type: "email", 
  value: "user@example.com", 
  sensitivity: "HIGH" 
}, "system-actor");

// Retrieve for an agent (returns masked)
const masked = await enclave.retrieve("user-123", "agent-actor", "agent");
// Result: u***@example.com

// Retrieve for an admin (returns clear text)
const clear = await enclave.retrieve("user-123", "admin-actor", "admin");
// Result: user@example.com
```

### Content Redaction

```typescript
const raw = "My email is bob@example.com";
const clean = enclave.redactContent(raw);
// Result: "My email is b***@example.com"
```

## Architecture

The enclave is built as a modular system:
1. **Core Enclave**: Coordinates storage, retrieval, and auditing.
2. **Encryption**: Handles low-level cryptographic operations.
3. **Masking**: Transformation logic for data anonymization.
4. **Policy Engine**: Evaluates access rights and retention.
5. **Scanner**: Identifies PII patterns in raw text.
6. **Session Manager**: Manages ephemeral access tokens.

## Security Considerations

- Always store the `masterKey` securely (e.g., in environment variables or a vault).
- Use the lowest sensitivity level necessary for each field.
- Regularly audit the logs produced by the enclave.

## License

MIT
