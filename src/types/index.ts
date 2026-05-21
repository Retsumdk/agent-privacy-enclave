export type SensitivityLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface PrivacyPolicy {
  level: SensitivityLevel;
  allowMasked: boolean;
  retentionDays?: number;
}

export interface EnclaveConfig {
  masterKey: string;
  defaultPolicy: PrivacyPolicy;
}

export interface PIIField {
  type: 'email' | 'name' | 'phone' | 'ssn' | 'credit_card' | 'address';
  value: string;
  sensitivity: SensitivityLevel;
}

export interface AuditLog {
  timestamp: Date;
  action: 'READ' | 'WRITE' | 'MASK' | 'ENCRYPT' | 'DECRYPT';
  field: string;
  actor: string;
  success: boolean;
}
