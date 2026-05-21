import { SensitivityLevel, PrivacyPolicy } from '../types';

export class PolicyEngine {
  private policies: Map<string, PrivacyPolicy> = new Map();

  constructor(defaultPolicy: PrivacyPolicy) {
    this.policies.set('default', defaultPolicy);
  }

  registerPolicy(name: string, policy: PrivacyPolicy): void {
    this.policies.set(name, policy);
  }

  evaluate(level: SensitivityLevel, actorRole: string): { canRead: boolean; mustMask: boolean } {
    // Role-based access control (RBAC) rules
    if (actorRole === 'admin') {
      return { canRead: true, mustMask: false };
    }

    if (actorRole === 'system' || actorRole === 'agent') {
      if (level === 'CRITICAL') {
        return { canRead: true, mustMask: true };
      }
      return { canRead: true, mustMask: level !== 'LOW' };
    }

    if (actorRole === 'guest') {
      return {
        canRead: level === 'LOW',
        mustMask: true
      };
    }

    return { canRead: false, mustMask: true };
  }

  isRetentionValid(createdAt: Date, policyName = 'default'): boolean {
    const policy = this.policies.get(policyName) || this.policies.get('default')!;
    if (!policy.retentionDays) return true;

    const expiryDate = new Date(createdAt);
    expiryDate.setDate(expiryDate.getDate() + policy.retentionDays);
    return new Date() < expiryDate;
  }
}
