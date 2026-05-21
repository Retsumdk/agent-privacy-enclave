import { EncryptionService } from './encryption';
import { MaskingService } from './masking';
import { PolicyEngine } from './policy';
import { PrivacyScanner } from './scanner';
import { SecureSessionManager } from './session';
import { PIIField, EnclaveConfig, AuditLog, SensitivityLevel } from '../types';

export class AgentPrivacyEnclave {
  private encryption: EncryptionService;
  private masking: MaskingService;
  private policyEngine: PolicyEngine;
  private scanner: PrivacyScanner;
  private sessionManager: SecureSessionManager;
  private vault: Map<string, { 
    iv: string; 
    data: string; 
    type: string; 
    sensitivity: SensitivityLevel;
    createdAt: Date;
    metadata: Record<string, any>;
  }> = new Map();
  private auditLogs: AuditLog[] = [];

  constructor(config: EnclaveConfig) {
    this.encryption = new EncryptionService(config.masterKey);
    this.masking = new MaskingService();
    this.policyEngine = new PolicyEngine(config.defaultPolicy);
    this.scanner = new PrivacyScanner();
    this.sessionManager = new SecureSessionManager();
  }

  async storeRawText(id: string, text: string, actor: string, metadata: Record<string, any> = {}): Promise<void> {
    const findings = this.scanner.scan(text);
    if (findings.length === 0) {
      // If no PII found, store with LOW sensitivity
      await this.store(id, { type: 'name', value: text, sensitivity: 'LOW' }, actor, metadata);
    } else {
      // Use highest sensitivity found
      const risk = this.scanner.identifyRisk(text);
      await this.store(id, { type: 'name', value: text, sensitivity: risk }, actor, metadata);
    }
  }

  async retrieveViaSession(id: string, sessionId: string): Promise<string> {
    const session = this.sessionManager.validateSession(sessionId);
    if (!session) {
      throw new Error('Invalid or expired session');
    }
    return this.retrieve(id, session.actor, session.role);
  }

  createSession(actor: string, role: string): string {
    return this.sessionManager.createSession(actor, role);
  }

  getRiskProfile(text: string): { risk: SensitivityLevel; piiCount: number } {
    return {
      risk: this.scanner.identifyRisk(text),
      piiCount: this.scanner.scan(text).length
    };
  }

  redactContent(text: string): string {
    return this.scanner.redact(text);
  }

  async store(id: string, field: PIIField, actor: string, metadata: Record<string, any> = {}): Promise<void> {
    try {
      const encrypted = this.encryption.encrypt(field.value);
      this.vault.set(id, {
        iv: encrypted.iv,
        data: encrypted.encryptedData,
        type: field.type,
        sensitivity: field.sensitivity,
        createdAt: new Date(),
        metadata
      });
      this.logAudit('WRITE', id, actor, true);
    } catch (error) {
      this.logAudit('WRITE', id, actor, false);
      throw new Error(`Failed to store sensitive data: ${id}`);
    }
  }

  async storeBatch(items: Array<{ id: string; field: PIIField }>, actor: string): Promise<void> {
    for (const item of items) {
      await this.store(item.id, item.field, actor);
    }
  }

  async retrieve(id: string, actor: string, actorRole = 'agent'): Promise<string> {
    const record = this.vault.get(id);
    if (!record) {
      this.logAudit('READ', id, actor, false);
      throw new Error(`Record not found: ${id}`);
    }

    // Evaluate policy
    const decision = this.policyEngine.evaluate(record.sensitivity, actorRole);
    if (!decision.canRead) {
      this.logAudit('READ', id, actor, false);
      throw new Error(`Access denied for actor: ${actor} with role: ${actorRole}`);
    }

    // Check retention
    if (!this.policyEngine.isRetentionValid(record.createdAt)) {
      this.vault.delete(id);
      this.logAudit('READ', id, actor, false);
      throw new Error(`Data retention period expired for: ${id}`);
    }

    try {
      const decrypted = this.encryption.decrypt(record.data, record.iv);
      
      if (decision.mustMask) {
        const masked = this.masking.mask({ type: record.type as any, value: decrypted, sensitivity: record.sensitivity });
        this.logAudit('MASK', id, actor, true);
        return masked;
      }

      this.logAudit('READ', id, actor, true);
      return decrypted;
    } catch (error) {
      this.logAudit('READ', id, actor, false);
      throw new Error(`Failed to retrieve/decrypt data: ${id}`);
    }
  }

  async retrieveBatch(ids: string[], actor: string, actorRole = 'agent'): Promise<Record<string, string>> {
    const results: Record<string, string> = {};
    for (const id of ids) {
      try {
        results[id] = await this.retrieve(id, actor, actorRole);
      } catch (error) {
        results[id] = 'ERROR: ACCESS_DENIED_OR_EXPIRED';
      }
    }
    return results;
  }

  private logAudit(action: AuditLog['action'], field: string, actor: string, success: boolean) {
    this.auditLogs.push({
      timestamp: new Date(),
      action,
      field,
      actor,
      success
    });
  }

  getAuditLogs(actor: string, filter?: { action?: AuditLog['action']; field?: string }): AuditLog[] {
    let logs = this.auditLogs;
    if (filter?.action) logs = logs.filter(l => l.action === filter.action);
    if (filter?.field) logs = logs.filter(l => l.field === filter.field);
    return [...logs];
  }

  getMetadata(id: string, actor: string): Record<string, any> | null {
    const record = this.vault.get(id);
    if (!record) return null;
    this.logAudit('READ', id, actor, true);
    return { ...record.metadata };
  }

  clearVault() {
    this.vault.clear();
    this.auditLogs = [];
  }
}
