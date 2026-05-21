import { PIIField, SensitivityLevel } from '../types';

export class PrivacyScanner {
  private patterns = {
    email: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
    phone: /(\+?\d{1,2}\s?)?(\(?\d{3}\)?[\s.-]?)?\d{3}[\s.-]?\d{4}/g,
    ssn: /\b\d{3}-\d{2}-\d{4}\b/g,
    credit_card: /\b(?:\d[ -]*?){13,16}\b/g,
    ipv4: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g
  };

  scan(text: string): PIIField[] {
    const findings: PIIField[] = [];

    // Scan for emails
    const emails = text.match(this.patterns.email) || [];
    emails.forEach(email => {
      findings.push({ type: 'email', value: email, sensitivity: 'MEDIUM' });
    });

    // Scan for phones
    const phones = text.match(this.patterns.phone) || [];
    phones.forEach(phone => {
      findings.push({ type: 'phone', value: phone, sensitivity: 'MEDIUM' });
    });

    // Scan for SSNs
    const ssns = text.match(this.patterns.ssn) || [];
    ssns.forEach(ssn => {
      findings.push({ type: 'ssn', value: ssn, sensitivity: 'CRITICAL' });
    });

    // Scan for Credit Cards
    const cards = text.match(this.patterns.credit_card) || [];
    cards.forEach(card => {
      // Basic Luhn check could be added here for higher accuracy
      findings.push({ type: 'credit_card', value: card, sensitivity: 'HIGH' });
    });

    return findings;
  }

  redact(text: string, maskChar = '*'): string {
    let redacted = text;
    
    redacted = redacted.replace(this.patterns.email, (match) => {
      const parts = match.split('@');
      return parts[0][0] + maskChar.repeat(parts[0].length - 1) + '@' + parts[1];
    });

    redacted = redacted.replace(this.patterns.phone, (match) => {
      return match.slice(0, -4).replace(/\d/g, maskChar) + match.slice(-4);
    });

    redacted = redacted.replace(this.patterns.ssn, '***-**-****');
    
    redacted = redacted.replace(this.patterns.credit_card, (match) => {
      const clean = match.replace(/\D/g, '');
      return '****-****-****-' + clean.slice(-4);
    });

    return redacted;
  }

  identifyRisk(text: string): SensitivityLevel {
    const findings = this.scan(text);
    if (findings.some(f => f.sensitivity === 'CRITICAL')) return 'CRITICAL';
    if (findings.some(f => f.sensitivity === 'HIGH')) return 'HIGH';
    if (findings.some(f => f.sensitivity === 'MEDIUM')) return 'MEDIUM';
    return 'LOW';
  }
}
