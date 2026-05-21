import { PIIField } from '../types';

export class MaskingService {
  mask(field: PIIField): string {
    switch (field.type) {
      case 'email':
        return this.maskEmail(field.value);
      case 'name':
        return this.maskName(field.value);
      case 'phone':
        return this.maskPhone(field.value);
      case 'ssn':
        return '***-**-****';
      case 'credit_card':
        return `****-****-****-${field.value.slice(-4)}`;
      case 'address':
        return this.maskAddress(field.value);
      default:
        return '********';
    }
  }

  private maskEmail(email: string): string {
    const [user, domain] = email.split('@');
    if (!user || !domain) return '***@***.***';
    const maskedUser = user[0] + '***' + user[user.length - 1];
    return `${maskedUser}@${domain}`;
  }

  private maskName(name: string): string {
    const parts = name.split(' ');
    return parts.map(part => part[0] + '*'.repeat(part.length - 1)).join(' ');
  }

  private maskPhone(phone: string): string {
    const cleaned = phone.replace(/\D/g, '');
    if (cleaned.length < 4) return '***-***-****';
    return `***-***-${cleaned.slice(-4)}`;
  }

  private maskAddress(address: string): string {
    const parts = address.split(',');
    if (parts.length < 2) return '***, ***';
    const cityState = parts.slice(1).join(',').trim();
    return `***, ${cityState}`;
  }
}
