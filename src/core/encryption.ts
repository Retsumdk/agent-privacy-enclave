import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';

export class EncryptionService {
  private algorithm = 'aes-256-cbc';
  private key: Buffer;

  constructor(masterKey: string) {
    // Generate a 32-byte key from the masterKey string
    this.key = scryptSync(masterKey, 'salt', 32);
  }

  encrypt(text: string): { iv: string; encryptedData: string } {
    const iv = randomBytes(16);
    const cipher = createCipheriv(this.algorithm, this.key, iv);
    let encrypted = cipher.update(text, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    return {
      iv: iv.toString('hex'),
      encryptedData: encrypted
    };
  }

  decrypt(encryptedData: string, iv: string): string {
    const decipher = createDecipheriv(this.algorithm, this.key, Buffer.from(iv, 'hex'));
    let decrypted = decipher.update(encryptedData, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
  }
}
