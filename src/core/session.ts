import { randomUUID } from 'node:crypto';

export interface SessionInfo {
  id: string;
  actor: string;
  role: string;
  expiresAt: Date;
  metadata: Record<string, any>;
}

export class SecureSessionManager {
  private sessions: Map<string, SessionInfo> = new Map();
  private sessionTTL: number;

  constructor(defaultTTLMinutes = 30) {
    this.sessionTTL = defaultTTLMinutes * 60 * 1000;
  }

  createSession(actor: string, role: string, metadata: Record<string, any> = {}): string {
    const id = randomUUID();
    const expiresAt = new Date(Date.now() + this.sessionTTL);
    this.sessions.set(id, { id, actor, role, expiresAt, metadata });
    return id;
  }

  validateSession(sessionId: string): SessionInfo | null {
    const session = this.sessions.get(sessionId);
    if (!session) return null;

    if (new Date() > session.expiresAt) {
      this.sessions.delete(sessionId);
      return null;
    }

    // Slide expiration window
    session.expiresAt = new Date(Date.now() + this.sessionTTL);
    return session;
  }

  terminateSession(sessionId: string): void {
    this.sessions.delete(sessionId);
  }

  cleanupExpiredSessions(): number {
    let count = 0;
    const now = new Date();
    for (const [id, session] of this.sessions) {
      if (now > session.expiresAt) {
        this.sessions.delete(id);
        count++;
      }
    }
    return count;
  }

  getActorRole(sessionId: string): string | null {
    const session = this.validateSession(sessionId);
    return session ? session.role : null;
  }

  updateSessionMetadata(sessionId: string, metadata: Record<string, any>): boolean {
    const session = this.validateSession(sessionId);
    if (!session) return false;
    session.metadata = { ...session.metadata, ...metadata };
    return true;
  }
}
