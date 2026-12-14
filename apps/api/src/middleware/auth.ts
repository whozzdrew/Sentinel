import type { DatabaseSync } from 'node:sqlite';
import type { NextFunction, Request, Response } from 'express';
import type { OrganizationRole } from '@sentinel/types';
import { generateId, verifyJwt } from '../security/crypto.js';

export interface AuthContext {
  userId: string;
  email: string;
  name: string;
  organizationId: string;
  role: OrganizationRole;
}

declare global {
  namespace Express {
    interface Request {
      auth?: AuthContext;
    }
  }
}

export function createAuthMiddleware(db: DatabaseSync) {
  return (req: Request, res: Response, next: NextFunction) => {
    let token: string | undefined;
    const authHeader = req.headers.authorization;
    if (authHeader?.startsWith('Bearer ')) {
      token = authHeader.slice(7);
    } else if (req.headers.cookie) {
      const match = req.headers.cookie
        .split(';')
        .map((c) => c.trim())
        .find((c) => c.startsWith('sentinel_session='));
      if (match) token = decodeURIComponent(match.slice('sentinel_session='.length));
    }

    if (!token) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }

    const payload = verifyJwt(token);
    if (!payload) {
      res.status(401).json({ error: 'Invalid or expired session token' });
      return;
    }

    const row = db
      .prepare(
        `SELECT u.id, u.email, u.name, m.organization_id, m.role
         FROM users u
         JOIN organization_members m ON m.user_id = u.id
         WHERE u.id = ? AND m.organization_id = ?`
      )
      .get(payload.sub, payload.orgId) as
      | {
          id: string;
          email: string;
          name: string;
          organization_id: string;
          role: OrganizationRole;
        }
      | undefined;

    if (!row) {
      res.status(401).json({ error: 'Session no longer valid' });
      return;
    }

    req.auth = {
      userId: row.id,
      email: row.email,
      name: row.name,
      organizationId: row.organization_id,
      role: row.role,
    };
    next();
  };
}

export function requireRole(allowed: OrganizationRole[]) {
  return (req: Request, res: Response, next: NextFunction) => {
    if (!req.auth || !allowed.includes(req.auth.role)) {
      res.status(403).json({ error: 'Insufficient permissions for this action' });
      return;
    }
    next();
  };
}

export function recordAuditLog(
  db: DatabaseSync,
  params: {
    organizationId: string;
    userId?: string;
    userEmail?: string;
    action: string;
    resourceType: string;
    resourceId?: string;
    metadata?: Record<string, unknown>;
    ipAddress?: string;
  }
) {
  db.prepare(
    `INSERT INTO audit_logs (id, organization_id, user_id, user_email, action, resource_type, resource_id, metadata, ip_address, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    generateId('aud'),
    params.organizationId,
    params.userId ?? null,
    params.userEmail ?? null,
    params.action,
    params.resourceType,
    params.resourceId ?? null,
    params.metadata ? JSON.stringify(params.metadata) : null,
    params.ipAddress ?? null,
    new Date().toISOString()
  );
}
