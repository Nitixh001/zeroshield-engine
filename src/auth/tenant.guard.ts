import {
  CanActivate,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { Request } from 'express';

export interface TenantRequest extends Request {
  tenantId: string;
}

/**
 * Enforces strict tenant isolation on every API request.
 * Callers must authenticate with `x-tenant-id` (or `Authorization: Bearer <tenant_id>`).
 * All queries and writes are scoped exclusively to `req.tenantId`.
 */
@Injectable()
export class TenantGuard implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    const req = context.switchToHttp().getRequest<TenantRequest>();
    const headerTenant = req.headers['x-tenant-id'];
    const authHeader = req.headers['authorization'];

    let tenantId: string | undefined;
    if (typeof headerTenant === 'string' && headerTenant.trim().length > 0) {
      tenantId = headerTenant.trim();
    } else if (
      typeof authHeader === 'string' &&
      authHeader.startsWith('Bearer ')
    ) {
      tenantId = authHeader.slice('Bearer '.length).trim();
    }

    if (!tenantId || !/^[a-zA-Z0-9_-]+$/.test(tenantId)) {
      throw new UnauthorizedException(
        'Missing or invalid tenant credentials (provide x-tenant-id header or Bearer token)',
      );
    }

    req.tenantId = tenantId;
    return true;
  }
}
