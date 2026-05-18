/**
 * Cloudflare Access authentication.
 *
 * Human users are authenticated by Cloudflare Access before requests reach
 * this Worker. The app trusts the Access identity headers and no longer
 * accepts app-local password/JWT login for browser or API routes.
 */

import type { Context, Next } from 'hono';
import type { Env } from './types';

export interface AccessUser {
  id: string;
  email: string;
  username: string;
  display_name: string;
  role: 'access';
  auth_provider: 'cloudflare_access';
  access_jwt_present: boolean;
  last_login: null;
}

declare module 'hono' {
  interface ContextVariableMap {
    user: AccessUser;
  }
}

function normalizeEmail(value: string | undefined): string | null {
  const email = value?.trim().toLowerCase();
  if (!email || !email.includes('@')) return null;
  return email;
}

function displayNameFromEmail(email: string): string {
  const localPart = email.split('@')[0] || email;
  return localPart
    .split(/[._-]+/)
    .filter(Boolean)
    .map(part => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ') || email;
}

function getAccessEmail(c: Context<{ Bindings: Env }>): string | null {
  const accessEmail = normalizeEmail(c.req.header('Cf-Access-Authenticated-User-Email'));
  if (accessEmail) return accessEmail;

  return normalizeEmail(c.env.DEV_ACCESS_EMAIL);
}

export async function authMiddleware(c: Context<{ Bindings: Env }>, next: Next): Promise<Response | void> {
  const email = getAccessEmail(c);
  if (!email) {
    return c.json({
      success: false,
      error: 'Cloudflare Access identity required',
      timestamp: new Date().toISOString(),
    }, 401);
  }

  c.set('user', {
    id: email,
    email,
    username: email,
    display_name: displayNameFromEmail(email),
    role: 'access',
    auth_provider: 'cloudflare_access',
    access_jwt_present: Boolean(c.req.header('Cf-Access-Jwt-Assertion')),
    last_login: null,
  });
  await next();
}

export function getCurrentUser(c: Context<{ Bindings: Env }>): AccessUser | null {
  return c.get('user') || null;
}
