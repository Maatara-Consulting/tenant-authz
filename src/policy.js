/** @typedef {{ userId: string, tenantId: string, roles: string[], attrs?: Record<string, string|boolean> }} Principal */
/** @typedef {{ type: string, tenantId: string, ownerId?: string, sensitivity?: string }} Resource */

const ROLE_PERMISSIONS = {
  admin: new Set(['invoice:read', 'invoice:write', 'invoice:export', 'member:manage']),
  member: new Set(['invoice:read', 'invoice:write']),
  viewer: new Set(['invoice:read']),
}

/**
 * @param {Principal} principal
 * @param {string} action
 * @param {Resource} resource
 */
export function authorize(principal, action, resource) {
  if (principal.tenantId !== resource.tenantId) {
    return { allowed: false, reason: 'tenant_isolation' }
  }

  const permissions = new Set()
  for (const role of principal.roles) {
    for (const p of ROLE_PERMISSIONS[role] ?? []) permissions.add(p)
  }
  if (!permissions.has(action)) {
    return { allowed: false, reason: 'rbac_deny' }
  }

  // ABAC: export of confidential invoices requires clearance attr
  if (action === 'invoice:export' && resource.sensitivity === 'confidential') {
    if (principal.attrs?.clearance !== 'confidential') {
      return { allowed: false, reason: 'abac_clearance' }
    }
  }

  // ABAC: members may only write invoices they own unless admin
  if (action === 'invoice:write' && !principal.roles.includes('admin')) {
    if (resource.ownerId && resource.ownerId !== principal.userId) {
      return { allowed: false, reason: 'abac_owner' }
    }
  }

  return { allowed: true, reason: 'allow' }
}
