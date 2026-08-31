# Tenant AuthZ

A multi-tenant authorization core: one `authorize(principal, action, resource)` decision that combines RBAC roles with ABAC attributes and **enforces tenant isolation** in tests.

SaaS products that share a database without a single enforcement point leak across customers. This system is the product-security pattern used in corporate multi-tenant platforms: no resource is readable or writable unless the principal’s tenant and attributes match the policy.

## Context

| | |
|---|---|
| **Environment** | Multi-tenant SaaS (shared data plane) |
| **Risk** | Cross-tenant reads and writes when checks are scattered in handlers |
| **Control** | Central authorize with RBAC + ABAC and isolation tests |

## Scale

The same decision function sits in the product API. Organisations that standardise on OPA or Cedar keep this shape of principal, action, and resource. Admin UIs for roles and audit export for enterprise procurement attach to this decision, they do not bypass it.

## Run

```bash
cd tenant-authz
npm test
npm run demo
```
