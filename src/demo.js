import { authorize } from './policy.js'

const alice = { userId: 'u-alice', tenantId: 't-acme', roles: ['member'] }
const invoice = {
  type: 'invoice',
  tenantId: 't-acme',
  ownerId: 'u-alice',
  sensitivity: 'internal',
}

console.log('same tenant read', authorize(alice, 'invoice:read', invoice))
console.log(
  'cross tenant',
  authorize(alice, 'invoice:read', { ...invoice, tenantId: 't-other' }),
)
