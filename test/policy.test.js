import test from 'node:test'
import assert from 'node:assert/strict'
import { authorize } from '../src/policy.js'

const member = { userId: 'u1', tenantId: 't1', roles: ['member'] }
const admin = {
  userId: 'u-admin',
  tenantId: 't1',
  roles: ['admin'],
  attrs: { clearance: 'confidential' },
}
const invoice = { type: 'invoice', tenantId: 't1', ownerId: 'u1', sensitivity: 'internal' }

test('enforces tenant isolation', () => {
  const decision = authorize(member, 'invoice:read', { ...invoice, tenantId: 't2' })
  assert.equal(decision.allowed, false)
  assert.equal(decision.reason, 'tenant_isolation')
})

test('viewer cannot write', () => {
  const viewer = { userId: 'u2', tenantId: 't1', roles: ['viewer'] }
  const decision = authorize(viewer, 'invoice:write', invoice)
  assert.equal(decision.allowed, false)
  assert.equal(decision.reason, 'rbac_deny')
})

test('member can write own invoice', () => {
  assert.equal(authorize(member, 'invoice:write', invoice).allowed, true)
})

test('member cannot write others invoice', () => {
  const decision = authorize(member, 'invoice:write', { ...invoice, ownerId: 'u9' })
  assert.equal(decision.allowed, false)
  assert.equal(decision.reason, 'abac_owner')
})

test('confidential export needs clearance', () => {
  const confidential = { ...invoice, sensitivity: 'confidential' }
  assert.equal(authorize(admin, 'invoice:export', confidential).allowed, true)
  const noClearance = { ...admin, attrs: {} }
  assert.equal(authorize(noClearance, 'invoice:export', confidential).allowed, false)
})
