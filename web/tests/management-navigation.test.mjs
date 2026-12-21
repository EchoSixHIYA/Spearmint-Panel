import assert from 'node:assert/strict'
import { test } from 'node:test'
import { deploymentTarget, grovePanelRoute, groveReturnRoute, showMobileNodes } from '../src/grove-navigation.ts'

const current = 'spm1-' + 'a'.repeat(64)
const target = 'spm1-' + 'b'.repeat(64)

test('management pages survive sign-in and switching panels without exposing mobile nodes', () => {
  assert.equal(showMobileNodes, false)
  for (const page of ['updates', 'retirement', 'pollen', 'maintenance', 'deployments']) {
    const hash = '#/' + page
    assert.equal(groveReturnRoute(hash), hash)
    assert.equal(grovePanelRoute(hash, target, current), hash)
  }
  assert.equal(deploymentTarget('#/retirement/' + target), undefined)
})

test('new and bookmarked update links preserve the selected node', () => {
  for (const page of ['updates', 'maintenance', 'deployments']) {
    const hash = '#/' + page + '/' + target
    assert.equal(deploymentTarget(hash), target)
    assert.equal(groveReturnRoute(hash), hash)
    assert.equal(grovePanelRoute(hash, target, current), '#/updates')
    assert.equal(grovePanelRoute(hash, current, target, new Map([[target, 'https://example.test']])), hash)
    assert.equal(deploymentTarget(hash + '/extra'), undefined)
  }
})
