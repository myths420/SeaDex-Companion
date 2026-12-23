import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { applySizeMatchedGroups, localPartOwnership, seasonCameFromDownloads } from '../server/app.js'

const GB = 1024 * 1024 * 1024

describe('size-matched release groups', () => {
  test('attributes episodes Sonarr gave no group to the SeaDex release with identical file sizes', () => {
    const local = {
      groups: [], size: 3 * GB, groups_by_episode: {},
      file_sizes_by_episode: { 1: [GB + 1], 2: [GB + 2], 3: [GB + 3] },
    }
    const out = applySizeMatchedGroups(local, [{ group: 'B00BA', sizes: new Set([GB + 1, GB + 2, GB + 3, GB + 4]) }])
    assert.deepEqual(out.groups_by_episode, { B00BA: [1, 2, 3] })
    assert.deepEqual(out.groups, ['B00BA'])
    const ownership = localPartOwnership(out, [{ episodeCount: 3 }])
    assert.deepEqual(ownership.owned[''], ['B00BA'])
  })

  test('adds to, and does not duplicate, a group Sonarr already reported (case-insensitive)', () => {
    const local = {
      groups: ['TTGA'], groups_by_episode: { TTGA: [1] },
      file_sizes_by_episode: { 1: [GB + 1], 2: [GB + 2] },
    }
    const out = applySizeMatchedGroups(local, [{ group: 'ttga', sizes: new Set([GB + 1, GB + 2]) }])
    assert.deepEqual(out.groups_by_episode, { TTGA: [1, 2] })
    assert.deepEqual(out.groups, ['TTGA'])
  })

  test('only the episodes that were imported match (partial season import)', () => {
    const local = { groups: [], groups_by_episode: {}, file_sizes_by_episode: { 1: [GB + 1], 2: [GB + 2] } }
    const out = applySizeMatchedGroups(local, [{ group: 'X', sizes: new Set([GB + 1, GB + 2, GB + 3, GB + 4]) }])
    assert.deepEqual(out.groups_by_episode, { X: [1, 2] })
    assert.equal(localPartOwnership(out, [{ episodeCount: 4 }]).owned[''].length, 0)
  })

  test('a different release with different sizes is not matched', () => {
    const local = { groups: ['Other'], groups_by_episode: { Other: [1] }, file_sizes_by_episode: { 1: [GB + 1] } }
    const out = applySizeMatchedGroups(local, [{ group: 'SeaDexGroup', sizes: new Set([GB + 99]) }])
    assert.equal(out, local)
  })

  test('tiny files are never used for matching', () => {
    const local = { groups: [], groups_by_episode: {}, file_sizes_by_episode: { 1: [1000] } }
    assert.equal(applySizeMatchedGroups(local, [{ group: 'X', sizes: new Set([1000]) }]), local)
  })

  test('returns the input untouched without size data or releases', () => {
    const local = { groups: ['A'], groups_by_episode: { A: [1] } }
    assert.equal(applySizeMatchedGroups(local, [{ group: 'X', sizes: new Set([GB]) }]), local)
    assert.equal(applySizeMatchedGroups({ ...local, file_sizes_by_episode: { 1: [GB] } }, []).groups_by_episode?.A?.[0], 1)
  })
})

describe('seasons that came from downloaded SeaDex torrents', () => {
  const local = { episode_numbers: [1, 2], file_sizes_by_episode: { 1: [GB + 1], 2: [GB + 2] } }
  test('every episode file from a download counts', () => {
    assert.equal(seasonCameFromDownloads(local, new Set([GB + 1, GB + 2, GB + 3])), true)
  })
  test('one imported episode is enough', () => {
    assert.equal(seasonCameFromDownloads(local, new Set([GB + 1])), true)
  })
  test('a missing episode file does not stop it', () => {
    assert.equal(seasonCameFromDownloads({ ...local, episode_numbers: [1, 2, 3] }, new Set([GB + 1])), true)
  })
  test('files from somewhere else do not count', () => {
    assert.equal(seasonCameFromDownloads(local, new Set([GB + 9])), false)
  })
  test('no episodes or no downloads never counts', () => {
    assert.equal(seasonCameFromDownloads({ episode_numbers: [] }, new Set([GB])), false)
    assert.equal(seasonCameFromDownloads(local, new Set()), false)
  })
})
