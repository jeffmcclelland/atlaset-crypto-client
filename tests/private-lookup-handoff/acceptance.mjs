// Import directly from package tests. Never add a key injector to the public API.
export async function verifyKnownAnswers(deriveForSyntheticKey, { binding, cases }) {
  for (const [index, { input, hash }] of cases.entries()) {
    if (await deriveForSyntheticKey(binding, input) !== hash) {
      throw new Error('Lookup encoding mismatch at vector ' + index)
    }
  }
  return cases.length
}

// Self-contained so the exact same tests can run in Chromium and Node.
export async function verifyCandidate(api, { binding, cases, migration }) {
  let checks = 0
  function check(condition, message) {
    if (!condition) throw new Error(message)
    checks++
  }
  async function reject(operation, message) {
    try { await operation() } catch { checks++; return }
    throw new Error(message)
  }
  const methods = ['createMetadataLookupKeyEnvelope', 'openMetadataLookupKey', 'derivePrivateLookupHash']
  const missing = methods.filter(name => typeof api?.[name] !== 'function')
  check(!missing.length, 'Missing package operations: ' + missing.join(', '))
  const durable = value => JSON.parse(JSON.stringify(value))
  const handles = new Set()
  function keep(handle) {
    check(typeof handle?.dispose === 'function', 'Expected a disposable handle')
    handles.add(handle)
    return handle
  }
  function dispose(handle) {
    handle.dispose()
    handles.delete(handle)
  }
  const open = async (root, envelope) => keep(await api.openMetadataLookupKey(root, binding, envelope))
  const derive = (handle, input) => api.derivePrivateLookupHash(handle, input)
  const hashes = async handle => {
    const results = []
    for (const { input } of cases) results.push(await derive(handle, input))
    check(results.every(value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value)), 'Invalid hash')
    check(new Set(results).size === cases.length, 'Comparison scopes collapsed')
    return results
  }

  try {
    const root = keep(await api.createAccountRoot())
    const envelope = durable(await api.createMetadataLookupKeyEnvelope(root, binding))
    check(envelope.v === 2 && envelope.alg === 'xchacha20poly1305-ietf' &&
      Object.keys(envelope).sort().join() === 'alg,ciphertext_b64u,nonce_b64u,v', 'Unexpected envelope')
    const key = await open(root, envelope)
    const expected = await hashes(key)
    const item = cases[0].input
    check(await derive(key, { ...item, value: 'two words' }) === expected[0], 'Whitespace or case changed')
    check(await derive(key, { ...item, value: '  ' }) === null, 'Empty label')
    const tag = cases[4].input
    const role = cases[6].input
    const view = cases[9].input
    const group = cases[10].input
    const other = 'abcd0000-0000-4000-8000-000000000009'
    check(await derive(key, { ...tag, mapId: other }) !== expected[4], 'Tag map scope')
    check(await derive(key, { ...role, highId: other }) !== expected[6], 'Pair scope')
    check(await derive(key, { ...role, mapId: other }) !== expected[6], 'Relationship map scope')
    check(await derive(key, { ...view, mapId: other }) !== expected[9], 'View map scope')
    check(await derive(key, { ...group, viewId: other }) !== expected[10], 'Group View scope')
    for (const input of [
      ...['attachment_filename', 'unknown'].map(kind => ({ ...tag, kind })),
      { ...tag, mapId: tag.mapId.toUpperCase() }, { ...tag, extra: true },
      { ...view, mapId: view.mapId.toUpperCase() },
      { ...group, viewId: group.viewId.toUpperCase() },
      { ...group, mapId: tag.mapId },
      { ...item, category: 'user_map' }, { ...role, direction: 'unknown' },
      { ...role, lowId: role.highId, highId: role.lowId }, { ...role, value: 'CONTAINS' },
      { ...role, highId: role.lowId },
    ]) await reject(() => derive(key, input), 'Accepted invalid ' + input.kind)
    for (const difference of [{ deploymentId: 'other' }, { ownerId: other }, { rootEpoch: 2 }]) {
      await reject(() => api.openMetadataLookupKey(root, { ...binding, ...difference }, envelope), 'Wrong binding')
    }
    const foreign = keep(await api.createAccountRoot())
    await reject(() => open(foreign, envelope), 'Wrong root')
    const corrupt = durable(envelope)
    corrupt.ciphertext_b64u = (corrupt.ciphertext_b64u[0] === 'A' ? 'B' : 'A') + corrupt.ciphertext_b64u.slice(1)
    await reject(() => open(root, corrupt), 'Modified envelope')
    const context = api.createWordRootContext(binding, 1)
    const kit = await api.createRecoveryKit(root, context)
    dispose(key)
    await reject(() => derive(key, item), 'Disposed handle')
    dispose(root)
    const recovered = keep(await api.openRecoveryKit(kit.phrase, durable(kit.envelope), context))
    const after = await hashes(await open(recovered, envelope))
    check(after.every((hash, i) => hash === expected[i]), 'Recovery changed a comparison')

    const { password, salt, catalogue, sources } = durable(migration)
    catalogue.digestHex = await api.digestMigrationCatalogue(catalogue)
    const legacy = () => api.deriveLegacyMigrationKey(password, Uint8Array.from(salt))
    const source = keep(await legacy())
    const { targetRoot, ...output } = await api.rotateAccountKeyHierarchy(source, catalogue, sources)
    targetRoot.dispose()
    dispose(source)
    const staged = durable(output)
    const [row] = staged.stagedLookups
    check(staged.stagedLookups.length === 1 && row.family === 'content_item' &&
      row.objectId === sources[0].objectId && row.objectVersion === 1 &&
      /^[a-f0-9]{64}$/.test(row.lookupHash) && row.lookupHash !== cases[0].hash, 'Fresh item comparison')
    const fresh = keep(await legacy())
    const reconcile = generation => api.reconcileStagedAccountKeyHierarchy(fresh, catalogue, generation)
    for (const mutate of [
      batch => { batch.stagedLookups = [] },
      batch => { batch.stagedLookups.push({ ...row }) },
      batch => { batch.stagedLookups[0].lookupHash = cases[0].hash },
      batch => { batch.stagedLookups[0].objectVersion++ },
      batch => { batch.metadataLookupKeyEnvelope = envelope },
    ]) {
      const bad = durable(staged)
      mutate(bad)
      await reject(() => reconcile(bad), 'Invalid staged data was accepted')
    }
    const verified = await reconcile(staged)
    const migrated = keep(verified.targetRoot)
    dispose(fresh)
    check(verified.stagingDigestHex === staged.stagingDigestHex && verified.stagedLookupCount === 1,
      'Reconciliation did not cover comparisons')
    const migratedKey = await open(migrated, durable(staged.metadataLookupKeyEnvelope))
    check(await derive(migratedKey, item) === row.lookupHash, 'Normal open after migration')
    return checks
  } finally {
    for (const handle of [...handles].reverse()) handle.dispose()
  }
}
