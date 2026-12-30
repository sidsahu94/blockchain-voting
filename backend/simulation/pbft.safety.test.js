// backend/simulation/pbft.safety.test.js
export function assertNoFork(blocks) {
  const uniqueHashes = new Set(blocks.map(b => b.hash));

  if (uniqueHashes.size > 1) {
    throw new Error("SAFETY VIOLATION: Fork detected.");
  }
}

export function assertLiveness(blockCount) {
  if (blockCount === 0) {
    throw new Error("LIVENESS FAILURE: No block finalized.");
  }
}