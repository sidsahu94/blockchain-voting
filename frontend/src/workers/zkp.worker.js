// frontend/src/workers/zkp.worker.js

self.onmessage = async function (e) {
  const { circuitInput, wasmPath, zkeyPath } = e.data;

  try {
    // Prefer locally hosted snarkjs script; fall back to CDN if needed
    if (!self.snarkjs) {
      try {
        self.importScripts('/snarkjs.min.js');
      } catch (localErr) {
        self.importScripts('https://cdnjs.cloudflare.com/ajax/libs/snarkjs/0.7.3/snarkjs.min.js');
      }
    }

    // Execute the Zero-Knowledge Proof generation off the main UI thread
    const { proof, publicSignals } = await self.snarkjs.groth16.fullProve(
      circuitInput,
      wasmPath, 
      zkeyPath  
    );

    // Send the proof back to the caller
    self.postMessage({ success: true, proof, publicSignals });
  } catch (error) {
    console.error("Worker ZK Generation Failed:", error);
    self.postMessage({ success: false, error: error.message });
  }
};