// frontend/src/utils/zkpClient.js

export async function stringToSnarkField(str) {
  const encoder = new TextEncoder();
  const data = encoder.encode(String(str));
  const hashBuffer = await window.crypto.subtle.digest('SHA-256', data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  const hex = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
  return BigInt("0x" + hex.substring(0, 60)).toString();
}

export async function generateZkProof(circuitInput) {
  return new Promise((resolve, reject) => {
    // 🛠️ FIX: Removed { type: 'module' }. 
    // This allows the worker to run as a classic script and use importScripts()
    const worker = new Worker(new URL('../workers/zkp.worker.js', import.meta.url));

    worker.onmessage = (e) => {
      const { success, proof, publicSignals, error } = e.data;
      worker.terminate(); // Kill the worker to free up memory
      
      if (success) {
        resolve({ proof, publicSignals });
      } else {
        console.error("Worker Thread ZKP Error:", error);
        reject(new Error(error || "Zero-Knowledge Proof generation failed."));
      }
    };

    worker.onerror = (err) => {
      console.error("Worker Thread Fatal Error:", err);
      worker.terminate();
      reject(new Error("Worker thread crashed during cryptographic generation."));
    };

    worker.postMessage({ 
      circuitInput,
      wasmPath: "/zk/circuit.wasm",
      zkeyPath: "/zk/circuit_final.zkey"
    });
  });
}