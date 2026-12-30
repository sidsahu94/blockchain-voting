# zk/compile.sh
#!/bin/bash
set -e

# ==============================================================================
# SECURECHAIN ZK-SNARK COMPILATION SCRIPT
# This script compiles the Circom circuit, performs the trusted setup, 
# and distributes the cryptographic keys to the frontend and backend.
# ==============================================================================

echo "🛠️  Starting Zero-Knowledge Circuit Compilation..."

# 1. Compile the Circuit
echo "📦 Compiling circuit.circom..."
circom circuit.circom --r1cs --wasm --sym

# 2. Download Powers of Tau (Pre-computed for efficiency in production)
echo "📥 Downloading Powers of Tau Phase 1..."
if [ ! -f powersOfTau28_hez_final_14.ptau ]; then
    wget https://hermez.s3-eu-west-1.amazonaws.com/powersOfTau28_hez_final_14.ptau
fi

# 3. Setup Groth16 Proving System
echo "🔑 Generating ZKey (Proving Key)..."
snarkjs groth16 setup circuit.r1cs powersOfTau28_hez_final_14.ptau circuit_0000.zkey

# 4. Contribute to the Phase 2 Ceremony
echo "✍️  Contributing to Phase 2 Ceremony..."
echo "SecureChain Entropy 2026" | snarkjs zkey contribute circuit_0000.zkey circuit_final.zkey --name="1st Contributor Name" -v

# 5. Export the Verification Key
echo "📤 Exporting Verification Key..."
snarkjs zkey export verificationkey circuit_final.zkey verification_key.json

# 6. Distribute Artifacts to Application Directories
echo "🚚 Distributing Cryptographic Artifacts..."

# Create directories if they do not exist
mkdir -p ../frontend/public/zk
mkdir -p ../backend/zk

# Frontend needs the WASM (execution) and ZKEY (proving key)
cp circuit_js/circuit.wasm ../frontend/public/zk/
cp circuit_final.zkey ../frontend/public/zk/

# Backend needs the VKEY (verification key)
cp verification_key.json ../backend/zk/

# 7. Cleanup build artifacts
echo "🧹 Cleaning up temporary files..."
rm -rf circuit_js circuit.r1cs circuit.sym circuit_0000.zkey

echo "✅ ZK-SNARK Compilation and Distribution Complete!"