# zk/generate.sh
#!/usr/bin/env bash

circom circuit.circom --r1cs --wasm --sym

snarkjs groth16 setup circuit.r1cs powersOfTau28_hez_final_10.ptau circuit_0000.zkey

snarkjs zkey contribute circuit_0000.zkey circuit_final.zkey --name="SecureChain"

snarkjs zkey export verificationkey circuit_final.zkey verification_key.json