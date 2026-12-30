# blockchain/deploy.py
import os
import json
from web3 import Web3
from solcx import compile_standard, install_solc
from dotenv import load_dotenv

load_dotenv()

install_solc("0.8.20")

base_dir = os.path.dirname(os.path.abspath(__file__))
contract_path = os.path.join(base_dir, "StateAnchor.sol")

with open(contract_path, "r", encoding="utf-8") as file:
    contract_source = file.read()

compiled_sol = compile_standard(
    {
        "language": "Solidity",
        "sources": {
            "StateAnchor.sol": {"content": contract_source}
        },
        "settings": {
            "outputSelection": {
                "*": {
                    "*": ["abi", "metadata", "evm.bytecode"]
                }
            }
        },
    },
    solc_version="0.8.20",
)

bytecode = compiled_sol["contracts"]["StateAnchor.sol"]["StateAnchor"]["evm"]["bytecode"]["object"]
abi = compiled_sol["contracts"]["StateAnchor.sol"]["StateAnchor"]["abi"]

abi_path = os.path.join(base_dir, "StateAnchorABI.json")
with open(abi_path, "w", encoding="utf-8") as f:
    json.dump(abi, f, indent=2)

w3 = Web3(Web3.HTTPProvider(os.getenv("L1_RPC_URL")))

chain_id = 11155111
my_address = os.getenv("L1_PUBLIC_ADDRESS")
private_key = os.getenv("L1_ADMIN_PRIVATE_KEY")

StateAnchor = w3.eth.contract(abi=abi, bytecode=bytecode)

nonce = w3.eth.get_transaction_count(my_address)

transaction = StateAnchor.constructor().build_transaction({
    "chainId": chain_id,
    "gasPrice": w3.eth.gas_price,
    "from": my_address,
    "nonce": nonce,
})

signed_txn = w3.eth.account.sign_transaction(
    transaction,
    private_key=private_key
)

tx_hash = w3.eth.send_raw_transaction(signed_txn.rawTransaction)

tx_receipt = w3.eth.wait_for_transaction_receipt(tx_hash)

print("Contract deployed at:", tx_receipt.contractAddress)