import json, time, secrets, hashlib
from web3 import Web3
from eth_account import Account
from eth_account.messages import encode_defunct

w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))
assert w3.is_connected(), "Start 'npx hardhat node' first"
dep = json.load(open("deployment.json"))
contract = w3.eth.contract(address=dep["address"], abi=dep["abi"])
GCS = w3.eth.accounts[0]

def send(fn):
    tx = fn.transact({"from": GCS})
    return w3.eth.wait_for_transaction_receipt(tx)

drone = Account.create()
print("Drone address:", drone.address)

send(contract.functions.registerDrone("UAV1", drone.address))
print("[+] UAV1 registered on-chain")

def authenticate(drone_id, message_text, signature):
    msg = encode_defunct(text=message_text)
    signer = Account.recover_message(msg, signature=signature)
    registered = contract.functions.droneAddr(drone_id).call()
    active = contract.functions.isAuthorized(drone_id).call()
    return active and signer == registered

nonce = secrets.token_hex(16)
text = f"UAV1|{nonce}|{int(time.time())}"
sig = Account.sign_message(encode_defunct(text=text), drone.key).signature
print("Genuine drone  ->", authenticate("UAV1", text, sig))

fake = Account.create()
fake_sig = Account.sign_message(encode_defunct(text=text), fake.key).signature
print("Fake drone     ->", authenticate("UAV1", text, fake_sig))

used_nonces = {nonce}
def is_replay(n): return n in used_nonces
print("Replay detected->", is_replay(nonce))

cmd = "UAV1|GOTO|12.9716,77.5946,50m"
cmd_hash = hashlib.sha256(cmd.encode()).digest()
rcpt = send(contract.functions.logCommand("UAV1", cmd_hash))
print("[+] Command hash logged. Gas used:", rcpt.gasUsed)

tampered = "UAV1|GOTO|99.0,99.0,500m"
print("Tamper detected->", hashlib.sha256(tampered.encode()).digest() != cmd_hash)

send(contract.functions.revokeDrone("UAV1"))
print("After revoke   ->", authenticate("UAV1", text, sig))