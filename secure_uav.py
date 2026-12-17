import json, os, time, hashlib
from web3 import Web3
from eth_account import Account
from eth_account.messages import encode_defunct
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

# ---------- Blockchain connection ----------
w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))
assert w3.is_connected(), "Start 'npx hardhat node' first"
dep = json.load(open("deployment.json"))
contract = w3.eth.contract(address=dep["address"], abi=dep["abi"])
ADMIN = w3.eth.accounts[0]

def tx(fn):
    h = fn.transact({"from": ADMIN})
    return w3.eth.wait_for_transaction_receipt(h)

def raw(pub):
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)

def derive_key(shared, drone_id):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"uav-session|" + drone_id.encode()).derive(shared)

# ---------- Ground Control Station ----------
class GCS:
    def __init__(self):
        self.pending = {}    # drone_id -> challenge
        self.sessions = {}   # drone_id -> {"key":..., "last":0}

    def register(self, drone_id, address):
        tx(contract.functions.registerDrone(drone_id, address))

    def challenge(self, drone_id):
        c = os.urandom(16)
        self.pending[drone_id] = c
        return c

    def handshake(self, drone_id, challenge, drone_pub, sig):
        # challenge must be the one we issued, and is single-use
        if self.pending.pop(drone_id, None) != challenge:
            return False, "bad or reused challenge"
        msg = f"{drone_id}|{challenge.hex()}|{drone_pub.hex()}"
        try:
            signer = Account.recover_message(encode_defunct(text=msg), signature=sig)
        except Exception:
            return False, "invalid signature"
        registered = contract.functions.droneAddr(drone_id).call()
        active = contract.functions.isAuthorized(drone_id).call()
        if not active:
            return False, "drone not authorized / revoked"
        if signer != registered:
            return False, "signature does not match on-chain identity"
        eph = X25519PrivateKey.generate()
        shared = eph.exchange(X25519PublicKey.from_public_bytes(drone_pub))
        self.sessions[drone_id] = {"key": derive_key(shared, drone_id), "last": 0}
        return True, raw(eph.public_key())

    def receive(self, drone_id, packet):
        s = self.sessions.get(drone_id)
        if not s:
            return None, "no session"
        if not contract.functions.isAuthorized(drone_id).call():
            return None, "drone revoked"
        counter, nonce, ct = packet
        if counter <= s["last"]:
            return None, "replay detected"
        try:
            pt = AESGCM(s["key"]).decrypt(nonce, ct, f"{drone_id}|{counter}".encode())
        except InvalidTag:
            return None, "tampered ciphertext rejected"
        s["last"] = counter
        tx(contract.functions.logTelemetry(drone_id, hashlib.sha256(pt).digest()))
        return pt, "ok"

# ---------- Drone ----------
class Drone:
    def __init__(self, drone_id):
        self.id = drone_id
        self.acct = Account.create()
        self.counter = 0
        self.key = None

    def handshake(self, gcs):
        challenge = gcs.challenge(self.id)
        eph = X25519PrivateKey.generate()
        pub = raw(eph.public_key())
        msg = f"{self.id}|{challenge.hex()}|{pub.hex()}"
        sig = Account.sign_message(encode_defunct(text=msg), self.acct.key).signature
        ok, res = gcs.handshake(self.id, challenge, pub, sig)
        if not ok:
            return False, res
        shared = eph.exchange(X25519PublicKey.from_public_bytes(res))
        self.key = derive_key(shared, self.id)
        return True, "session established"

    def send(self, plaintext):
        self.counter += 1
        nonce = os.urandom(12)
        ct = AESGCM(self.key).encrypt(nonce, plaintext, f"{self.id}|{self.counter}".encode())
        return (self.counter, nonce, ct)

# ---------- Demo ----------
gcs = GCS()
drones = [Drone(f"SEC{int(time.time())%100000}_{i}") for i in range(1, 4)]

print("=== 1. Register and handshake ===")
for d in drones:
    gcs.register(d.id, d.acct.address)
    t = time.perf_counter()
    ok, info = d.handshake(gcs)
    ms = (time.perf_counter() - t) * 1000
    print(f"{d.id}: {info} ({ms:.1f} ms)")

print("\n=== 2. Encrypted telemetry ===")
d1 = drones[0]
msg = b'{"lat":12.9716,"lon":77.5946,"alt":50,"battery":87}'
packet = d1.send(msg)
print("What an eavesdropper sees:", packet[2].hex()[:48] + "...")
pt, status = gcs.receive(d1.id, packet)
print("GCS decrypts:", pt, "|", status)

print("\n=== 3. ATTACK: tampered ciphertext ===")
p2 = d1.send(b"battery=85")
bad = bytearray(p2[2]); bad[0] ^= 1
print("Result:", gcs.receive(d1.id, (p2[0], p2[1], bytes(bad)))[1])

print("\n=== 4. ATTACK: replay of an old packet ===")
print("Result:", gcs.receive(d1.id, packet)[1])

print("\n=== 5. ATTACK: fake drone claims a registered identity ===")
attacker = Drone(drones[1].id)   # same ID, different key
print("Result:", attacker.handshake(gcs)[1])

print("\n=== 6. ATTACK: revoked drone ===")
d3 = drones[2]
tx(contract.functions.revokeDrone(d3.id))
p3 = d3.send(b"alt=60")
print("Result:", gcs.receive(d3.id, p3)[1])
print("New handshake:", d3.handshake(gcs)[1])