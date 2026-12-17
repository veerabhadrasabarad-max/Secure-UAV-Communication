import hashlib
import json
import os
import time

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from eth_account import Account
from eth_account.messages import encode_defunct
from web3 import Web3

st.set_page_config(page_title="Drone Attack Simulation", page_icon="🛰️", layout="wide")

# ------------------------------------------------------------------ blockchain
try:
    w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))
    dep = json.load(open("deployment.json"))
    contract = w3.eth.contract(address=dep["address"], abi=dep["abi"])
    ok_conn = w3.is_connected()
except Exception:
    ok_conn = False
if not ok_conn:
    st.error("Cannot reach the blockchain. Start `npx hardhat node`, deploy the contract, then reload.")
    st.stop()
ADMIN = w3.eth.accounts[0]


def tx(fn):
    return w3.eth.wait_for_transaction_receipt(fn.transact({"from": ADMIN}))


# ------------------------------------------------------------------ crypto helpers
def raw(pub):
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)


def derive(shared, a, b):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=f"d2d|{a}|{b}".encode()).derive(shared)


class Peer:
    def __init__(self, drone_id):
        self.id = drone_id
        self.acct = Account.create()
        self.sess = {}


class Trace:
    def __init__(self):
        self.steps = []

    def add(self, frm, to, label, kind="normal", detail=""):
        self.steps.append({"frm": frm, "to": to, "label": label, "kind": kind, "detail": detail})


def chain_check(verifier, claimed_id, text, sig, t):
    """Verifier asks the ledger: is this ID registered, active, and does the signature match its key?"""
    t.add(verifier, "L", f"Is {claimed_id} registered and allowed?", "normal")
    registered = contract.functions.droneAddr(claimed_id).call()
    active = contract.functions.isAuthorized(claimed_id).call()
    try:
        signer = Account.recover_message(encode_defunct(text=text), signature=sig)
    except Exception:
        signer = None
    if not active:
        t.add("L", verifier, f"{claimed_id} is revoked or unknown", "blocked", "isAuthorized() returned false")
        return False
    if signer != registered:
        t.add("L", verifier, "Signature does not match the identity on the ledger", "blocked",
              f"signed by {str(signer)[:12]}…  ledger says {registered[:12]}…")
        return False
    t.add("L", verifier, "Identity confirmed", "ok", f"address {registered[:12]}… matches")
    return True


def handshake(I, R, t, init_node="A", signer=None):
    """Mutual authentication + ECDH. I = identity the initiator claims, R = responder (node B).
    signer = key actually used by the sender (the attacker passes its own key)."""
    signer = signer or I.acct
    attacker = init_node == "X"
    k_init = "attack" if attacker else "normal"
    c_i = os.urandom(8).hex()
    t.add(init_node, "B", f"Hello, I am {I.id}. Challenge sent", k_init, f"challenge {c_i}")

    eph_r = X25519PrivateKey.generate()
    pub_r = raw(eph_r.public_key())
    c_r = os.urandom(8).hex()
    text_r = f"{R.id}|{I.id}|{c_i}|{pub_r.hex()}"
    sig_r = Account.sign_message(encode_defunct(text=text_r), R.acct.key).signature
    t.add("B", init_node, "Signed reply, fresh key and own challenge", "normal", f"signature {sig_r.hex()[:30]}…")

    if not attacker:
        if not chain_check("A", R.id, text_r, sig_r, t):
            return False

    eph_i = X25519PrivateKey.generate()
    pub_i = raw(eph_i.public_key())
    text_i = f"{I.id}|{R.id}|{c_r}|{pub_i.hex()}"
    sig_i = Account.sign_message(encode_defunct(text=text_i), signer.key).signature
    t.add(init_node, "B", f"Signed proof that it is {I.id}", k_init, f"signature {sig_i.hex()[:30]}…")

    if not chain_check("B", I.id, text_i, sig_i, t):
        t.add("B", init_node, "Connection refused. No session key created", "blocked")
        return False

    I.sess[R.id] = {"key": derive(eph_i.exchange(X25519PublicKey.from_public_bytes(pub_r)), I.id, R.id),
                    "out": 0, "last": 0}
    R.sess[I.id] = {"key": derive(eph_r.exchange(X25519PublicKey.from_public_bytes(pub_i)), I.id, R.id),
                    "out": 0, "last": 0}
    t.add("A", "B", "Session key agreed (ECDH). Channel is secure", "ok", "256-bit AES key, never sent over the air")
    return True


def send(S, r_id, plaintext):
    s = S.sess[r_id]
    s["out"] += 1
    nonce = os.urandom(12)
    ct = AESGCM(s["key"]).encrypt(nonce, plaintext, f"{S.id}>{r_id}|{s['out']}".encode())
    return {"from": S.id, "c": s["out"], "nonce": nonce, "ct": ct}


def receive(R, pkt, t, sender_node="A"):
    sid = pkt["from"]
    t.add("B", "L", f"Is {sid} still authorized?", "normal")
    if not contract.functions.isAuthorized(sid).call():
        t.add("L", "B", f"{sid} is revoked or unknown", "blocked", "isAuthorized() returned false")
        t.add("B", sender_node, "Message dropped without decrypting", "blocked")
        return None
    t.add("L", "B", "Still authorized", "ok")
    s = R.sess.get(sid)
    if not s:
        t.add("B", sender_node, "No session exists. Message dropped", "blocked")
        return None
    if pkt["c"] <= s["last"]:
        t.add("B", sender_node, "Replay detected: counter already used", "blocked",
              f"packet counter {pkt['c']} is not above {s['last']}")
        return None
    try:
        pt = AESGCM(s["key"]).decrypt(pkt["nonce"], pkt["ct"], f"{sid}>{R.id}|{pkt['c']}".encode())
    except InvalidTag:
        t.add("B", sender_node, "Integrity check failed: packet was modified", "blocked", "AES-GCM tag mismatch")
        return None
    s["last"] = pkt["c"]
    t.add("B", "B", "Decrypted successfully", "ok", pt.decode())
    digest = hashlib.sha256(pt).digest()
    tx(contract.functions.logTelemetry(sid, digest))
    t.add("B", "L", "Message fingerprint anchored on the ledger", "ok", "sha256 0x" + digest.hex()[:24] + "…")
    return pt


TELEM = b'{"lat":12.9716,"lon":77.5946,"alt":60,"battery":87}'


def new_pair():
    tag = int(time.time() * 1000) % 10_000_000
    A, B = Peer(f"DRONE_A_{tag}"), Peer(f"DRONE_B_{tag}")
    for p in (A, B):
        tx(contract.functions.registerDrone(p.id, p.acct.address))
    return A, B


# ------------------------------------------------------------------ scenarios
def sc_normal():
    t = Trace(); A, B = new_pair()
    handshake(A, B, t)
    pkt = send(A, B.id, TELEM)
    t.add("A", "B", "Encrypted telemetry sent", "normal", pkt["ct"].hex()[:48] + "…")
    receive(B, pkt, t)
    return A, B, t, "Both drones authenticated each other and exchanged encrypted telemetry.", True


def sc_eavesdrop():
    t = Trace(); A, B = new_pair()
    handshake(A, B, t)
    pkt = send(A, B.id, TELEM)
    t.add("A", "B", "Encrypted telemetry sent", "normal", pkt["ct"].hex()[:48] + "…")
    t.add("A", "X", "Attacker listens in and copies the packet", "attack", pkt["ct"].hex()[:48] + "…")
    t.add("X", "X", "Attacker sees only random bytes and cannot read it", "blocked", "AES-256-GCM ciphertext")
    receive(B, pkt, t)
    return A, B, t, "Eavesdropping failed: the attacker captured the packet but only saw encrypted bytes.", True


def sc_tamper():
    t = Trace(); A, B = new_pair()
    handshake(A, B, t)
    pkt = send(A, B.id, TELEM)
    t.add("A", "X", "Packet passes through the attacker", "attack", pkt["ct"].hex()[:48] + "…")
    bad = bytearray(pkt["ct"]); bad[0] ^= 1
    tam = dict(pkt, ct=bytes(bad))
    t.add("X", "B", "Attacker flips one bit and forwards it", "attack", tam["ct"].hex()[:48] + "…")
    receive(B, tam, t, sender_node="X")
    return A, B, t, "Tampering blocked: the modified packet failed the AES-GCM integrity check.", True


def sc_replay():
    t = Trace(); A, B = new_pair()
    handshake(A, B, t)
    pkt = send(A, B.id, TELEM)
    t.add("A", "B", "Encrypted telemetry sent", "normal", pkt["ct"].hex()[:48] + "…")
    receive(B, pkt, t)
    t.add("A", "X", "Attacker records the valid packet", "attack", pkt["ct"].hex()[:48] + "…")
    t.add("X", "B", "Attacker replays the old packet later", "attack", "same bytes as before")
    receive(B, pkt, t, sender_node="X")
    return A, B, t, "Replay blocked: Drone B remembers packet counters and rejects reused ones.", True


def sc_impersonate():
    t = Trace(); A, B = new_pair()
    X = Peer("ATTACKER")
    handshake(A, B, t, init_node="X", signer=X.acct)
    return A, B, t, "Impersonation blocked: the attacker could not sign with Drone A's private key.", True


def sc_revoked():
    t = Trace(); A, B = new_pair()
    handshake(A, B, t)
    pkt = send(A, B.id, TELEM)
    t.add("A", "B", "Encrypted telemetry sent", "normal", pkt["ct"].hex()[:48] + "…")
    receive(B, pkt, t)
    tx(contract.functions.revokeDrone(A.id))
    t.add("L", "A", "Ground station revokes Drone A on the ledger", "attack", "revokeDrone() transaction")
    pkt2 = send(A, B.id, TELEM)
    t.add("A", "B", "Drone A (now compromised) keeps sending", "attack", pkt2["ct"].hex()[:48] + "…")
    receive(B, pkt2, t)
    return A, B, t, "Revocation works: Drone B asked the ledger and refused the revoked drone immediately.", True


SCENARIOS = {
    "1. Normal secure communication": (
        sc_normal,
        "No attack. Two registered drones talk to each other.",
        "Each drone proves its identity against the blockchain, they agree a secret key, and telemetry is encrypted and its fingerprint stored on the ledger."),
    "2. Eavesdropping attack": (
        sc_eavesdrop,
        "The attacker silently listens to the wireless link and copies every packet.",
        "Messages are encrypted with AES-256-GCM. The attacker only gets random-looking bytes."),
    "3. Tampering attack (man in the middle)": (
        sc_tamper,
        "The attacker sits between the drones, changes one bit of a packet and forwards it.",
        "AES-GCM carries an authentication tag. Any change makes decryption fail, and Drone B discards the packet."),
    "4. Replay attack": (
        sc_replay,
        "The attacker records a valid packet and sends it again later.",
        "Every packet has an increasing counter. Drone B rejects a counter it has already seen."),
    "5. Impersonation attack (fake drone)": (
        sc_impersonate,
        "The attacker pretends to be Drone A but does not own its private key.",
        "Drone B asks the blockchain for Drone A's registered address. The attacker's signature does not match, so no session is created."),
    "6. Compromised drone (revocation)": (
        sc_revoked,
        "Drone A is captured. The ground station revokes it, but it keeps transmitting.",
        "Drone B checks the ledger on every message. Once the contract marks Drone A inactive, its packets are dropped."),
}

# ------------------------------------------------------------------ animation
HTML = r"""
<!DOCTYPE html><html><head><meta charset="utf-8">
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=Sora:wght@600;700&display=swap');
*{box-sizing:border-box}
body{margin:0;font-family:'IBM Plex Sans',Arial,sans-serif;color:#14202E;background:transparent}
.bar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:10px}
button{font-family:inherit;font-weight:600;font-size:14px;padding:8px 16px;border-radius:8px;border:1px solid #10233B;background:#10233B;color:#fff;cursor:pointer}
button.sec{background:#fff;color:#10233B}
select{font-family:inherit;padding:7px;border-radius:8px;border:1px solid #B9C7D8}
#count{color:#5B6B7C;font-size:14px;margin-left:auto}
.caption{background:#fff;border-left:6px solid #0E8A8A;border-radius:10px;padding:12px 16px;font-size:16px;margin-bottom:10px;min-height:48px}
svg{width:100%;height:auto;background:#fff;border-radius:14px;box-shadow:0 1px 3px rgba(16,35,59,.1)}
.node rect{fill:#fff;stroke:#10233B;stroke-width:2.5}
.node.led rect{fill:#E6F3F3;stroke:#0E8A8A}
.node.atk rect{fill:#FFF1EF;stroke:#C93C3C}
.node.hot rect{stroke-width:5}
.node.bad rect{stroke:#C93C3C;stroke-width:6}
.node.good rect{stroke:#1E9E5A;stroke-width:6}
.node.shake{animation:shake .5s}
@keyframes shake{0%,100%{transform:translate(0,0)}20%{transform:translate(-6px,0)}40%{transform:translate(6px,0)}60%{transform:translate(-5px,0)}80%{transform:translate(5px,0)}}
.node text{font-family:'Sora',Arial,sans-serif}
#log{margin-top:10px;max-height:210px;overflow:auto;background:#fff;border-radius:12px;padding:8px;box-shadow:0 1px 3px rgba(16,35,59,.1)}
.item{border-left:5px solid #0E8A8A;padding:6px 10px;margin:4px 0;font-size:14px;background:#F6F8FA;border-radius:6px}
.item small{display:block;color:#5B6B7C;font-size:12px;word-break:break-all}
.item.ok{border-color:#1E9E5A}.item.attack{border-color:#D98E04}.item.blocked{border-color:#C93C3C}
#result{display:none;margin-top:10px;padding:14px 18px;border-radius:12px;background:#DDF3EE;border-left:6px solid #1E9E5A;color:#0B4F4F;font-size:16px;font-weight:600}
.legend{display:flex;gap:16px;flex-wrap:wrap;font-size:13px;color:#5B6B7C;margin-top:8px}
.legend i{display:inline-block;width:11px;height:11px;border-radius:50%;margin-right:6px;vertical-align:middle}
</style></head><body>
<div class="bar">
 <button id="play">⏸ Pause</button><button class="sec" id="next">Next step</button><button class="sec" id="restart">Restart</button>
 <label style="font-size:14px">Speed <select id="speed"><option value="1.7">Slow</option><option value="1" selected>Normal</option><option value="0.6">Fast</option></select></label>
 <span id="count"></span>
</div>
<div class="caption" id="caption">Starting…</div>
<svg id="stage" viewBox="0 0 900 430"></svg>
<div class="legend"><span><i style="background:#0E8A8A"></i>Normal message</span><span><i style="background:#D98E04"></i>Attacker action</span><span><i style="background:#1E9E5A"></i>Verified</span><span><i style="background:#C93C3C"></i>Blocked</span></div>
<div id="result"></div>
<div id="log"></div>
<script>
const DATA = __DATA__;
const STEPS = DATA.steps, NAMES = DATA.names;
const COL = {normal:"#0E8A8A", ok:"#1E9E5A", attack:"#D98E04", blocked:"#C93C3C"};
const BADGE = {ok:"✔ VERIFIED", blocked:"✖ BLOCKED", attack:"⚠ ATTACK"};
const POS = {A:{x:120,y:215}, B:{x:780,y:215}, L:{x:450,y:80}, X:{x:450,y:355}};
const sh = s => s.length > 17 ? s.slice(0,15)+"…" : s;
const TITLE = {A:"🚁 Drone A", B:"🚁 Drone B", L:"⛓ Blockchain", X:"😈 Attacker"};
const SUB = {A:sh(NAMES.A), B:sh(NAMES.B), L:"Smart contract", X:"Man in the middle"};
const NS = "http://www.w3.org/2000/svg";
const svg = document.getElementById("stage");
function el(tag, attrs, parent, text){ const e=document.createElementNS(NS,tag); for(const k in attrs) e.setAttribute(k,attrs[k]); if(text!==undefined) e.textContent=text; (parent||svg).appendChild(e); return e; }
const esc = s => String(s).replace(/[&<>]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;"}[c]));

const lines = {};
[["A","B",0],["A","L",1],["B","L",1],["A","X",1],["X","B",1]].forEach(([a,b,dash])=>{
  const l = el("line",{x1:POS[a].x,y1:POS[a].y,x2:POS[b].x,y2:POS[b].y,stroke:"#C5CFDA","stroke-width":3,"stroke-linecap":"round"});
  if(dash) l.setAttribute("stroke-dasharray","3 8");
  lines[[a,b].sort().join("")] = l;
});
el("text",{x:450,y:205,"text-anchor":"middle","font-size":13,fill:"#7B8A9A"},null,"wireless link");

const nodes = {};
for(const k of ["A","B","L","X"]){
  const g = el("g",{class:"node "+(k==="L"?"led":k==="X"?"atk":""),transform:`translate(${POS[k].x},${POS[k].y})`});
  el("rect",{x:-76,y:-36,width:152,height:72,rx:14},g);
  el("text",{x:0,y:-6,"text-anchor":"middle","font-size":15,"font-weight":700,fill:"#14202E"},g,TITLE[k]);
  el("text",{x:0,y:16,"text-anchor":"middle","font-size":11,fill:"#5B6B7C"},g,SUB[k]);
  nodes[k]=g;
}
const dot = el("circle",{r:10,cx:-50,cy:-50,fill:"#0E8A8A",stroke:"#fff","stroke-width":3});
dot.style.display="none";
const badge = el("g",{}); badge.style.display="none";
const bRect = el("rect",{width:150,height:30,rx:15,x:-75,y:-15},badge);
const bText = el("text",{x:0,y:5,"text-anchor":"middle","font-size":13,"font-weight":700,fill:"#fff"},badge);

const cap = document.getElementById("caption"), logEl = document.getElementById("log"),
      countEl = document.getElementById("count"), resEl = document.getElementById("result"),
      playBtn = document.getElementById("play"), speedEl = document.getElementById("speed");
const sleep = ms => new Promise(r => setTimeout(r, ms));
function edge(a,b,off){ const dx=b.x-a.x, dy=b.y-a.y, d=Math.hypot(dx,dy); return {x:a.x+dx/d*off, y:a.y+dy/d*off}; }

function travel(s,color,ms){
  return new Promise(res=>{
    const a=POS[s.frm], b=POS[s.to], p0=edge(a,b,84), p1=edge(b,a,84);
    dot.setAttribute("fill",color); dot.style.display="block";
    const t0=performance.now();
    (function f(t){
      const k=Math.min(1,(t-t0)/ms), e=k<.5?2*k*k:1-Math.pow(-2*k+2,2)/2;
      dot.setAttribute("cx",p0.x+(p1.x-p0.x)*e); dot.setAttribute("cy",p0.y+(p1.y-p0.y)*e);
      k<1?requestAnimationFrame(f):res();
    })(t0);
  });
}
function showBadge(node,kind){
  if(!BADGE[kind]) return;
  const p=POS[node], below = node==="X";
  badge.setAttribute("transform",`translate(${p.x},${p.y+(below?62:-62)})`);
  bRect.setAttribute("fill",COL[kind]); bText.textContent=BADGE[kind]; badge.style.display="block";
}
function addLog(i,s){
  const d=document.createElement("div"); d.className="item "+s.kind;
  d.innerHTML=`<b>${i+1}.</b> ${esc(s.label)}${s.detail?`<small>${esc(s.detail)}</small>`:""}`;
  logEl.appendChild(d); logEl.scrollTop=logEl.scrollHeight;
}
async function doStep(i){
  const s=STEPS[i], col=COL[s.kind]||COL.normal, sp=+document.getElementById("speed").value;
  cap.innerHTML=`Step ${i+1} of ${STEPS.length}: <b>${esc(s.label)}</b>`; cap.style.borderLeftColor=col;
  countEl.textContent=`${i+1} / ${STEPS.length}`; addLog(i,s);
  const key=[s.frm,s.to].sort().join(""), ln=lines[key];
  nodes[s.frm].classList.add("hot");
  if(s.frm!==s.to){
    if(ln){ ln.setAttribute("stroke",col); }
    await travel(s,col,950*sp);
  }
  nodes[s.to].classList.add("hot");
  if(s.kind==="blocked"){ nodes[s.to].classList.add("bad","shake"); }
  if(s.kind==="ok"){ nodes[s.to].classList.add("good"); }
  showBadge(s.to,s.kind);
  await sleep(1300*sp);
  badge.style.display="none"; dot.style.display="none";
  if(ln) ln.setAttribute("stroke","#C5CFDA");
  for(const k in nodes) nodes[k].classList.remove("hot","bad","good","shake");
}
let playing=true, running=false, idx=0;
function finish(){
  resEl.style.display="block"; resEl.innerHTML=(DATA.defended?"✔ ":"")+esc(DATA.outcome);
  cap.innerHTML="<b>Scenario complete.</b>"; playBtn.textContent="↻ Replay"; playing=false;
}
async function loop(){
  if(running) return; running=true;
  while(playing && idx<STEPS.length){ await doStep(idx); idx++; }
  running=false;
  if(idx>=STEPS.length) finish();
}
function reset(){ idx=0; logEl.innerHTML=""; resEl.style.display="none"; countEl.textContent=""; }
playBtn.onclick=()=>{
  if(idx>=STEPS.length && !running){ reset(); }
  playing=!playing; playBtn.textContent=playing?"⏸ Pause":"▶ Play"; if(playing) loop();
};
document.getElementById("next").onclick=async()=>{
  if(running) return; if(idx>=STEPS.length) return;
  playing=false; playBtn.textContent="▶ Play"; running=true; await doStep(idx); idx++; running=false;
  if(idx>=STEPS.length) finish();
};
document.getElementById("restart").onclick=()=>{
  playing=false; const wait=setInterval(()=>{ if(!running){ clearInterval(wait); reset(); playing=true; playBtn.textContent="⏸ Pause"; loop(); } },50);
};
loop();
</script></body></html>
"""


def build_html(A, B, t, outcome, defended):
    data = {"steps": t.steps, "names": {"A": A.id, "B": B.id}, "outcome": outcome, "defended": defended}
    return HTML.replace("__DATA__", json.dumps(data))


# ------------------------------------------------------------------ page
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Sora:wght@600;700&display=swap');
.block-container{max-width:1200px;padding-top:1.5rem}
.ttl{background:#10233B;border-bottom:4px solid #0E8A8A;border-radius:14px;padding:22px 28px;margin-bottom:18px}
.ttl h1{font-family:'Sora',sans-serif;color:#fff;font-size:1.7rem;margin:0}
.ttl p{color:#B9C7D8;margin:8px 0 0}
</style>
<div class="ttl"><h1>Drone-to-Drone Attack Simulation</h1>
<p>Two drones communicate through blockchain-verified identities. Pick an attack and watch it happen and get stopped. Every step is a real signature, ledger lookup and encryption check.</p></div>
""", unsafe_allow_html=True)

c1, c2 = st.columns([3, 1], vertical_alignment="bottom")
choice = c1.selectbox("Scenario", list(SCENARIOS))
run = c2.button("Run on the blockchain", type="primary", width="stretch")

_, attack_txt, defense_txt = SCENARIOS[choice]
a, b = st.columns(2)
a.info(f"**What happens:** {attack_txt}")
b.success(f"**How the system responds:** {defense_txt}")

if run:
    with st.spinner("Running real transactions and checks..."):
        fn = SCENARIOS[choice][0]
        A, B, t, outcome, defended = fn()
    st.session_state["res"] = (choice, A, B, t, outcome, defended)

res = st.session_state.get("res")
if res:
    name, A, B, t, outcome, defended = res
    st.markdown(f"#### {name}")
    components.html(build_html(A, B, t, outcome, defended), height=980, scrolling=True)
    with st.expander("Technical trace (what really happened)"):
        st.dataframe(pd.DataFrame(t.steps).rename(columns={
            "frm": "From", "to": "To", "label": "Step", "kind": "Type", "detail": "Detail"}),
            width="stretch", hide_index=True)
else:
    st.markdown("Choose a scenario and press **Run on the blockchain**.")

st.divider()
st.markdown("#### Summary of attacks and defenses")
st.dataframe(pd.DataFrame([
    ["Eavesdropping", "Copies packets from the air", "AES-256-GCM encryption", "Attacker sees random bytes"],
    ["Tampering", "Changes a packet in transit", "GCM authentication tag", "Packet rejected"],
    ["Replay", "Re-sends an old valid packet", "Increasing packet counters", "Packet rejected"],
    ["Impersonation", "Claims to be a real drone", "Signature checked against the on-chain address", "No session created"],
    ["Compromised drone", "A banned drone keeps sending", "Revocation on the smart contract, checked per message", "Messages dropped"],
], columns=["Attack", "What the attacker does", "Defense", "Result"]), width="stretch", hide_index=True)