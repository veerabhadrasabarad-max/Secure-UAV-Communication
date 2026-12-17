import hashlib
import html
import json
import time
from datetime import datetime

import altair as alt
import pandas as pd
import streamlit as st
from web3 import Web3
from eth_account import Account

st.set_page_config(
    page_title="UAV Ledger Console",
    page_icon="🛰️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------- design tokens
NAVY, TEAL, AMBER, RED, BLUE = "#18323B", "#5E7F4F", "#D9912B", "#B3312B", "#C0562F"
MUTED = "#7A6657"
EVENTS = ["DroneRegistered", "TelemetryLogged", "CommandLogged", "DroneRevoked"]
LABELS = {
    "DroneRegistered": "Drone registered",
    "TelemetryLogged": "Telemetry anchored",
    "CommandLogged": "Command logged",
    "DroneRevoked": "Drone revoked",
}
COLORS = {
    "DroneRegistered": TEAL,
    "TelemetryLogged": BLUE,
    "CommandLogged": AMBER,
    "DroneRevoked": RED,
}
COLS = ["block", "time", "event", "drone", "detail", "hash", "gas", "log_index"]

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=Sora:wght@500;600;700&display=swap');
html, body, .stApp, p, label, button, input, textarea, li { font-family: 'IBM Plex Sans', sans-serif; }
.block-container { padding-top: 1.2rem; padding-bottom: 3rem; max-width: 1400px; }
header[data-testid="stHeader"] { background: transparent; }
#MainMenu, footer { visibility: hidden; }

.hero { background-color: #10233B;
  background-image: linear-gradient(rgba(255,255,255,0.05) 1px, transparent 1px), linear-gradient(90deg, rgba(255,255,255,0.05) 1px, transparent 1px);
  background-size: 28px 28px; border-radius: 14px; padding: 28px 32px; margin-bottom: 18px;
  display: flex; justify-content: space-between; align-items: center; gap: 24px; flex-wrap: wrap;
  border-bottom: 4px solid #0E8A8A; }
.hero-title { font-family: 'Sora', sans-serif; font-weight: 700; font-size: 1.85rem; color: #FFFFFF; line-height: 1.2; }
.hero-sub { color: #B9C7D8; margin-top: 8px; font-size: 0.98rem; max-width: 640px; line-height: 1.5; }
.pills { display: flex; gap: 8px; flex-wrap: wrap; }
.pill { background: rgba(255,255,255,0.10); color: #E8EEF5; border: 1px solid rgba(255,255,255,0.18);
  border-radius: 999px; padding: 6px 14px; font-size: 0.85rem; white-space: nowrap; }
.pill.ok::before { content: ''; display: inline-block; width: 8px; height: 8px; border-radius: 50%;
  background: #3DDC97; margin-right: 8px; }

.kpis { display: grid; grid-template-columns: repeat(5, 1fr); gap: 14px; margin-bottom: 22px; }
.kpi { background: #FFFFFF; border-radius: 12px; padding: 16px 18px; border-left: 5px solid #0E8A8A;
  box-shadow: 0 1px 2px rgba(16,35,59,0.06); }
.kpi-label { color: #5B6B7C; font-size: 0.85rem; font-weight: 500; }
.kpi-value { font-family: 'Sora', sans-serif; font-size: 2rem; font-weight: 700; color: #14202E; line-height: 1.25; }
.kpi-note { color: #5B6B7C; font-size: 0.8rem; }

.stTabs [data-baseweb="tab-list"] { gap: 6px; border-bottom: 1px solid #D5DDE6; }
.stTabs button[data-baseweb="tab"] { font-weight: 600; padding: 10px 18px; }

.section-title { font-family: 'Sora', sans-serif; font-size: 1.15rem; font-weight: 600; color: #14202E; margin: 6px 0 12px; }
.section-note { color: #5B6B7C; font-size: 0.9rem; margin: -6px 0 14px; }

.fleet { display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 14px; }
.drone { background: #FFFFFF; border-radius: 12px; padding: 16px 18px; border-left: 5px solid #0E8A8A;
  box-shadow: 0 1px 2px rgba(16,35,59,0.06); }
.drone.revoked { border-left-color: #C93C3C; background: #FFF8F8; }
.drone-head { display: flex; justify-content: space-between; align-items: center; gap: 10px; }
.drone-id { font-family: 'Sora', sans-serif; font-weight: 600; font-size: 1.05rem; color: #14202E; word-break: break-all; }
.badge { font-size: 0.78rem; font-weight: 600; padding: 3px 10px; border-radius: 999px; white-space: nowrap; }
.badge.ok { background: #DDF3EE; color: #0B6B6B; }
.badge.bad { background: #FBE1E1; color: #A42B2B; }
.drone-addr { color: #5B6B7C; font-size: 0.82rem; margin: 6px 0 14px; word-break: break-all; }
.drone-stats { display: flex; gap: 22px; }
.drone-stats b { display: block; font-family: 'Sora', sans-serif; font-size: 1.15rem; color: #14202E; }
.drone-stats span { color: #5B6B7C; font-size: 0.78rem; }

.controls { display: grid; grid-template-columns: repeat(auto-fill, minmax(230px, 1fr)); gap: 12px; margin-top: 4px; }
.control { background: #FFFFFF; border-radius: 12px; padding: 14px 16px; border-top: 3px solid #2F5D8A;
  box-shadow: 0 1px 2px rgba(16,35,59,0.06); }
.control b { color: #14202E; font-size: 0.95rem; }
.control p { color: #5B6B7C; font-size: 0.84rem; margin: 6px 0 0; line-height: 1.45; }

.result { border-radius: 12px; padding: 16px 20px; margin-top: 10px; font-size: 1rem; line-height: 1.5; }
.result.ok { background: #DDF3EE; border-left: 5px solid #0E8A8A; color: #0B4F4F; }
.result.bad { background: #FBE1E1; border-left: 5px solid #C93C3C; color: #7A1F1F; }
.result b { font-family: 'Sora', sans-serif; }

.empty { background: #FFFFFF; border: 1px dashed #B9C7D8; border-radius: 12px; padding: 28px; color: #5B6B7C; text-align: center; }

.brand { font-family: 'Sora', sans-serif; font-weight: 700; font-size: 1.2rem; margin-bottom: 2px; }
.brand-sub { font-size: 0.85rem; opacity: 0.75; margin-bottom: 8px; }

@media (max-width: 900px) { .kpis { grid-template-columns: repeat(2, 1fr); } .hero-title { font-size: 1.4rem; } }

/* ============ TERRA THEME ============ */
.stApp {
  background-color: #F5EDE3;
  background-image:
    radial-gradient(1000px 500px at 90% -8%, rgba(192,86,47,0.16), transparent 60%),
    radial-gradient(900px 500px at -5% 10%, rgba(94,127,79,0.14), transparent 60%),
    linear-gradient(rgba(59,34,24,0.045) 1px, transparent 1px),
    linear-gradient(90deg, rgba(59,34,24,0.045) 1px, transparent 1px);
  background-size: auto, auto, 40px 40px, 40px 40px;
  background-attachment: fixed;
}

/* Hero */
.hero {
  background-color: #3B2218;
  background-image:
    linear-gradient(120deg, rgba(192,86,47,0.35), rgba(59,34,24,0) 60%),
    linear-gradient(rgba(255,255,255,0.05) 1px, transparent 1px),
    linear-gradient(90deg, rgba(255,255,255,0.05) 1px, transparent 1px);
  background-size: auto, 28px 28px, 28px 28px;
  border-bottom: 4px solid #C0562F;
  box-shadow: 0 10px 28px rgba(59,34,24,0.28);
}
.hero-sub { color: #E6D3BF; }
.pill { background: rgba(255,255,255,0.10); border-color: rgba(255,255,255,0.22); color: #F6EBDD; }
.pill.ok::before { background: #9CCB6B; box-shadow: 0 0 8px #9CCB6B; }

/* Cards */
.kpi, .drone, .control, .empty {
  background: #FFFDF9;
  box-shadow: 0 4px 14px rgba(59,34,24,0.10), 0 1px 2px rgba(59,34,24,0.06);
  transition: transform .15s ease, box-shadow .15s ease;
}
.kpi:hover, .drone:hover, .control:hover {
  transform: translateY(-2px);
  box-shadow: 0 10px 24px rgba(59,34,24,0.16);
}
.drone { border-left-color: #5E7F4F; }
.drone.revoked { border-left-color: #B3312B; background: #FFF5F1; }
.control { border-top-color: #C0562F; }
.kpi-label, .kpi-note, .drone-addr, .drone-stats span, .control p, .section-note { color: #7A6657; }
.kpi-value, .drone-id, .drone-stats b, .control b, .section-title { color: #2B1D14; }
.empty { border: 1px dashed #D3BFA9; }

/* Badges + results */
.badge.ok  { background: #E3EDD9; color: #44663A; }
.badge.bad { background: #F8DDD6; color: #9A2A1F; }
.result.ok  { background: #E3EDD9; border-left-color: #5E7F4F; color: #2F4A27; }
.result.bad { background: #F8DDD6; border-left-color: #B3312B; color: #7A1F16; }

/* Tabs */
.stTabs [data-baseweb="tab-list"] {
  background: rgba(255,253,249,0.75); border-radius: 10px; padding: 4px 6px; border-bottom: none;
}
.stTabs [aria-selected="true"] { color: #C0562F; }

/* Sidebar */
[data-testid="stSidebar"] {
  background: linear-gradient(180deg, #2E1A12 0%, #3B2218 60%, #4A2A1C 100%);
  border-right: 1px solid rgba(255,255,255,0.08);
}
[data-testid="stSidebar"] .stButton button {
  background: rgba(255,255,255,0.10); color: #FFFFFF; border: 1px solid rgba(255,255,255,0.28);
}
[data-testid="stSidebar"] .stButton button:hover:not(:disabled) {
  background: #C0562F; border-color: #C0562F;
}
[data-testid="stSidebar"] .stButton button:disabled { opacity: 0.4; }
[data-testid="stSidebar"] hr { border-color: rgba(255,255,255,0.15); }
.stButton button[kind="primary"] { background: #C0562F; color: #FFFFFF; border: none; font-weight: 600; }
.stButton button[kind="primary"]:hover { background: #A94626; }
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)


def esc(x):
    return html.escape(str(x))


def short(addr, a=8, b=6):
    s = str(addr)
    return s if len(s) <= a + b + 1 else f"{s[:a]}…{s[-b:]}"


# ---------------------------------------------------------------- connect
try:
    w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))
    dep = json.load(open("deployment.json"))
    contract = w3.eth.contract(address=dep["address"], abi=dep["abi"])
    connected = w3.is_connected()
except Exception:
    connected = False

if not connected:
    st.markdown(
        '<div class="hero"><div><div class="hero-title">Ledger offline</div>'
        '<div class="hero-sub">The dashboard cannot reach the blockchain. Start the node with '
        '<b>npx hardhat node</b>, deploy with <b>npx hardhat run scripts/deploy.js --network localhost</b>, '
        'then reload this page.</div></div></div>',
        unsafe_allow_html=True,
    )
    st.stop()

admin = w3.eth.accounts[0]
latest = w3.eth.block_number


# ---------------------------------------------------------------- data
@st.cache_data(show_spinner=False)
def load_events(_w3, _c, latest_block, address):
    rows, ts = [], {}
    for name in EVENTS:
        for e in getattr(_c.events, name).get_logs(from_block=0):
            bn = e["blockNumber"]
            if bn not in ts:
                ts[bn] = _w3.eth.get_block(bn)["timestamp"]
            gas = _w3.eth.get_transaction_receipt(e["transactionHash"])["gasUsed"]
            a, h, detail = e["args"], "", ""
            if name == "DroneRegistered":
                detail = a["addr"]
            elif name == "CommandLogged":
                h = Web3.to_hex(a["cmdHash"])
            elif name == "TelemetryLogged":
                h = Web3.to_hex(a["dataHash"])
            rows.append({
                "block": bn,
                "time": datetime.fromtimestamp(ts[bn]).strftime("%H:%M:%S"),
                "event": name, "drone": a["droneId"], "detail": detail,
                "hash": h, "gas": gas, "log_index": e["logIndex"],
            })
    df = pd.DataFrame(rows, columns=COLS)
    if not df.empty:
        df = df.sort_values(["block", "log_index"]).reset_index(drop=True)
    return df


df = load_events(w3, contract, latest, dep["address"])

drone_ids = list(dict.fromkeys(df[df.event == "DroneRegistered"].drone)) if not df.empty else []
fleet, active_ids = [], []
for i in drone_ids:
    is_active = contract.functions.isAuthorized(i).call()
    if is_active:
        active_ids.append(i)
    mine = df[df.drone == i]
    fleet.append({
        "id": i,
        "address": contract.functions.droneAddr(i).call(),
        "active": is_active,
        "telemetry": int((mine.event == "TelemetryLogged").sum()),
        "commands": int((mine.event == "CommandLogged").sum()),
        "last_block": int(mine.block.max()),
    })

n_tel = int((df.event == "TelemetryLogged").sum()) if not df.empty else 0
n_cmd = int((df.event == "CommandLogged").sum()) if not df.empty else 0

if "flash" in st.session_state:
    st.toast(st.session_state.pop("flash"), icon="✅")

# ---------------------------------------------------------------- sidebar
with st.sidebar:
    st.markdown('<div class="brand">🛰️ UAV Ledger</div><div class="brand-sub">Ground control console</div>',
                unsafe_allow_html=True)
    live = st.toggle("Live updates (every 3 s)", value=False)
    if st.button("Refresh now", width="stretch"):
        st.rerun()

    st.divider()
    st.markdown("**Register a drone**")
    new_id = st.text_input("Drone ID", placeholder="UAV_100", key="new_id")
    if st.button("Register on ledger", width="stretch"):
        nid = new_id.strip()
        if not nid:
            st.warning("Enter a drone ID first.")
        elif nid in drone_ids:
            st.warning(f"{nid} is already registered.")
        else:
            acct = Account.create()
            h = contract.functions.registerDrone(nid, acct.address).transact({"from": admin})
            w3.eth.wait_for_transaction_receipt(h)
            st.session_state["flash"] = f"{nid} registered on the ledger."
            st.rerun()
    st.caption("A new key pair is generated for the drone. Its address goes on-chain.")

    st.divider()
    st.markdown("**Revoke a drone**")
    if active_ids:
        target = st.selectbox("Active drone", active_ids, key="revoke_target")
        sure = st.checkbox("I understand this blocks the drone immediately")
        if st.button("Revoke access", width="stretch", disabled=not sure):
            h = contract.functions.revokeDrone(target).transact({"from": admin})
            w3.eth.wait_for_transaction_receipt(h)
            st.session_state["flash"] = f"{target} revoked. The contract now rejects it."
            st.rerun()
    else:
        st.caption("No active drones to revoke.")

    st.divider()
    st.caption(f"Network chain ID: {w3.eth.chain_id}")
    st.caption(f"Contract: {short(dep['address'])}")
    st.caption(f"Admin (GCS): {short(admin)}")

# ---------------------------------------------------------------- hero + KPIs
st.markdown(
    '<div class="hero"><div>'
    '<div class="hero-title">Blockchain-Based Secure UAV Communication</div>'
    '<div class="hero-sub">Drone identities, commands and telemetry fingerprints, anchored on a tamper-evident ledger and checked on every message.</div>'
    '</div><div class="pills">'
    f'<span class="pill ok">Ledger online</span><span class="pill">Block {latest}</span>'
    f'<span class="pill">Contract {esc(short(dep["address"], 6, 4))}</span>'
    '</div></div>',
    unsafe_allow_html=True,
)


def kpi(label, value, note, color):
    return (f'<div class="kpi" style="border-left-color:{color}"><div class="kpi-label">{label}</div>'
            f'<div class="kpi-value">{value}</div><div class="kpi-note">{note}</div></div>')


st.markdown(
    '<div class="kpis">'
    + kpi("Registered drones", len(drone_ids), "identities on the ledger", BLUE)
    + kpi("Active", len(active_ids), "allowed to authenticate", TEAL)
    + kpi("Revoked", len(drone_ids) - len(active_ids), "blocked by the contract", RED)
    + kpi("Telemetry anchored", n_tel, "message hashes on-chain", BLUE)
    + kpi("Commands logged", n_cmd, "command hashes on-chain", AMBER)
    + "</div>",
    unsafe_allow_html=True,
)

tab_fleet, tab_cmd, tab_audit, tab_verify, tab_stats = st.tabs(
    ["Fleet", "Command center", "Audit trail", "Verify integrity", "Analytics"]
)

# ---------------------------------------------------------------- Fleet
with tab_fleet:
    st.markdown('<div class="section-title">Fleet status</div>', unsafe_allow_html=True)
    if not fleet:
        st.markdown('<div class="empty">No drones yet. Register one from the sidebar, or run '
                    '<b>python secure_uav.py</b> in a terminal.</div>', unsafe_allow_html=True)
    else:
        cards = ""
        for d in fleet:
            cls = "drone" if d["active"] else "drone revoked"
            badge = '<span class="badge ok">Active</span>' if d["active"] else '<span class="badge bad">Revoked</span>'
            cards += (
                f'<div class="{cls}"><div class="drone-head"><span class="drone-id">{esc(d["id"])}</span>{badge}</div>'
                f'<div class="drone-addr">{esc(d["address"])}</div>'
                f'<div class="drone-stats"><div><b>{d["telemetry"]}</b><span>telemetry</span></div>'
                f'<div><b>{d["commands"]}</b><span>commands</span></div>'
                f'<div><b>#{d["last_block"]}</b><span>last block</span></div></div></div>'
            )
        st.markdown(f'<div class="fleet">{cards}</div>', unsafe_allow_html=True)

    st.markdown('<div class="section-title" style="margin-top:28px">Protections in this system</div>',
                unsafe_allow_html=True)
    st.markdown(
        '<div class="controls">'
        '<div class="control"><b>Identity</b><p>Each drone signs a one-time challenge. The signature must match the address stored on the ledger.</p></div>'
        '<div class="control"><b>Confidentiality</b><p>Messages are encrypted with AES-256-GCM using a session key from an ECDH exchange.</p></div>'
        '<div class="control"><b>Integrity</b><p>Any changed bit fails the GCM tag. A SHA-256 fingerprint is also anchored on-chain.</p></div>'
        '<div class="control"><b>Replay defence</b><p>Challenges are single use and packet counters must always increase.</p></div>'
        '<div class="control"><b>Revocation</b><p>A revoked drone is rejected by the smart contract on every message.</p></div>'
        '</div>',
        unsafe_allow_html=True,
    )

# ---------------------------------------------------------------- Command center
with tab_cmd:
    st.markdown('<div class="section-title">Command center</div>', unsafe_allow_html=True)
    st.markdown('<div class="section-note">Only the SHA-256 fingerprint of a command goes on-chain. The command text stays off-chain.</div>',
                unsafe_allow_html=True)
    if not active_ids:
        st.markdown('<div class="empty">No active drones. Register a drone from the sidebar to send commands.</div>',
                    unsafe_allow_html=True)
    else:
        left, right = st.columns([1, 1], gap="large")
        with left:
            tgt = st.selectbox("Drone", active_ids, key="cmd_drone")
            cmd = st.selectbox("Command", ["GOTO", "RETURN_HOME", "LAND", "HOLD"], key="cmd_type")
            if cmd == "GOTO":
                c1, c2, c3 = st.columns(3)
                lat = c1.number_input("Latitude", value=12.9716, format="%.4f")
                lon = c2.number_input("Longitude", value=77.5946, format="%.4f")
                alt_m = c3.number_input("Altitude (m)", value=50, step=5)
                params = f"{lat:.4f},{lon:.4f},{int(alt_m)}m"
                text = f"{tgt}|GOTO|{params}"
            else:
                text = f"{tgt}|{cmd}"
            st.caption("Command text")
            st.code(text, language="text")
            if st.button("Log command on ledger", type="primary"):
                digest = hashlib.sha256(text.encode()).digest()
                h = contract.functions.logCommand(tgt, digest).transact({"from": admin})
                rc = w3.eth.wait_for_transaction_receipt(h)
                st.session_state.setdefault("sent", []).insert(0, {
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "text": text,
                    "hash": "0x" + digest.hex(),
                    "block": rc.blockNumber,
                    "gas": rc.gasUsed,
                })
                st.session_state["flash"] = f"Command logged in block {rc.blockNumber}."
                st.rerun()
        with right:
            st.markdown("**Sent in this session**")
            sent = st.session_state.get("sent", [])
            if sent:
                st.dataframe(pd.DataFrame(sent), width="stretch", hide_index=True)
            else:
                st.markdown('<div class="empty">Commands you log appear here with their ledger hash.</div>',
                            unsafe_allow_html=True)

# ---------------------------------------------------------------- Audit trail
with tab_audit:
    st.markdown('<div class="section-title">Audit trail</div>', unsafe_allow_html=True)
    if df.empty:
        st.markdown('<div class="empty">No ledger events yet. Run <b>python demo.py</b> or '
                    '<b>python secure_uav.py</b>, then refresh.</div>', unsafe_allow_html=True)
    else:
        f1, f2 = st.columns([2, 1])
        types = f1.multiselect("Event types", EVENTS, default=EVENTS, format_func=lambda e: LABELS[e])
        who = f2.selectbox("Drone", ["All drones"] + drone_ids)
        view = df[df.event.isin(types)]
        if who != "All drones":
            view = view[view.drone == who]
        view = view.iloc[::-1].drop(columns=["log_index"])
        view = view.assign(event=view.event.map(LABELS)).rename(columns={
            "block": "Block", "time": "Time", "event": "Event", "drone": "Drone",
            "detail": "Address", "hash": "Fingerprint (SHA-256)", "gas": "Gas",
        })
        top, btn = st.columns([4, 1])
        top.caption(f"{len(view)} events, newest first")
        btn.download_button("Download CSV", view.to_csv(index=False).encode(),
                            file_name="uav_audit_log.csv", mime="text/csv", width="stretch")
        st.dataframe(view, width="stretch", hide_index=True, height=460)

# ---------------------------------------------------------------- Verify
with tab_verify:
    st.markdown('<div class="section-title">Verify integrity</div>', unsafe_allow_html=True)
    st.markdown('<div class="section-note">Paste a command or telemetry message. The console hashes it and looks for the same fingerprint on the ledger. Change one character and the match disappears.</div>',
                unsafe_allow_html=True)

    def load_last():
        st.session_state["verify_text"] = st.session_state["sent"][0]["text"]

    st.button("Load my last sent command", on_click=load_last,
              disabled=not st.session_state.get("sent"))
    msg = st.text_area("Message", key="verify_text", height=110,
                       placeholder="UAV1|GOTO|12.9716,77.5946,50m")
    if msg:
        digest = "0x" + hashlib.sha256(msg.encode()).hexdigest()
        st.caption("SHA-256 fingerprint")
        st.code(digest, language="text")
        hits = df[df.hash == digest] if not df.empty else df
        if len(hits):
            r = hits.iloc[0]
            st.markdown(
                f'<div class="result ok"><b>Authentic.</b> This exact message was anchored in block {r.block} '
                f'({esc(LABELS[r.event])}, drone {esc(r.drone)}).</div>', unsafe_allow_html=True)
        else:
            st.markdown(
                '<div class="result bad"><b>No match on the ledger.</b> The message was altered after logging, '
                'or it was never logged.</div>', unsafe_allow_html=True)

# ---------------------------------------------------------------- Analytics
with tab_stats:
    st.markdown('<div class="section-title">Ledger analytics</div>', unsafe_allow_html=True)
    if df.empty:
        st.markdown('<div class="empty">Charts appear once the ledger has events.</div>', unsafe_allow_html=True)
    else:
        order = [LABELS[e] for e in EVENTS]
        scale = alt.Scale(domain=order, range=[COLORS[e] for e in EVENTS])

        def finish(ch):
            return (ch.configure_view(stroke=None)
                    .configure_axis(labelColor=MUTED, titleColor=MUTED, gridColor="#E8DDD0",
                                    domain=False, labelFontSize=12, titleFontSize=12)
                    .configure_legend(labelColor=MUTED, titleColor=MUTED, orient="bottom"))

        counts = df.groupby("event").size().reset_index(name="count")
        counts["label"] = counts.event.map(LABELS)
        gas = df.groupby("event").gas.mean().round(0).reset_index()
        gas["label"] = gas.event.map(LABELS)

        a, b = st.columns(2, gap="large")
        with a:
            st.markdown("**Events by type**")
            ch = alt.Chart(counts).mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4, size=40).encode(
                x=alt.X("label:N", sort=order, title=None, axis=alt.Axis(labelAngle=0, labelLimit=110)),
                y=alt.Y("count:Q", title="Events"),
                color=alt.Color("label:N", scale=scale, legend=None),
                tooltip=[alt.Tooltip("label:N", title="Event"), alt.Tooltip("count:Q", title="Count")],
            ).properties(height=280)
            st.altair_chart(finish(ch), width="stretch")
        with b:
            st.markdown("**Average gas per event type**")
            ch = alt.Chart(gas).mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4, size=40).encode(
                x=alt.X("label:N", sort=order, title=None, axis=alt.Axis(labelAngle=0, labelLimit=110)),
                y=alt.Y("gas:Q", title="Gas"),
                color=alt.Color("label:N", scale=scale, legend=None),
                tooltip=[alt.Tooltip("label:N", title="Event"), alt.Tooltip("gas:Q", title="Avg gas", format=",.0f")],
            ).properties(height=280)
            st.altair_chart(finish(ch), width="stretch")

        st.markdown("**Gas used per transaction, by block**")
        pts = df.assign(label=df.event.map(LABELS))
        ch = alt.Chart(pts).mark_circle(size=90, opacity=0.9).encode(
            x=alt.X("block:Q", title="Block", axis=alt.Axis(tickMinStep=1)),
            y=alt.Y("gas:Q", title="Gas used"),
            color=alt.Color("label:N", scale=scale, title=None),
            tooltip=[alt.Tooltip("block:Q", title="Block"), alt.Tooltip("label:N", title="Event"),
                     alt.Tooltip("drone:N", title="Drone"), alt.Tooltip("gas:Q", title="Gas", format=",")],
        ).properties(height=300)
        st.altair_chart(finish(ch), width="stretch")

# ---------------------------------------------------------------- live mode
if live:
    time.sleep(3)
    st.rerun()