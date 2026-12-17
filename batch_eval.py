import time, hashlib, io, contextlib, csv
with contextlib.redirect_stdout(io.StringIO()):
    import secure_uav as su
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

N_MSGS = 40
BATCH_SIZES = [1, 5, 10, 20]

gcs = su.GCS()
d = su.Drone(f"BT{int(time.time())%100000}")
su.tx(su.contract.functions.registerDrone(d.id, d.acct.address))
assert d.handshake(gcs)[0]

def decrypt_only(pkt):
    s = gcs.sessions[d.id]
    counter, nonce, ct = pkt
    pt = su.AESGCM(s["key"]).decrypt(nonce, ct, f"{d.id}|{counter}".encode())
    s["last"] = counter
    return pt

rows = []
for b in BATCH_SIZES:
    hashes, gas_total = [], 0
    t0 = time.perf_counter()
    for k in range(N_MSGS):
        pt = decrypt_only(d.send(f'{{"alt":{k},"battery":{90-k%10}}}'.encode()))
        hashes.append(hashlib.sha256(pt).digest())
        if len(hashes) == b:
            root = hashlib.sha256(b"".join(hashes)).digest()
            gas_total += su.tx(su.contract.functions.logTelemetry(d.id, root)).gasUsed
            hashes = []
    if hashes:
        root = hashlib.sha256(b"".join(hashes)).digest()
        gas_total += su.tx(su.contract.functions.logTelemetry(d.id, root)).gasUsed
    elapsed = time.perf_counter() - t0
    row = {"batch_size": b, "throughput_msg_s": N_MSGS / elapsed,
           "gas_per_message": gas_total / N_MSGS, "total_gas": gas_total}
    rows.append(row); print(row)

with open("batch_results.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=rows[0].keys()); w.writeheader(); w.writerows(rows)

x = [r["batch_size"] for r in rows]
for key, title, yl, fn in [
    ("throughput_msg_s", "Throughput vs batch size", "messages / second", "graph_batch_throughput.png"),
    ("gas_per_message", "Gas per message vs batch size", "gas", "graph_batch_gas.png")]:
    plt.figure(figsize=(6, 4))
    plt.plot(x, [r[key] for r in rows], marker="o")
    plt.title(title); plt.xlabel("Hashes per on-chain transaction"); plt.ylabel(yl)
    plt.grid(True); plt.tight_layout(); plt.savefig(fn, dpi=150); plt.close()
print("Saved batch_results.csv and 2 graphs")