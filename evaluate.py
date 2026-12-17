import time, statistics, importlib, sys, io, contextlib

# Reuse the classes from secure_uav.py without running its demo output
with contextlib.redirect_stdout(io.StringIO()):
    import secure_uav as su

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

DRONE_COUNTS = [1, 5, 10, 20]
MSGS_PER_DRONE = 5
results = []

def gas_of(fn):
    return su.tx(fn).gasUsed

for n in DRONE_COUNTS:
    gcs = su.GCS()
    tag = int(time.time()) % 100000
    drones = [su.Drone(f"EV{tag}_{n}_{i}") for i in range(n)]

    reg_gas, hs_ms = [], []
    for d in drones:
        reg_gas.append(gas_of(su.contract.functions.registerDrone(d.id, d.acct.address)))
        t = time.perf_counter()
        ok, _ = d.handshake(gcs)
        hs_ms.append((time.perf_counter() - t) * 1000)
        assert ok

    msg_ms, log_gas = [], []
    t_all = time.perf_counter()
    for d in drones:
        for k in range(MSGS_PER_DRONE):
            data = f'{{"lat":12.97,"lon":77.59,"alt":{50+k},"battery":{90-k}}}'.encode()
            pkt = d.send(data)
            t = time.perf_counter()
            pt, status = gcs.receive(d.id, pkt)
            msg_ms.append((time.perf_counter() - t) * 1000)
            assert status == "ok"
    total_s = time.perf_counter() - t_all
    throughput = (n * MSGS_PER_DRONE) / total_s

    row = {
        "drones": n,
        "handshake_ms": statistics.mean(hs_ms),
        "message_ms": statistics.mean(msg_ms),
        "register_gas": statistics.mean(reg_gas),
        "throughput": throughput,
    }
    results.append(row)
    print(row)

# ---- Save CSV ----
import csv
with open("results.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=results[0].keys())
    w.writeheader(); w.writerows(results)

# ---- Plots ----
x = [r["drones"] for r in results]
def plot(key, title, ylabel, fname):
    plt.figure(figsize=(6, 4))
    plt.plot(x, [r[key] for r in results], marker="o")
    plt.title(title); plt.xlabel("Number of drones"); plt.ylabel(ylabel)
    plt.grid(True); plt.tight_layout(); plt.savefig(fname, dpi=150); plt.close()

plot("handshake_ms", "Authentication (handshake) latency", "ms", "graph_handshake.png")
plot("message_ms", "Secure message processing latency", "ms", "graph_message.png")
plot("register_gas", "Gas cost per drone registration", "gas", "graph_gas.png")
plot("throughput", "GCS throughput", "messages / second", "graph_throughput.png")
print("\nSaved: results.csv, graph_handshake.png, graph_message.png, graph_gas.png, graph_throughput.png")