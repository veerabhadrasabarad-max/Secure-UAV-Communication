import contextlib
import io
import json
import math
import random
import time

# Reuse the Drone / GCS classes from secure_uav.py (its demo output is hidden)
with contextlib.redirect_stdout(io.StringIO()):
    import secure_uav as su

NUM_DRONES = 3      # how many drones fly
TICKS = 30          # how many telemetry rounds
INTERVAL = 1.0      # seconds between rounds
HOME = (12.9716, 77.5946)   # Bengaluru


class FlightSim:
    """Simple flight model: drifting heading, climb to cruise altitude, draining battery."""

    def __init__(self, drone):
        self.drone = drone
        self.lat = HOME[0] + random.uniform(-0.002, 0.002)
        self.lon = HOME[1] + random.uniform(-0.002, 0.002)
        self.alt = 0.0
        self.battery = 100.0
        self.heading = random.uniform(0, 360)
        self.cruise = random.choice([50, 60, 70])

    def step(self):
        self.heading += random.uniform(-15, 15)
        rad = math.radians(self.heading)
        self.lat += 0.00003 * math.cos(rad)          # about 3 m per tick
        self.lon += 0.00003 * math.sin(rad)
        self.alt += (self.cruise - self.alt) * 0.15 + random.uniform(-0.4, 0.4)
        self.battery = max(0.0, self.battery - random.uniform(0.15, 0.35))
        return {
            "id": self.drone.id,
            "t": int(time.time()),
            "lat": round(self.lat, 6),
            "lon": round(self.lon, 6),
            "alt": round(max(self.alt, 0), 1),
            "battery": round(self.battery, 1),
        }


gcs = su.GCS()
tag = int(time.time()) % 100000
sims = []
for i in range(1, NUM_DRONES + 1):
    d = su.Drone(f"TEL{tag}_{i}")
    gcs.register(d.id, d.acct.address)
    ok, info = d.handshake(gcs)
    assert ok, info
    sims.append(FlightSim(d))
print(f"{NUM_DRONES} drones registered and authenticated. Flying for {TICKS} rounds...\n")

with open("telemetry_log.jsonl", "w") as log:
    for tick in range(1, TICKS + 1):
        for s in sims:
            data = s.step()
            text = json.dumps(data, separators=(",", ":"))
            pt, status = gcs.receive(s.drone.id, s.drone.send(text.encode()))
            log.write(text + "\n")      # exact message text, for the Verify tab
            print(f"[{tick:02d}] {s.drone.id}  lat={data['lat']}  lon={data['lon']}  "
                  f"alt={data['alt']} m  battery={data['battery']}%  -> {status}")
        time.sleep(INTERVAL)

print("\nDone. Every message was encrypted, authenticated and its hash anchored on-chain.")
print("Exact message texts saved in telemetry_log.jsonl (paste one into Verify integrity).")