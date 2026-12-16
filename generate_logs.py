
import random
import pandas as pd

from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)

users = [
    "alice",
    "bob",
    "charlie",
    "david",
    "admin"
]

normal_ips = [
    "192.168.1.10",
    "192.168.1.12",
    "192.168.1.15",
    "192.168.1.20"
]

devices = [
    "Workstation-01",
    "Server-01",
    "Laptop-01"
]

logs = []

# Start six days ago
start_date = (
    datetime.now() - timedelta(days=6)
).replace(
    hour=8,
    minute=0,
    second=0,
    microsecond=0
)

# Generate seven days of normal activity
for day in range(7):

    day_start = start_date + timedelta(days=day)

    for i in range(500):

        logs.append({
            "timestamp": day_start + timedelta(minutes=i),
            "username": random.choice(users),
            "source_ip": random.choice(normal_ips),
            "event_type": "LOGIN",
            "status": random.choices(
                ["SUCCESS", "FAILED"],
                weights=[90, 10]
            )[0],
            "device": random.choice(devices)
        })


# Day 2: Simulated brute-force attack
attack_day = start_date + timedelta(days=1, hours=3)

for i in range(30):

    logs.append({
        "timestamp": attack_day + timedelta(seconds=i * 2),
        "username": "admin",
        "source_ip": "203.0.113.50",
        "event_type": "LOGIN",
        "status": "FAILED",
        "device": "Server-01"
    })


# Day 3: Simulated password spraying
attack_day = start_date + timedelta(days=2, hours=5)

for i, user in enumerate(users):

    logs.append({
        "timestamp": attack_day + timedelta(seconds=i * 10),
        "username": user,
        "source_ip": "198.51.100.25",
        "event_type": "LOGIN",
        "status": "FAILED",
        "device": "Server-01"
    })


# Day 4: Simulated unusual login activity
attack_day = (
    start_date + timedelta(days=3)
).replace(hour=2)

for i in range(3):

    logs.append({
        "timestamp": attack_day + timedelta(minutes=i * 5),
        "username": "alice",
        "source_ip": "203.0.113.75",
        "event_type": "LOGIN",
        "status": "SUCCESS",
        "device": "Server-01"
    })


# Day 5: Simulated account compromise
attack_day = start_date + timedelta(days=4, hours=6)

for i in range(8):

    logs.append({
        "timestamp": attack_day + timedelta(seconds=i * 10),
        "username": "david",
        "source_ip": "198.51.100.99",
        "event_type": "LOGIN",
        "status": "FAILED",
        "device": "Server-01"
    })

logs.append({
    "timestamp": attack_day + timedelta(seconds=90),
    "username": "david",
    "source_ip": "198.51.100.99",
    "event_type": "LOGIN",
    "status": "SUCCESS",
    "device": "Server-01"
})


# Day 7: Another simulated brute-force attack
attack_day = start_date + timedelta(days=6, hours=2)

for i in range(20):

    logs.append({
        "timestamp": attack_day + timedelta(seconds=i * 3),
        "username": "bob",
        "source_ip": "203.0.113.80",
        "event_type": "LOGIN",
        "status": "FAILED",
        "device": "Workstation-01"
    })


# Convert logs into a DataFrame
df = pd.DataFrame(logs)

df = df.sort_values("timestamp")

# Save as a separate CSV file
output_path = (
    Path(__file__).parent /
    "data" /
    "weekly_logs.csv"
)

output_path.parent.mkdir(exist_ok=True)

df.to_csv(output_path, index=False)

print("Weekly security logs generated successfully!")
print(f"Total events generated: {len(df)}")
print(f"Unique IP addresses: {df['source_ip'].nunique()}")
print(f"File saved to: {output_path}")
