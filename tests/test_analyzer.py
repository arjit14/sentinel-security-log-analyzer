
import pandas as pd

from analyzer import (
    detect_brute_force,
    detect_password_spraying,
    detect_unusual_logins,
    detect_account_compromise
)


def create_logs(
    count=10,
    status="FAILED",
    unique_users=False,
    start="2026-12-01 10:00:00",
    frequency="10s"
):
    return pd.DataFrame({
        "timestamp": pd.date_range(
            start=start,
            periods=count,
            freq=frequency
        ),
        "username": [
            f"user{i}" if unique_users else "admin"
            for i in range(count)
        ],
        "source_ip": ["192.168.1.100"] * count,
        "event_type": ["LOGIN"] * count,
        "status": [status] * count,
        "device": ["Windows"] * count
    })


# Test 1: Detect brute force
def test_brute_force():
    df = create_logs(count=15)

    alerts = detect_brute_force(df)

    assert len(alerts) == 1
    assert alerts[0]["threat"] == "Potential Brute Force"


# Test 2: Normal activity
def test_normal_activity():
    df = create_logs(count=2)

    alerts = detect_brute_force(df)

    assert len(alerts) == 0


# Test 3: Successful logins
def test_successful_logins():
    df = create_logs(
        count=15,
        status="SUCCESS"
    )

    alerts = detect_brute_force(df)

    assert len(alerts) == 0


# Test 4: Password spraying
def test_password_spraying():
    df = create_logs(
        count=10,
        unique_users=True
    )

    alerts = detect_password_spraying(df)

    assert len(alerts) == 1
    assert alerts[0]["threat"] == "Potential Password Spraying"


# Test 5: Unusual login time
def test_unusual_login():
    df = create_logs(
        count=1,
        status="SUCCESS",
        start="2026-12-01 02:00:00"
    )

    alerts = detect_unusual_logins(df)

    assert len(alerts) == 1
    assert alerts[0]["threat"] == "Unusual Login Time"


# Test 6: Normal login time
def test_normal_login_time():
    df = create_logs(
        count=1,
        status="SUCCESS"
    )

    alerts = detect_unusual_logins(df)

    assert len(alerts) == 0


# Test 7: Account compromise
def test_account_compromise():
    df = create_logs(count=8)

    df.loc[7, "status"] = "SUCCESS"

    alerts = detect_account_compromise(df)

    assert len(alerts) == 1
    assert alerts[0]["threat"] == "Potential Account Compromise"


# Test 8: Failed logins spread over time
def test_brute_force_time_window():
    df = create_logs(
        count=15,
        frequency="10min"
    )

    alerts = detect_brute_force(df)

    assert len(alerts) == 0
