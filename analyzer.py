
import pandas as pd


def load_logs(file):
    df = pd.read_csv(file)

    required_columns = {
        "timestamp", "username", "source_ip",
        "event_type", "status", "device"
    }

    if not required_columns.issubset(df.columns):
        raise ValueError("CSV file is missing required columns.")

    df["timestamp"] = pd.to_datetime(df["timestamp"])

    df["status"] = df["status"].str.strip().str.upper()

    return df


def get_summary(df):
    total_events = len(df)

    successful_logins = len(
        df[df["status"] == "SUCCESS"]
    )

    failed_logins = len(
        df[df["status"] == "FAILED"]
    )

    unique_ips = df["source_ip"].nunique()

    failure_rate = (
        failed_logins / total_events * 100
        if total_events > 0 else 0
    )

    return {
        "total_events": total_events,
        "successful_logins": successful_logins,
        "failed_logins": failed_logins,
        "unique_ips": unique_ips,
        "failure_rate": round(failure_rate, 2)
    }


def get_failed_logins_by_ip(df):
    failed = df[df["status"] == "FAILED"]

    results = (
        failed.groupby("source_ip")
        .size()
        .reset_index(name="failed_attempts")
        .sort_values("failed_attempts", ascending=False)
    )

    return results



def detect_brute_force(df, threshold=10, minutes=5):

    alerts = []

    failed = df[
        (df["event_type"] == "LOGIN") &
        (df["status"] == "FAILED")
    ]

    for (ip, user), group in failed.groupby(
        ["source_ip", "username"]
    ):

        group = group.sort_values("timestamp")

        for start_time in group["timestamp"]:

            end_time = start_time + pd.Timedelta(
                minutes=minutes
            )

            window = group[
                (group["timestamp"] >= start_time) &
                (group["timestamp"] <= end_time)
            ]

            if len(window) >= threshold:

                alerts.append({
                    "threat": "Potential Brute Force",
                    "source_ip": ip,
                    "username": user,
                    "timestamp": start_time,
                    "details": (
                        f"{len(window)} failed attempts "
                        f"within {minutes} minutes"
                    )
                })

                break

    return alerts



def detect_password_spraying(df, threshold=5, minutes=5):

    alerts = []

    failed = df[
        (df["event_type"] == "LOGIN") &
        (df["status"] == "FAILED")
    ]

    for ip, group in failed.groupby("source_ip"):

        group = group.sort_values("timestamp")

        for start_time in group["timestamp"]:

            end_time = start_time + pd.Timedelta(
                minutes=minutes
            )

            window = group[
                (group["timestamp"] >= start_time) &
                (group["timestamp"] <= end_time)
            ]

            unique_users = window["username"].nunique()

            if unique_users >= threshold:

                alerts.append({
                    "threat": "Potential Password Spraying",
                    "source_ip": ip,
                    "username": ", ".join(
                        sorted(window["username"].unique())
                    ),
                    "timestamp": start_time,
                    "details": (
                        f"{unique_users} accounts targeted "
                        f"within {minutes} minutes"
                    )
                })

                break

    return alerts



def detect_unusual_logins(df, start_hour=7, end_hour=19):

    alerts = []

    successful = df[
        (df["event_type"] == "LOGIN") &
        (df["status"] == "SUCCESS")
    ]

    for _, row in successful.iterrows():

        hour = row["timestamp"].hour

        if hour < start_hour or hour >= end_hour:

            alerts.append({
                "threat": "Unusual Login Time",
                "source_ip": row["source_ip"],
                "username": row["username"],
                "timestamp": row["timestamp"],
                "details": (
                    "Successful login outside "
                    "normal business hours"
                )
            })

    return alerts



def detect_account_compromise(df, threshold=5, minutes=5):

    alerts = []

    logins = df[df["event_type"] == "LOGIN"]

    for (ip, user), group in logins.groupby(
        ["source_ip", "username"]
    ):

        group = group.sort_values("timestamp")

        successful = group[group["status"] == "SUCCESS"]

        for _, row in successful.iterrows():

            success_time = row["timestamp"]

            start_time = success_time - pd.Timedelta(
                minutes=minutes
            )

            previous_failures = group[
                (group["status"] == "FAILED") &
                (group["timestamp"] >= start_time) &
                (group["timestamp"] < success_time)
            ]

            if len(previous_failures) >= threshold:

                alerts.append({
                    "threat": "Potential Account Compromise",
                    "source_ip": ip,
                    "username": user,
                    "timestamp": success_time,
                    "details": (
                        "Successful login following "
                        f"{len(previous_failures)} "
                        "failed attempts"
                    )
                })

    return alerts



def detect_all_threats(df):

    alerts = []

    alerts.extend(detect_brute_force(df))
    alerts.extend(detect_password_spraying(df))
    alerts.extend(detect_unusual_logins(df))
    alerts.extend(detect_account_compromise(df))

    columns = [
        "threat",
        "source_ip",
        "username",
        "timestamp",
        "details"
    ]

    results = pd.DataFrame(alerts, columns=columns)

    return results.sort_values("timestamp")


def classify_alerts(alerts):

    alerts = alerts.copy()

    severity_map = {
        "Potential Account Compromise": "Critical",
        "Potential Brute Force": "High",
        "Potential Password Spraying": "High",
        "Unusual Login Time": "Medium"
    }

    risk_map = {
        "Critical": 100,
        "High": 75,
        "Medium": 40,
        "Low": 10
    }

    alerts["severity"] = (
        alerts["threat"]
        .map(severity_map)
        .fillna("Low")
    )

    alerts["risk_score"] = (
        alerts["severity"].map(risk_map)
    )

    return alerts


def add_response_actions(alerts):

    alerts = alerts.copy()

    response_map = {
        "Potential Account Compromise": (
            "Verify login activity, investigate the "
            "account, and revoke sessions or reset "
            "credentials if compromise is confirmed."
        ),

        "Potential Brute Force": (
            "Review authentication logs, investigate "
            "the source IP, and consider rate limiting "
            "or blocking if malicious activity is verified."
        ),

        "Potential Password Spraying": (
            "Investigate targeted accounts, review "
            "MFA settings, and assess the source IP."
        ),

        "Unusual Login Time": (
            "Verify user activity and determine "
            "whether the login was authorized."
        )
    }

    alerts["recommended_action"] = (
        alerts["threat"]
        .map(response_map)
        .fillna("Review and monitor suspicious activity.")
    )

    return alerts


def calculate_ip_risk(alerts):

    risk_summary = (
        alerts.groupby("source_ip")
        .agg(
            total_alerts=("threat", "count"),
            unique_threats=("threat", "nunique"),
            total_risk_points=("risk_score", "sum"),
            risk_score=("risk_score", "max")
        )
        .reset_index()
    )

    def get_risk_level(score):

        if score >= 90:
            return "Critical"

        elif score >= 70:
            return "High"

        elif score >= 30:
            return "Medium"

        else:
            return "Low"

    risk_summary["risk_level"] = (
        risk_summary["risk_score"]
        .apply(get_risk_level)
    )

    return risk_summary.sort_values(
        ["risk_score", "total_risk_points"],
        ascending=False
    )


def enrich_alerts(alerts):

    alerts = classify_alerts(alerts)

    alerts = add_response_actions(alerts)

    return alerts



def get_authentication_timeline(df, interval="15min"):

    logins = df[df["event_type"] == "LOGIN"].copy()

    timeline = (
        logins.groupby([
            pd.Grouper(
                key="timestamp",
                freq=interval
            ),
            "status"
        ])
        .size()
        .reset_index(name="event_count")
    )

    return timeline.sort_values("timestamp")



def get_targeted_accounts(df):

    failed = df[
        (df["event_type"] == "LOGIN") &
        (df["status"] == "FAILED")
    ]

    targeted_accounts = (
        failed.groupby("username")
        .agg(
            failed_attempts=("status", "count"),
            unique_source_ips=("source_ip", "nunique"),
            targeted_devices=("device", "nunique")
        )
        .reset_index()
        .sort_values(
            "failed_attempts",
            ascending=False
        )
    )

    return targeted_accounts
