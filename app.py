
import streamlit as st
import pandas as pd
import plotly.express as px
from reporting import (
    export_to_csv,
    generate_executive_summary,
    generate_incident_report
)

from analyzer import (
    load_logs,
    get_summary,
    get_failed_logins_by_ip,
    detect_all_threats,
    enrich_alerts,
    calculate_ip_risk,
    get_authentication_timeline,
    get_targeted_accounts
)

# Page configuration
st.set_page_config(
    page_title="Sentinel Security Log Analyzer",
    page_icon="🛡️",
    layout="wide"
)

# Chart color configuration
SEVERITY_COLORS = {
    "Critical": "#dc2626",
    "High": "#ea580c",
    "Medium": "#eab308",
    "Low": "#16a34a"
}

STATUS_COLORS = {
    "SUCCESS": "#16a34a",
    "FAILED": "#dc2626"
}


# Severity table formatting
def color_severity(value):

    colors = {
        "Critical": "background-color: #991b1b; color: white",
        "High": "background-color: #c2410c; color: white",
        "Medium": "background-color: #facc15; color: black",
        "Low": "background-color: #166534; color: white"
    }

    return colors.get(value, "")


# Application heading
st.title("🛡️ Sentinel Security Log Analyzer")

st.caption("Security Operations & Threat Monitoring Dashboard")

# Sidebar
st.sidebar.title("🛡️ Sentinel")

st.sidebar.header("Data Source")

uploaded_file = st.sidebar.file_uploader(
    "Upload security logs",
    type=["csv"]
)

st.sidebar.divider()

if uploaded_file is not None:

    try:

        # Load logs and detect threats before filtering
        df = load_logs(uploaded_file)

        if df.empty:
            st.warning("The uploaded CSV contains no events.")
            st.stop()

        all_alerts = enrich_alerts(
            detect_all_threats(df)
        )

        # -----------------------------
        # DASHBOARD FILTERS
        # -----------------------------

        st.sidebar.header("Dashboard Filters")

        min_date = df["timestamp"].min().date()
        max_date = df["timestamp"].max().date()

        date_range = st.sidebar.date_input(
            "Date range",
            value=(min_date, max_date),
            min_value=min_date,
            max_value=max_date
        )

        if len(date_range) != 2:
            st.info("Select a start and end date.")
            st.stop()

        start_date, end_date = date_range

        selected_ips = st.sidebar.multiselect(
            "Source IP",
            options=sorted(df["source_ip"].dropna().unique())
        )

        selected_users = st.sidebar.multiselect(
            "Username",
            options=sorted(df["username"].dropna().unique())
        )

        selected_severity = st.sidebar.multiselect(
            "Alert Severity",
            options=["Critical", "High", "Medium", "Low"],
            default=["Critical", "High", "Medium", "Low"]
        )

        interval = st.sidebar.selectbox(
            "Timeline interval",
            options=["5min", "15min", "30min", "1h"],
            index=1
        )

        st.sidebar.caption(
            "Empty IP and username selections include all values."
        )

        st.sidebar.divider()

        st.sidebar.caption("Sentinel v0.5 | Educational SIEM")

        # -----------------------------
        # APPLY FILTERS
        # -----------------------------

        start = pd.Timestamp(start_date)

        end = (
            pd.Timestamp(end_date) +
            pd.Timedelta(days=1)
        )

        filtered_df = df[
            (df["timestamp"] >= start) &
            (df["timestamp"] < end)
        ].copy()

        alerts = all_alerts[
            (all_alerts["timestamp"] >= start) &
            (all_alerts["timestamp"] < end)
        ].copy()

        # IP filter
        if selected_ips:

            filtered_df = filtered_df[
                filtered_df["source_ip"].isin(selected_ips)
            ]

            alerts = alerts[
                alerts["source_ip"].isin(selected_ips)
            ]

        # Username filter
        if selected_users:

            filtered_df = filtered_df[
                filtered_df["username"].isin(selected_users)
            ]

            alerts = alerts[
                alerts["username"].apply(
                    lambda value: any(
                        user in str(value).split(", ")
                        for user in selected_users
                    )
                )
            ]

        # Severity filter affects alerts only
        alerts = alerts[
            alerts["severity"].isin(selected_severity)
        ]

        # Calculate dashboard data
        summary = get_summary(filtered_df)

        ip_risk = calculate_ip_risk(alerts)

        timeline = get_authentication_timeline(
            filtered_df,
            interval
        )

        targeted_accounts = get_targeted_accounts(
            filtered_df
        )

        failed_ips = get_failed_logins_by_ip(
            filtered_df
        )

        st.success("Security logs loaded successfully!")

        st.caption(
            f"Showing {len(filtered_df)} of {len(df)} events "
            f"and {len(alerts)} of {len(all_alerts)} alerts."
        )

        # -----------------------------
        # SUMMARY METRICS
        # -----------------------------

        col1, col2, col3, col4, col5, col6 = st.columns(6)

        col1.metric(
            "Total Events",
            summary["total_events"]
        )

        col2.metric(
            "Successful Logins",
            summary["successful_logins"]
        )

        col3.metric(
            "Failed Logins",
            summary["failed_logins"]
        )

        col4.metric(
            "Unique IPs",
            summary["unique_ips"]
        )

        col5.metric(
            "Failure Rate",
            f'{summary["failure_rate"]}%'
        )

        col6.metric(
            "Threat Alerts",
            len(alerts)
        )

        st.divider()

        # -----------------------------
        # NAVIGATION TABS
        # -----------------------------

        overview, threats, risk, logs, reports = st.tabs([
    "📊 Overview",
    "🚨 Threat Detection",
    "🎯 IP Risk Analysis",
    "📋 Event Logs",
    "📄 Reports"
])

        # -----------------------------
        # TAB 1: OVERVIEW
        # -----------------------------

        with overview:

            st.subheader("Authentication Activity Timeline")

            if not timeline.empty:

                # Fill missing time intervals with zeros
                timeline_wide = (
                    timeline.pivot(
                        index="timestamp",
                        columns="status",
                        values="event_count"
                    )
                    .fillna(0)
                    .asfreq(interval, fill_value=0)
                    .reindex(
                        columns=["SUCCESS", "FAILED"],
                        fill_value=0
                    )
                )

                timeline_chart = (
                    timeline_wide.reset_index()
                    .melt(
                        id_vars="timestamp",
                        var_name="status",
                        value_name="event_count"
                    )
                )

                fig_timeline = px.line(
                    timeline_chart,
                    x="timestamp",
                    y="event_count",
                    color="status",
                    color_discrete_map=STATUS_COLORS,
                    markers=True,
                    labels={
                        "timestamp": "Time",
                        "event_count": "Login Attempts",
                        "status": "Login Status"
                    }
                )

                fig_timeline.update_layout(
                    hovermode="x unified"
                )

                st.plotly_chart(
                    fig_timeline,
                    use_container_width=True
                )

            else:

                st.info("No authentication events match the filters.")

            left, right = st.columns(2)

            with left:

                st.subheader("Login Distribution")

                login_counts = (
                    filtered_df[
                        filtered_df["event_type"] == "LOGIN"
                    ]["status"]
                    .value_counts()
                    .rename_axis("status")
                    .reset_index(name="count")
                )

                if not login_counts.empty:

                    fig_login = px.pie(
                        login_counts,
                        names="status",
                        values="count",
                        color="status",
                        color_discrete_map=STATUS_COLORS,
                        hole=0.55
                    )

                    st.plotly_chart(
                        fig_login,
                        use_container_width=True
                    )

                else:

                    st.info("No login data available.")

            with right:

                st.subheader("Most Targeted Accounts")

                if not targeted_accounts.empty:

                    fig_accounts = px.bar(
                        targeted_accounts,
                        x="failed_attempts",
                        y="username",
                        orientation="h",
                        color="failed_attempts",
                        color_continuous_scale="Oranges",
                        labels={
                            "failed_attempts": "Failed Attempts",
                            "username": "Username"
                        },
                        hover_data=[
                            "unique_source_ips",
                            "targeted_devices"
                        ]
                    )

                    fig_accounts.update_yaxes(
                        categoryorder="total ascending"
                    )

                    st.plotly_chart(
                        fig_accounts,
                        use_container_width=True
                    )

                else:

                    st.info("No failed logins available.")

            st.subheader("Targeted Account Details")

            st.dataframe(
                targeted_accounts,
                use_container_width=True,
                hide_index=True
            )

        # -----------------------------
        # TAB 2: THREAT DETECTION
        # -----------------------------

        with threats:

            st.subheader("Alert Severity Overview")

            c1, c2, c3, c4 = st.columns(4)

            c1.metric(
                "🔴 Critical",
                len(alerts[alerts["severity"] == "Critical"])
            )

            c2.metric(
                "🟠 High",
                len(alerts[alerts["severity"] == "High"])
            )

            c3.metric(
                "🟡 Medium",
                len(alerts[alerts["severity"] == "Medium"])
            )

            c4.metric(
                "🟢 Low",
                len(alerts[alerts["severity"] == "Low"])
            )

            if alerts.empty:

                st.info("No alerts match the current filters.")

            else:

                st.warning(
                    f"{len(alerts)} potential security alerts."
                )

                left, right = st.columns(2)

                with left:

                    st.subheader("Alerts by Severity")

                    severity_counts = (
                        alerts["severity"]
                        .value_counts()
                        .reindex(
                            ["Critical", "High", "Medium", "Low"],
                            fill_value=0
                        )
                        .rename_axis("severity")
                        .reset_index(name="count")
                    )

                    fig_severity = px.bar(
                        severity_counts,
                        x="count",
                        y="severity",
                        orientation="h",
                        color="severity",
                        color_discrete_map=SEVERITY_COLORS,
                        labels={
                            "count": "Alerts",
                            "severity": "Severity"
                        }
                    )

                    fig_severity.update_layout(
                        showlegend=False
                    )

                    fig_severity.update_yaxes(
                        categoryorder="array",
                        categoryarray=[
                            "Low", "Medium", "High", "Critical"
                        ]
                    )

                    st.plotly_chart(
                        fig_severity,
                        use_container_width=True
                    )

                with right:

                    st.subheader("Alerts by Threat Type")

                    threat_counts = (
                        alerts.groupby(["threat", "severity"])
                        .size()
                        .reset_index(name="count")
                    )

                    fig_threats = px.bar(
                        threat_counts,
                        x="count",
                        y="threat",
                        orientation="h",
                        color="severity",
                        color_discrete_map=SEVERITY_COLORS,
                        labels={
                            "count": "Alerts",
                            "threat": "Threat Type"
                        }
                    )

                    st.plotly_chart(
                        fig_threats,
                        use_container_width=True
                    )

                st.subheader("Security Alert Details")

                sorted_alerts = alerts.sort_values(
                    ["risk_score", "timestamp"],
                    ascending=[False, False]
                )

                display_columns = [
                    "severity",
                    "risk_score",
                    "threat",
                    "source_ip",
                    "username",
                    "timestamp",
                    "details",
                    "recommended_action"
                ]

                st.dataframe(
                    sorted_alerts[display_columns]
                    .style.map(
                        color_severity,
                        subset=["severity"]
                    ),
                    use_container_width=True,
                    hide_index=True
                )

        # -----------------------------
        # TAB 3: IP RISK ANALYSIS
        # -----------------------------

        with risk:

            st.subheader("Suspicious IP Risk Assessment")

            if ip_risk.empty:

                st.info("No suspicious IPs match the filters.")

            else:

                fig_risk = px.bar(
                    ip_risk,
                    x="risk_score",
                    y="source_ip",
                    orientation="h",
                    color="risk_level",
                    color_discrete_map=SEVERITY_COLORS,
                    range_x=[0, 100],
                    hover_data=[
                        "total_alerts",
                        "unique_threats",
                        "total_risk_points"
                    ],
                    labels={
                        "risk_score": "Risk Score",
                        "source_ip": "Source IP",
                        "risk_level": "Risk Level"
                    }
                )

                fig_risk.update_yaxes(
                    categoryorder="total ascending"
                )

                st.plotly_chart(
                    fig_risk,
                    use_container_width=True
                )

                st.dataframe(
                    ip_risk.style.map(
                        color_severity,
                        subset=["risk_level"]
                    ),
                    use_container_width=True,
                    hide_index=True
                )

            st.subheader("Failed Login Attempts by IP")

            if not failed_ips.empty:

                fig_failed = px.bar(
                    failed_ips,
                    x="failed_attempts",
                    y="source_ip",
                    orientation="h",
                    color="failed_attempts",
                    color_continuous_scale="Reds",
                    labels={
                        "failed_attempts": "Failed Attempts",
                        "source_ip": "Source IP"
                    }
                )

                fig_failed.update_yaxes(
                    categoryorder="total ascending"
                )

                st.plotly_chart(
                    fig_failed,
                    use_container_width=True
                )

                st.dataframe(
                    failed_ips,
                    use_container_width=True,
                    hide_index=True
                )

            else:

                st.info("No failed login attempts match the filters.")

        # -----------------------------
        # TAB 4: EVENT LOGS
        # -----------------------------

        with logs:

            st.subheader("Security Event Logs")

            search_query = st.text_input(
                "Search security logs",
                placeholder="Enter a username, IP, device, or status"
            )

            displayed_logs = filtered_df.copy()

            if search_query:

                matches = (
                    displayed_logs.astype(str)
                    .apply(
                        lambda column: column.str.contains(
                            search_query,
                            case=False,
                            regex=False,
                            na=False
                        )
                    )
                    .any(axis=1)
                )

                displayed_logs = displayed_logs[matches]

            st.caption(
                f"Displaying {len(displayed_logs)} security events."
            )

            st.dataframe(
                displayed_logs.sort_values(
                    "timestamp",
                    ascending=False
                ),
                use_container_width=True,
                hide_index=True
            )


        # -----------------------------
        # TAB 5: SECURITY REPORTS
        # -----------------------------

        with reports:

            st.subheader("Security Reporting Center")

            st.write(
                "Generate and download security reports "
                "based on the current dashboard filters."
            )

            st.info(
                "Reports reflect the selected date range, "
                "IP addresses, usernames, and alert severity."
            )

            # Executive summary
            st.subheader("Executive Security Report")

            executive_report = generate_executive_summary(
                summary,
                alerts,
                ip_risk
            )

            st.text_area(
                "Executive Report Preview",
                value=executive_report,
                height=450,
                disabled=True
            )

            st.download_button(
                label="Download Executive Report",
                data=executive_report,
                file_name="sentinel_executive_report.txt",
                mime="text/plain"
            )

            st.divider()

            # Incident investigation reports
            st.subheader("Incident Investigation Reports")

            if alerts.empty:

                st.info(
                    "No security alerts available "
                    "for incident reporting."
                )

            else:

                report_alerts = alerts.sort_values(
                    ["risk_score", "timestamp"],
                    ascending=[False, False]
                ).reset_index(drop=True)

                selected_alert = st.selectbox(
                    "Select an alert to investigate",
                    options=range(len(report_alerts)),
                    format_func=lambda i: (
                        f'{report_alerts.iloc[i]["severity"]} | '
                        f'{report_alerts.iloc[i]["threat"]} | '
                        f'{report_alerts.iloc[i]["source_ip"]} | '
                        f'{report_alerts.iloc[i]["timestamp"]}'
                    )
                )

                incident = report_alerts.iloc[selected_alert]

                incident_report = generate_incident_report(
                    incident
                )

                st.text_area(
                    "Incident Report Preview",
                    value=incident_report,
                    height=450,
                    disabled=True
                )

                st.download_button(
                    label="Download Incident Report",
                    data=incident_report,
                    file_name="sentinel_incident_report.txt",
                    mime="text/plain"
                )

            st.divider()

            # CSV exports
            st.subheader("Export Security Data")

            col1, col2, col3 = st.columns(3)

            with col1:

                st.write("Security Alerts")

                st.caption(
                    "Detected threats and response actions."
                )

                st.download_button(
                    label="Download Alerts CSV",
                    data=export_to_csv(alerts),
                    file_name="sentinel_alerts.csv",
                    mime="text/csv"
                )

            with col2:

                st.write("IP Risk Assessment")

                st.caption(
                    "Suspicious IPs and associated risk scores."
                )

                st.download_button(
                    label="Download IP Risk CSV",
                    data=export_to_csv(ip_risk),
                    file_name="sentinel_ip_risk.csv",
                    mime="text/csv"
                )

            with col3:

                st.write("Security Event Logs")

                st.caption(
                    "Security events matching sidebar filters."
                )

                st.download_button(
                    label="Download Event Logs CSV",
                    data=export_to_csv(filtered_df),
                    file_name="sentinel_event_logs.csv",
                    mime="text/csv"
                )

    except Exception as error:

        st.error(f"Unable to process logs: {error}")

else:

    st.info(
        "Upload a CSV security log file using the sidebar "
        "to begin your investigation."
    )
