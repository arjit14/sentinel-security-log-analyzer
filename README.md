# Sentinel – Security Log Analyzer

## Overview

Sentinel is a Python-based security log analysis and threat detection platform designed to simulate core Security Operations Center (SOC) and Security Information and Event Management (SIEM) capabilities.

The application analyzes authentication logs, identifies suspicious behavior, assigns risk scores, and provides an interactive dashboard for security investigations.

## Features

- Brute-force attack detection
- Password spraying detection
- Unusual login activity detection
- Potential account compromise detection
- Automated severity classification
- IP-based risk scoring
- Recommended incident response actions
- Interactive security visualizations
- Date-range filtering
- Incident investigation
- Executive summaries and incident reports
- CSV report exports
- Synthetic security log generation
- Automated unit testing

## Technologies Used

- Python
- Pandas
- Streamlit
- Plotly
- Pytest
- Git and GitHub

## Installation

1. Clone the repository.
2. Create a Python virtual environment.
3. Install the required dependencies using:

   `pip install -r requirements.txt`

4. Launch the application using:

   `streamlit run app.py`

## Testing

Run the automated test suite using:

`python -m pytest tests/ -v`

## Project Architecture

- `app.py`: Interactive security dashboard.
- `analyzer.py`: Threat detection and risk analysis.
- `reporting.py`: Security reports and data exports.
- `generate_logs.py`: Synthetic authentication log generation.
- `tests/`: Automated security detection tests.
- `data/`: Sample authentication datasets.

## Cybersecurity Concepts Demonstrated

- Security monitoring
- Log analysis
- Threat detection
- Incident response
- Event correlation
- Risk assessment
- False-positive analysis
- Security visualization

## Limitations

Sentinel is an educational cybersecurity project that uses rule-based detection and synthetic authentication data. It is not intended to replace an enterprise SIEM or production security monitoring platform.

## Future Improvements

- Real-time log ingestion
- Threat intelligence integration
- Database storage
- MITRE ATT&CK technique mapping
- Machine learning anomaly detection
- Automated alert notifications