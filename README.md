# Docked Drone Security Analyst Agent (FlytBase Assignment)

An autonomous security analyst agent prototype built with Python and Streamlit that processes simulated drone telemetry and frame descriptions, triggers real-time security/safety alerts, maintains a searchable frame index, and answers follow-up operator queries.

## Features
1. **Telemetry & Frame Ingestion:** Processes incoming drone timestamps, locations, and frame observations.
2. **Real-Time Threat & Alert Engine:** Automatically detects anomalies (e.g., loitering, unauthorized entry) and raises active security alerts.
3. **Structured Event Logs:** Records chronological telemetry and security events for auditability.
4. **Searchable Frame Index:** Filters historical frame sightings by detected objects or zones.
5. **Operator Follow-Up Q&A:** Natural-language query interface over logged events and active alerts.

## Setup & Running Locally
`ash
pip install -r requirements.txt
streamlit run app.py
