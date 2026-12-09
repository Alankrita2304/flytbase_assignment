from datetime import datetime
import pandas as pd
import streamlit as st

# --- PAGE CONFIG ---
st.set_page_config(
    page_title="FlytBase | Docked Drone Security Analyst Agent",
    page_icon="🚁",
    layout="wide",
    initial_sidebar_state="expanded",
)

# --- CUSTOM CSS STYLING ---
st.markdown(
    """
    <style>
        /* Main background & typography tweaks */
        .stApp {
            background: radial-gradient(circle at top right, #111c2e 0%, #090d16 55%);
            color: #e6edf3;
        }

        /* Hero command banner */
        .hero-banner {
            background: linear-gradient(135deg, rgba(16, 32, 58, 0.92), rgba(12, 20, 36, 0.95));
            border: 1px solid rgba(56, 189, 248, 0.28);
            border-radius: 14px;
            padding: 1.25rem 1.5rem;
            margin-bottom: 1.2rem;
            box-shadow: 0 10px 30px rgba(0, 0, 0, 0.35);
        }
        .hero-title {
            font-size: 1.7rem;
            font-weight: 700;
            letter-spacing: -0.02em;
            color: #f8fafc;
            margin: 0;
        }
        .hero-sub {
            color: #94a3b8;
            font-size: 0.95rem;
            margin-top: 0.3rem;
        }

        /* KPI metric cards */
        .kpi-card {
            background: rgba(15, 23, 42, 0.85);
            border: 1px solid rgba(148, 163, 184, 0.18);
            border-radius: 12px;
            padding: 0.9rem 1.1rem;
            text-align: left;
            transition: transform 0.15s ease, border-color 0.15s ease;
        }
        .kpi-card:hover {
            transform: translateY(-2px);
            border-color: rgba(56, 189, 248, 0.45);
        }
        .kpi-label {
            font-size: 0.78rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: #94a3b8;
            font-weight: 600;
        }
        .kpi-value {
            font-size: 1.55rem;
            font-weight: 700;
            color: #f8fafc;
            margin-top: 0.15rem;
        }
        .kpi-alert {
            color: #f87171;
        }
        .kpi-ok {
            color: #34d399;
        }

        /* Alert cards */
        .alert-card {
            background: rgba(127, 29, 29, 0.25);
            border-left: 4px solid #ef4444;
            border-top: 1px solid rgba(239, 68, 68, 0.25);
            border-right: 1px solid rgba(239, 68, 68, 0.25);
            border-bottom: 1px solid rgba(239, 68, 68, 0.25);
            border-radius: 10px;
            padding: 0.85rem 1rem;
            margin-bottom: 0.7rem;
        }
        .alert-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            font-weight: 700;
            font-size: 0.9rem;
            color: #fca5a5;
            margin-bottom: 0.25rem;
        }
        .severity-badge {
            background: #ef4444;
            color: #ffffff;
            font-size: 0.7rem;
            padding: 0.15rem 0.5rem;
            border-radius: 999px;
            letter-spacing: 0.05em;
        }
        .alert-body {
            color: #f1f5f9;
            font-size: 0.92rem;
        }

        /* Q&A answer box */
        .qa-box {
            background: rgba(15, 23, 42, 0.9);
            border: 1px solid rgba(56, 189, 248, 0.35);
            border-radius: 12px;
            padding: 1rem 1.2rem;
            margin-top: 0.6rem;
        }
    </style>
    """,
    unsafe_allow_html=True,
)

# --- BASELINE DATA & THREAT RULES ---
BASELINE_EVENTS = [
    {
        "timestamp": "00:05",
        "location": "north perimeter",
        "object_detected": "truck",
        "description": "Blue Ford F150 parked near loading bay",
        "severity": "INFO",
        "is_alert": False,
    },
    {
        "timestamp": "00:10",
        "location": "east fence",
        "object_detected": "truck",
        "description": "Blue Ford F150 moving slowly along perimeter road",
        "severity": "INFO",
        "is_alert": False,
    },
    {
        "timestamp": "00:12",
        "location": "docking station",
        "object_detected": "drone",
        "description": "Routine battery check completed (98% charge)",
        "severity": "INFO",
        "is_alert": False,
    },
]

THREAT_RULES = {
    "loitering": ("HIGH", "Unauthorized loitering detected"),
    "intruder": ("CRITICAL", "Perimeter breach / intruder detected"),
    "fire": ("CRITICAL", "Thermal / smoke anomaly detected"),
    "smoke": ("HIGH", "Smoke signature detected"),
    "weapon": ("CRITICAL", "Potential weapon identified"),
    "trespass": ("HIGH", "Restricted zone entry detected"),
    "unattended": ("MEDIUM", "Unattended package or object detected"),
}

PRESET_SCENARIOS = {
    "Loitering at Main Gate": ("00:15", "main gate", "Person loitering near main gate"),
    "Perimeter Intrusion": ("00:18", "west wall", "Intruder climbing west wall near sensor pole"),
    "Smoke / Thermal Hazard": ("00:22", "warehouse b", "Smoke rising behind warehouse b loading dock"),
    "Routine Patrol Sweep": ("00:25", "south gate", "Clear visibility along south gate approach"),
}

if "events" not in st.session_state:
    st.session_state.events = [dict(item) for item in BASELINE_EVENTS]

if "draft_ts" not in st.session_state:
    st.session_state.draft_ts = "00:15"
if "draft_loc" not in st.session_state:
    st.session_state.draft_loc = "main gate"
if "draft_desc" not in st.session_state:
    st.session_state.draft_desc = "Person loitering near main gate"
if "qa_input" not in st.session_state:
    st.session_state.qa_input = ""


def analyze_frame(timestamp: str, location: str, description: str) -> dict:
    """Classifies detected objects and evaluates security/safety threat rules."""
    desc_lower = description.lower()

    if any(k in desc_lower for k in ("truck", "f150", "vehicle", "van", "car")):
        obj = "truck"
    elif any(k in desc_lower for k in ("person", "man", "woman", "intruder", "worker")):
        obj = "person"
    elif any(k in desc_lower for k in ("fire", "smoke", "spark", "hazard")):
        obj = "hazard"
    elif any(k in desc_lower for k in ("package", "bag", "box", "parcel")):
        obj = "package"
    elif "drone" in desc_lower:
        obj = "drone"
    else:
        obj = "other"

    severity = "INFO"
    is_alert = False
    for keyword, (level, _) in THREAT_RULES.items():
        if keyword in desc_lower:
            severity = level
            is_alert = True
            break

    return {
        "timestamp": timestamp.strip() or datetime.now().strftime("%M:%S"),
        "location": location.strip().lower() or "unknown zone",
        "object_detected": obj,
        "description": description.strip(),
        "severity": severity,
        "is_alert": is_alert,
    }


def answer_operator_query(query: str, events: list) -> str:
    """Answers natural-language follow-up questions over logged drone events."""
    q = query.lower().strip()
    if not q:
        return "Enter a question about alerts, locations, objects, or mission status."

    alerts = [e for e in events if e["is_alert"]]
    locations = sorted({e["location"] for e in events})
    matched_loc = next((loc for loc in locations if loc in q), None)

    if any(word in q for word in ("alert", "threat", "danger", "security", "safety")):
        filtered = [a for a in alerts if (not matched_loc or a["location"] == matched_loc)]
        if not filtered:
            scope = f" at **{matched_loc}**" if matched_loc else ""
            return f"No active security alerts recorded{scope}."
        lines = [
            f"- **[{a['severity']}]** at `{a['timestamp']}` (**{a['location']}**): {a['description']}"
            for a in filtered
        ]
        return f"Found **{len(filtered)}** active alert(s):\n" + "\n".join(lines)

    if any(word in q for word in ("truck", "f150", "vehicle")):
        trucks = [e for e in events if e["object_detected"] == "truck"]
        if not trucks:
            return "No truck sightings logged."
        lines = [f"- `{t['timestamp']}` at **{t['location']}**: {t['description']}" for t in trucks]
        return f"Found **{len(trucks)}** truck sighting(s):\n" + "\n".join(lines)

    if any(word in q for word in ("person", "people", "loiter", "intruder")):
        persons = [e for e in events if e["object_detected"] == "person"]
        if not persons:
            return "No person sightings logged."
        lines = [f"- `{p['timestamp']}` at **{p['location']}**: {p['description']}" for p in persons]
        return f"Found **{len(persons)}** person sighting(s):\n" + "\n".join(lines)

    if matched_loc:
        loc_events = [e for e in events if e["location"] == matched_loc]
        lines = [f"- `{e['timestamp']}` [{e['severity']}]: {e['description']}" for e in loc_events]
        return f"Activity at **{matched_loc}** ({len(loc_events)} event(s)):\n" + "\n".join(lines)

    if any(word in q for word in ("summary", "status", "all", "how many", "count")):
        return (
            f"**Mission Summary:** **{len(events)}** frames processed, "
            f"**{len(alerts)}** active alert(s), across **{len(locations)}** zone(s)."
        )

    return (
        "Try asking: **\"Any alerts at main gate?\"**, **\"Where was the truck seen?\"**, "
        "or **\"Give me a summary\"**."
    )


# --- SIDEBAR CONTROLS ---
with st.sidebar:
    st.markdown("### 🛰️ Drone Telemetry Controls")
    st.caption("Load a quick test scenario or manage session logs.")

    chosen_preset = st.selectbox("Quick Simulation Scenario", ["Custom / Manual"] + list(PRESET_SCENARIOS.keys()))
    if chosen_preset != "Custom / Manual" and st.button("Load Scenario", use_container_width=True):
        ts_p, loc_p, desc_p = PRESET_SCENARIOS[chosen_preset]
        st.session_state.draft_ts = ts_p
        st.session_state.draft_loc = loc_p
        st.session_state.draft_desc = desc_p
        st.rerun()

    st.divider()
    df_all = pd.DataFrame(st.session_state.events)
    csv_bytes = df_all.to_csv(index=False).encode("utf-8")
    st.download_button(
        label="⬇️ Export Event Logs (CSV)",
        data=csv_bytes,
        file_name="drone_security_logs.csv",
        mime="text/csv",
        use_container_width=True,
    )

    if st.button("🔄 Reset to Baseline Logs", use_container_width=True):
        st.session_state.events = [dict(item) for item in BASELINE_EVENTS]
        st.session_state.qa_input = ""
        st.rerun()

# --- HERO HEADER ---
st.markdown(
    """
    <div class="hero-banner">
        <div class="hero-title">🚁 Docked Drone Security Analyst Agent</div>
        <div class="hero-sub">Real-time perimeter telemetry ingestion, automated threat classification, searchable frame indexing &amp; operator Q&amp;A</div>
    </div>
    """,
    unsafe_allow_html=True,
)

# --- TOP KPI BAR ---
total_frames = len(st.session_state.events)
active_alerts = [e for e in st.session_state.events if e["is_alert"]]
unique_zones = len({e["location"] for e in st.session_state.events})
status_text = "ALERT ACTIVE" if active_alerts else "NOMINAL"
status_class = "kpi-alert" if active_alerts else "kpi-ok"

k1, k2, k3, k4 = st.columns(4)
with k1:
    st.markdown(
        f'<div class="kpi-card"><div class="kpi-label">Frames Indexed</div><div class="kpi-value">{total_frames}</div></div>',
        unsafe_allow_html=True,
    )
with k2:
    st.markdown(
        f'<div class="kpi-card"><div class="kpi-label">Active Alerts</div><div class="kpi-value {status_class}">{len(active_alerts)}</div></div>',
        unsafe_allow_html=True,
    )
with k3:
    st.markdown(
        f'<div class="kpi-card"><div class="kpi-label">Monitored Zones</div><div class="kpi-value">{unique_zones}</div></div>',
        unsafe_allow_html=True,
    )
with k4:
    st.markdown(
        f'<div class="kpi-card"><div class="kpi-label">Perimeter Status</div><div class="kpi-value {status_class}">{status_text}</div></div>',
        unsafe_allow_html=True,
    )

st.write("")

# --- MAIN TWO-COLUMN WORKSPACE ---
col_left, col_right = st.columns([1.05, 1.35], gap="large")

with col_left:
    st.markdown("### 1. Send Telemetry & Frame")
    with st.form("telemetry_form", clear_on_submit=False):
        c_ts, c_loc = st.columns(2)
        with c_ts:
            ts_input = st.text_input("Timestamp (MM:SS)", value=st.session_state.draft_ts)
        with c_loc:
            loc_input = st.text_input("Drone Zone / Location", value=st.session_state.draft_loc)

        desc_input = st.text_area(
            "Frame Observation / VLM Caption",
            value=st.session_state.draft_desc,
            height=90,
        )
        submitted = st.form_submit_button("⚡ Process Frame", type="primary", use_container_width=True)

        if submitted and desc_input.strip():
            new_event = analyze_frame(ts_input, loc_input, desc_input)
            st.session_state.events.append(new_event)
            st.session_state.draft_ts = ts_input
            st.session_state.draft_loc = loc_input
            st.session_state.draft_desc = desc_input
            st.rerun()

    st.markdown("### 2. Active Security & Safety Alerts")
    if not active_alerts:
        st.success("All perimeter zones clear. No active security or safety alerts.")
    else:
        for alert in reversed(active_alerts):
            st.markdown(
                f"""
                <div class="alert-card">
                    <div class="alert-header">
                        <span>🚨 {alert['timestamp']} @ {alert['location'].upper()}</span>
                        <span class="severity-badge">{alert['severity']}</span>
                    </div>
                    <div class="alert-body">{alert['description']}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

with col_right:
    tab_logs, tab_index = st.tabs(["📋 3. Event Logs", "🔎 4. Searchable Frame Index"])

    with tab_logs:
        st.caption("Chronological log of all processed frames and threat evaluations.")
        st.dataframe(
            df_all[["timestamp", "location", "object_detected", "severity", "description"]],
            use_container_width=True,
            hide_index=True,
            height=340,
        )

    with tab_index:
        st.caption("Filter historical sightings by object type, zone, timestamp, or keyword.")
        f1, f2 = st.columns(2)
        with f1:
            object_options = ["All"] + sorted(df_all["object_detected"].unique().tolist())
            selected_obj = st.selectbox("Filter by Object", options=object_options)
        with f2:
            keyword_filter = st.text_input(
                "Search Description / Location",
                placeholder="e.g., Ford, gate, 00:15",
            )

        filtered_df = df_all.copy()
        if selected_obj != "All":
            filtered_df = filtered_df[filtered_df["object_detected"] == selected_obj]
        if keyword_filter.strip():
            kw = keyword_filter.strip().lower()
            filtered_df = filtered_df[
                filtered_df["description"].str.lower().str.contains(kw, na=False)
                | filtered_df["location"].str.lower().str.contains(kw, na=False)
                | filtered_df["timestamp"].str.lower().str.contains(kw, na=False)
            ]

        st.dataframe(
            filtered_df[["timestamp", "location", "object_detected", "severity", "description"]],
            use_container_width=True,
            hide_index=True,
            height=280,
        )

# --- 5. OPERATOR FOLLOW-UP Q&A ---
st.divider()
st.markdown("### 5. Ask Follow-Up Questions")

q_col1, q_col2, q_col3 = st.columns(3)
with q_col1:
    if st.button("Any alerts at main gate?", use_container_width=True):
        st.session_state.qa_input = "Any alerts at main gate?"
with q_col2:
    if st.button("Where was the truck seen?", use_container_width=True):
        st.session_state.qa_input = "Where was the truck seen?"
with q_col3:
    if st.button("Give me a mission summary", use_container_width=True):
        st.session_state.qa_input = "Give me a mission summary"

user_query = st.text_input(
    "Query the Security Analyst Agent",
    key="qa_input",
    placeholder="Ask about alerts, locations, trucks, people, or mission status...",
)

if user_query.strip():
    answer_md = answer_operator_query(user_query, st.session_state.events)
    st.markdown(f'<div class="qa-box">{answer_md}</div>', unsafe_allow_html=True)