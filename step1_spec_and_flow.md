# Feature Spec: Docked Drone Security Analyst Agent

## Value to a Property Owner
A property owner (like a factory, warehouse, or gated campus) can't watch camera or drone feeds 24/7. This agent watches the drone's position/height data and camera frames as they arrive, automatically keeps a clear diary of what happened (like a vehicle showing up twice), raises fast alerts for risky situations (like someone hanging around the main gate at midnight), and lets security search past events in seconds instead of checking everything manually.

## Key Requirements
1. **Event & Context Logging:** Read incoming drone telemetry (time, location, altitude) and simulated video frames, identify objects/actions, and log them while remembering earlier events (such as repeat visits).
2. **Instant Rule-Based Alerts:** Check incoming events against clear, predictable rules and raise immediate alerts when something suspicious happens (such as a person near the main gate late at night/midnight).
3. **Searchable Frame Index & Q&A:** Save each frame/event in a structured record with a timestamp and details so a user can search by time or object (for example, all truck events), view a short summary, and ask follow-up questions about what happened.

## Simple Architecture
1. **Input Stream:** Simulated drone telemetry (timestamp, location/zone, altitude) paired with simulated video frame descriptions (for example, "Frame 1: blue truck at gate").
2. **Structured Record & Memory Layer:** Converts each incoming frame + telemetry into a structured observation record and checks past records in memory (to catch repeat visits or ongoing activity).
3. **Rule Engine (Alerts):** Uses clear, deterministic rules (for example, `person` near `main gate` between `00:00` and `05:00`) to trigger immediate alerts without guessing.
4. **Index Store:** Saves every structured frame record with timestamps and object/location fields so it can be filtered by time or object.
5. **AI Summary, Q&A & Dashboard Output:** Uses AI to generate a short summary, answer follow-up questions across stored records, and display logs, alerts, and indexed frames.

## One Structured Frame Record (Data Shape)
- `observation_id`: e.g., `OBS001`
- `frame_id`: e.g., `1`
- `timestamp`: e.g., `00:01` or `12:00`
- `location`: e.g., `main gate` or `garage`
- `altitude_m`: e.g., `15`
- `frame_text`: e.g., `Person loitering near main gate`
- `object_type`: e.g., `person` or `vehicle`
- `objects`: e.g., `["person"]`
- `event_summary`: e.g., `Person loitering at main gate, 00:01.`
- `alert`: e.g., `ALERT: Person loitering at main gate, 00:01.` (or `None`)

## Assumptions for Prototype
- Video frames are simulated using text descriptions + telemetry to keep the prototype fast, reliable, and easy to test.
- Nighttime / midnight alert hours are defined clearly in rules (for example, `00:00` to `05:00`) so testing is predictable.
- Clear rules handle basic alert triggers, while AI helps summarize events and answer questions over the stored records.