# Prompt & Process Log

## Step 1 Review
- What I wrote before AI: A basic feature spec and pipeline for telemetry + simulated frames, logging events, night/loitering alerts, and searching by time or object.
- What AI pointed out: I left the placeholder text in the prompt first, and using structured fields + clear rules + AI summaries prevents messy guessing and makes searching easier.
- What I changed and why: Added structured fields (like `object_type`, `location`, `timestamp`, `alert`) and separated clear rule checks from AI summaries so the prototype stays simple and reliable in 2 days.