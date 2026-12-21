# SOC-001 — SSH Brute-Force Investigation with Splunk

**Portfolio project | Junior SOC Analyst | Splunk SPL, log analysis, incident response**

## Project Summary

I investigated suspicious SSH authentication activity using Splunk Enterprise and a synthetic dataset. I created an SPL detection for repeated login failures, checked whether the same source later authenticated successfully, and analyzed commands associated with the resulting session. The investigation identified two high-volume failure bursts and one related successful login. This is a **lab scenario**, not evidence of an attack on a real organization.

## Lab Architecture

```text
Synthetic CSV (279 events)
          ↓
Splunk Enterprise / index=soc_lab
          ↓
SPL searches → Results table → Investigation
          ↓                 ↓
     Detection logic    Incident report
          ↓
Dashboard (optional next step)
```

This lab uses **one Windows computer** running Splunk and imported CSV data. It does not require Kali Linux, an Active Directory domain, or virtual machines.

## Dataset & Ethics

- Source: [`data/soc_lab_events.csv`](data/soc_lab_events.csv), a **fully synthetic training dataset prepared for this SOC-001 exercise**.
- Date represented: **2026-12-18 (UTC+1)**; 279 events: 271 SSH authentication events and 8 simulated process events.
- IP ranges `198.51.100.0/24`, `203.0.113.0/24`, and `192.0.2.0/24` are reserved for documentation. They do **not** identify real attackers.
- The simulated commands were recorded as sample events; this dataset does **not** demonstrate a real download, malware execution, or data theft.

## Setup

1. Install **Splunk Enterprise** locally and open the Splunk web interface at `http://localhost:8000`.
2. In **Settings → Indexes**, create an index named **`soc_lab`**.
3. Go to **Add Data → Upload** and select [`data/soc_lab_events.csv`](data/soc_lab_events.csv).
4. Use a CSV source type with comma delimiters. Ensure the `timestamp` field is parsed as event time (`_time`). Expected pattern: `%Y-%m-%dT%H:%M:%S%z`.
5. Set the search time range to **All time**. Run:

```spl
index=soc_lab
| stats count as total_events count(eval(event_type="ssh_auth")) as ssh_events count(eval(event_type="process")) as process_events
```

Expected: **279 total**, **271 SSH authentication**, **8 process** events. If counts differ, investigate import and field extraction before continuing.

## Detection Logic

My detection searches for **≥15 failed SSH authentications from one source IP against one host within a fixed 10-minute bucket**.

```spl
index=soc_lab event_type="ssh_auth" action="failure"
| bin _time span=10m
| stats count as failures dc(username) as targeted_users values(username) as usernames by _time src_ip asset_host
| where failures>=15
| sort 0 _time
```

Saved query: [`detections/ssh-burst.spl`](detections/ssh-burst.spl). This is an **SPL search**, not a configured scheduled alert. The threshold is chosen for this dataset, not recommended as a universal production setting.

## Investigation

- **`198.51.100.77`** → **72 failures** on `web-01` in the 02:10 bucket; **successful SSH authentication** at **02:17** as `backupsvc` (`sess-red-01`).
- **`198.51.100.88`** → **47 failures** on `web-01` in the 11:10 bucket; no successful login from that IP in the dataset.
- The linked session contains `whoami`, `id`, `uname -a`, a `curl` download command, `chmod`, and a `bash` invocation. These are **recorded command lines**, not proof the requested script was downloaded or executed successfully.

See the [incident report](investigations/incident-SOC-001.md) and the [successful-login query](detections/successful-login.spl) / [session query](detections/session-investigation.spl).

**Assessment:** suspected successful SSH brute-force activity with suspicious follow-on commands in the simulated scenario. Real-world authorization and impact cannot be established from these synthetic events.

## Validation

I tested the detection threshold against the CSV:

| Failure threshold / fixed 10 min | Matching groups |
|---|---:|
| ≥3 | 3 (includes labelled benign admin activity) |
| ≥10 | 2 |
| **≥15** | **2** |
| ≥50 | 1 |
| ≥75 | 0 |

A lower threshold captures more activity but can include legitimate login problems; a higher one misses some bursts. A slow attempt pattern and activity split across bucket boundaries can be false negatives. See [detection validation](detections/validation.md) for limitations.

## Screenshots

**1. Detection results: two suspicious IP sources**

![Detection results in Splunk](screenshots/ssh-bruteforce-results.webp)

**2. Successful SSH authentication from one suspicious source**

![Successful login evidence in Splunk](screenshots/successful-login.webp)

The full session timeline and a dashboard screenshot can be added after capturing them in Splunk. Do not claim a dashboard was built until it is complete.

## Lessons Learned

- An SSH failure burst is a **detection signal**, not proof of compromise.
- Following a source IP into its successful login and **session ID** gives much stronger context.
- Correct `_time` parsing and the **All time** search setting matter when importing historical CSV events.
- Before deployment in a real environment, I would test longer windows, benign baselines, account context, and independent endpoint/network evidence.

## Project Files

- [`data/soc_lab_events.csv`](data/soc_lab_events.csv) — synthetic training events.
- [`detections/`](detections/) — detection, success verification and session SPL queries.
- [`investigations/incident-SOC-001.md`](investigations/incident-SOC-001.md) — investigation report.
- [`dashboards/README.md`](dashboards/README.md) — optional next step for adding a Splunk dashboard.

> **Scope:** learning and portfolio demonstration only. No live attack, monitoring agent or unauthorized scanning was used.
