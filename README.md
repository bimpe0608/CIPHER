# CIPHER

**CIPHER** is a Python-based Linux security log analysis tool designed to identify potentially suspicious SSH authentication activity and misuse of privileged operations in a controlled Linux environment.

The project follows a modular approach, combining two independent detection modules into one application:

- **SSH Detection Module** – analyses SSH authentication logs and identifies suspicious login patterns.
- **Linux Audit Detection Module** – analyses Linux Audit (`auditd`) logs to identify potentially unauthorised privileged file access and file deletion.

CIPHER is an educational security monitoring prototype. Its purpose is to demonstrate log analysis, rule-based detection, and the integration of independent security detection modules.

## Architecture

The project is organised into the following structure:

```text
CIPHER/
│
├── main.py
│
├── config/
│   └── settings.json
│
├── ssh/
│   ├── ssh_parser.py
│   └── test_logs/
│       ├── negative_test_logs.txt
│       ├── positive_test_logs.txt
│       ├── ssh04_negative.txt
│       ├── ssh04_positive.txt
│       ├── ssh04_sequence_reset_test.txt
│       ├── ssh05_negative_test.txt
│       ├── ssh05_positive_test.txt
│       └── test_logs.txt
│
├── audit/
│   ├── audit_detector.py
│   ├── data/
│   │   ├── payroll-audit-raw.log
│   │   └── payroll-delete-raw.log
│   └── test_logs/
│       ├── audit01_negative.txt
│       └── audit02_negative.txt
├── README.md
└── .gitignore
```

The `main.py` file acts as the central entry point. It allows the user to run the SSH module, the audit module, or both modules together.

## Detection Capabilities

### 1. SSH Detection Module

The SSH module analyses authentication log entries and uses five detection signatures to identify suspicious login behaviour.

| Signature | Detection | Default threshold |
|---|---|---|
| SSH-01 | Repeated authentication failures from the same IP address | 5 failed attempts |
| SSH-02 | Repeated attempts using invalid usernames from the same IP address | 3 distinct invalid usernames |
| SSH-03 | One IP address attempting to access multiple different accounts | 5 distinct usernames |
| SSH-04 | Repeated failed logins followed by a successful login for the same account and IP address | 5 failed attempts |
| SSH-05 | Multiple IP addresses attempting to access the same username | 5 distinct IP addresses |

Each signature uses a configurable time window. The default time window is 60 minutes.

The module supports both:

- Offline analysis using prepared SSH log files.
- Live analysis using SSH authentication events obtained through `journalctl`.

### 2. Linux Audit Detection Module

The audit module analyses Linux Audit log data and currently implements two detection rules.

| Rule | Detection |
|---|---|
| AUDIT-01 | Unexpected privileged access to a protected payroll file |
| AUDIT-02 | Deletion of a protected payroll file |

The module analyses audit event information, including user IDs, effective user IDs, system calls and protected file paths. Fresh audit logs are generated in a controlled Ubuntu environment during the live demonstration using auditd. Saved captures are also included in the repository, allowing users to run and evaluate the detection module on their own systems without having to reproduce the laboratory environment.

## Requirements

- Linux environment (Ubuntu recommended).
- Python 3.
- Linux Audit (`auditd`) for generating audit events if collecting your own audit logs.
- Access to SSH authentication logs for live SSH analysis.

The project was developed and tested in an Ubuntu virtual machine using Python.

## Running CIPHER

Run commands from the root directory of the project.

### Run both modules

```bash
python3 main.py --module all
```

This runs the SSH module using its configured live log source and analyses the available audit datasets.

### Run only the SSH module

```bash
python3 main.py --module ssh
```

### Run SSH detection using a test dataset

```bash
python3 main.py --module ssh --log-file ssh/test_logs/positive_test_logs.txt
```

A negative test dataset can also be used:

```bash
python3 main.py --module ssh --log-file ssh/test_logs/negative_test_logs.txt
```

### Run only the audit module

Run both audit rules:

```bash
python3 main.py --module audit
```

Run AUDIT-01 only:

```bash
python3 main.py --module audit --audit-rule audit01
```

Run AUDIT-02 only:

```bash
python3 main.py --module audit --audit-rule audit02
```
### Run audit detection using negative test datasets

Run the AUDIT-01 negative test:

```bash
python3 audit/audit_detector.py --rule audit01 --log audit/test_logs/audit01_negative.txt
```

Run the AUDIT-02 negative test:

```bash
python3 audit/audit_detector.py --rule audit02 --log audit/test_logs/audit02_negative.txt
```

Both negative test datasets are expected to generate zero alerts.

## Configuration

SSH detection thresholds and time windows are stored in:

```text
config/settings.json
```

Example configuration:

```json
{
    "ssh": {
        "SSH-01": {
            "threshold": 5,
            "window_minutes": 60
        },
        "SSH-02": {
            "threshold": 3,
            "window_minutes": 60
        },
        "SSH-03": {
            "threshold": 5,
            "window_minutes": 60
        },
        "SSH-04": {
            "threshold": 5,
            "window_minutes": 60
        },
        "SSH-05": {
            "threshold": 5,
            "window_minutes": 60
        }
    }
}
```

The thresholds and time windows can be adjusted to change the detection sensitivity. The main application also supports command-line overrides for SSH detection settings.

## Testing

The SSH module includes positive and negative test datasets to check whether each detection signature identifies the expected activity.

Testing includes:

- Repeated failed login attempts.
- Invalid username probing.
- Multiple account targeting.
- Failed logins followed by successful authentication.
- Distributed login attempts from multiple source IP addresses.
- Negative scenarios where the detection threshold or conditions are not met.

The audit module uses positive and negative test datasets derived from genuine Linux audit logs captured in a controlled Ubuntu environment.

Positive testing includes:

- `payroll-audit-raw.log` – unexpected privileged file access.
- `payroll-delete-raw.log` – deletion of a protected file.

Negative testing includes:

- `audit01_negative.txt` – legitimate privileged file access by an approved administrator.
- `audit02_negative.txt` – normal audit rule configuration without file deletion.

The negative datasets were extracted from the original audit logs without modifying the recorded event values.

The integrated application has also been tested with both modules running together to verify that their alerts are returned and displayed in a combined output.

## Limitations

- CIPHER is a prototype developed for educational and demonstration purposes, not a replacement for a full SIEM platform.
- The SSH module can analyse live SSH authentication events or supplied test log files.
- The audit module analyses both saved and freshly generated audit logs but does not currently support continuous real-time monitoring of audit events.
- Detection thresholds are configurable and may require adjustment for different environments.
- Alerts indicate potentially suspicious behaviour and should not be treated as definitive proof of an attack.
- SSH-05 is tested using simulated datasets containing multiple source IP addresses.

## Contributors

CIPHER was developed collaboratively.

- **SSH Detection Module and application integration:** Krishna Kunwar
- **Linux Audit Detection Module and application integration:** Kehinde Adebimpe Adeyinminu

Both contributors worked on developing and testing their respective modules as part of the integrated CIPHER project.
