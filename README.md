
# Log-Based Threat Hunting with Python and Threat Intelligence Feeds

A hypothesis-driven threat hunt done in a simulated lab environment. I used firewall logs, authentication logs and threat intelligence feeds to look for suspicious activity, then wrote Python scripts to parse and correlate the data.

## Goal

Start with a hypothesis about possible malicious activity, test it against real log data, and decide whether the activity was a threat, how far it went, and what should be done about it.

## Data Sources

- Firewall logs
- Authentication logs
- Threat intelligence feeds (known bad IPs, domains and other indicators)

## What I Did

1. Wrote a hypothesis for the hunt based on common attack patterns, such as repeated failed logins and connections to known bad addresses.
2. Wrote Python scripts to parse, filter and clean the log files.
3. Matched log entries against the threat intelligence feeds to find indicators of compromise (IOCs).
4. Correlated events across the firewall and authentication logs to build a timeline of the activity.
5. Ran similar failed-login searches in Splunk (SPL) and Microsoft Sentinel (KQL), counting events by user and by time.
6. Created a simple alert rule in Sentinel for repeated failed logins.
7. Reviewed related endpoint alerts and device timelines in Microsoft Defender for Endpoint.
8. Assessed the nature and scope of the activity and proposed containment and eradication steps.
9. Wrote up the findings in an investigation report.

## Tools Used

- Python
- Splunk (SPL)
- Microsoft Sentinel on Azure (KQL)
- Microsoft Defender for Endpoint
- Jupyter Notebook / Google Colab

## Example Queries

Failed logins by user in KQL:

```kql
SigninLogs
| where ResultType != 0
| summarize FailedAttempts = count() by UserPrincipalName, bin(TimeGenerated, 1h)
| order by FailedAttempts desc
```

Failed logins by user in SPL:

```spl
index=* "failed" OR "failure"
| stats count by user, _time
| sort - count
```

## Repository Contents

- `scripts/` - Python scripts used to parse, filter and correlate the logs
- `queries/` - Splunk and Sentinel queries
- `report/` - Investigation report with findings and recommendations

## How to Run the Scripts

1. Install Python 3.
2. Clone this repository.
3. Place the log files in the folder the script expects.
4. Run the script from the command line, for example:

```bash
python scripts/<script_name>.py
```

## What I Learned

- How to turn a hypothesis into searches that can be proven or disproven with data
- How to parse messy log data with Python
- How the same hunt looks in Python, SPL and KQL
- How to connect network, authentication and endpoint evidence into one story
- How to write clear findings and response recommendations

## Note

All data used in this project came from a simulated lab environment. No real user or company data is included.
