"""Hunt packs: ready-made query sets per incident type, written per platform.

The agent asks for a pack (`hunt_packs` tool), gets a group and a batch for the case's connections, adjusts index
and field names to what `describe` showed, then calls `create_group` and `submit_batch`. The queries are starting
points drawn from common public detections (Sigma, Splunk ESCU, Elastic rules); every one passes its platform's
read-only guard (tests/test_hunts.py).
"""

from __future__ import annotations

from .util import SwitchboardError

_RECOVERY = ("vssadmin", "wbadmin", "bcdedit", "wmic")
_WEB = ("w3wp.exe", "httpd.exe", "nginx.exe", "tomcat.exe", "php-cgi.exe", "java.exe")
_SHELLS = ("cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe", "certutil.exe")
_RULES = ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox")
_CONSENT = ("Consent to application", "Add delegated permission grant", "Add app role assignment to service principal")


def _kql_list(items) -> str:
    return ", ".join(f'"{i}"' for i in items)


def _sq(items) -> str:
    return ", ".join(f"'{i}'" for i in items)


PACKS: dict[str, dict] = {
    "ransomware": {
        "title": "Ransomware: recovery inhibited and logs cleared",
        "description": "Shadow copy and backup deletion, boot recovery turned off, and security logs cleared: the "
                       "steps most ransomware takes just before encrypting.",
        "mitre": ["T1490", "T1070.001", "T1486"],
        "queries": {
            "sentinel": [
                {"purpose": "Shadow copy, backup or boot recovery tampering (Defender)", "options": {"api": "hunting"},
                 "query": f"DeviceProcessEvents | where FileName in~ ({_kql_list(f + '.exe' for f in _RECOVERY)}) "
                          '| where ProcessCommandLine has_any ("delete", "resize", "recoveryenabled", "shadowcopy") '
                          "| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine "
                          "| order by Timestamp asc"},
                {"purpose": "Security or system log cleared (1102, 104)",
                 "query": "SecurityEvent | where EventID == 1102 | project TimeGenerated, Computer, Account "
                          "| order by TimeGenerated asc"},
            ],
            "splunk": [
                {"purpose": "Shadow copy, backup or boot recovery tampering",
                 "query": "index=* (vssadmin OR wbadmin OR bcdedit OR wmic) (delete OR resize OR recoveryenabled "
                          "OR shadowcopy) | stats count min(_time) AS first max(_time) AS last BY host, user, "
                          "CommandLine"},
                {"purpose": "Security or system log cleared (1102, 104)",
                 "query": "index=* (EventCode=1102 OR EventCode=104) | stats count min(_time) AS first BY host, "
                          "EventCode, user"},
            ],
            "elastic": [
                {"purpose": "Shadow copy, backup or boot recovery tampering", "options": {"language": "esql"},
                 "query": 'FROM logs-* | WHERE process.name IN ("vssadmin.exe", "wbadmin.exe", "bcdedit.exe", '
                          '"wmic.exe") AND process.command_line RLIKE ".*(delete|resize|recoveryenabled|shadowcopy).*" '
                          "| KEEP @timestamp, host.name, user.name, process.command_line | SORT @timestamp | LIMIT 1000"},
                {"purpose": "Security or system log cleared (1102, 104)", "options": {"language": "esql"},
                 "query": 'FROM logs-* | WHERE event.code IN ("1102", "104") | STATS n = COUNT(*) BY host.name, '
                          "event.code"},
            ],
            "wazuh": [
                {"purpose": "Shadow copy, backup or boot recovery tampering (Sysmon)", "options": {"language": "dsl"},
                 "query": '{"query": {"query_string": {"query": "data.win.eventdata.commandLine:(*vssadmin* OR '
                          '*wbadmin* OR *bcdedit* OR *shadowcopy*) AND data.win.eventdata.commandLine:(*delete* OR '
                          '*resize* OR *recoveryenabled*)"}}, "size": 500}'},
                {"purpose": "Security log cleared (1102)", "options": {"language": "ppl"},
                 "query": "source=wazuh-alerts-* | where data.win.system.eventID = '1102' "
                          "| fields timestamp, agent.name, data.win.eventdata.subjectUserName"},
            ],
            "crowdstrike": [
                {"purpose": "Shadow copy, backup or boot recovery tampering",
                 "query": "#event_simpleName=ProcessRollup2 CommandLine=/(vssadmin|wbadmin|bcdedit|wmic).+"
                          "(delete|resize|recoveryenabled|shadowcopy)/i "
                          "| table([@timestamp, ComputerName, UserName, CommandLine])"},
            ],
            "sentinelone": [
                {"purpose": "Shadow copy, backup or boot recovery tampering",
                 "query": "dataSource.name='SentinelOne' event.type='Process Creation' tgt.process.cmdline "
                          "contains:anycase ('shadowcopy delete', 'shadows /all', 'delete catalog', "
                          "'recoveryenabled no', 'resize shadowstorage') "
                          "| columns event.time, endpoint.name, src.process.user, tgt.process.cmdline"},
            ],
            "secops": [
                {"purpose": "Shadow copy, backup or boot recovery tampering",
                 "query": 'metadata.event_type = "PROCESS_LAUNCH" and target.process.command_line = '
                          "/(vssadmin|wbadmin|bcdedit|wmic).+(delete|resize|recoveryenabled|shadowcopy)/ nocase"},
            ],
        },
    },
    "bec": {
        "title": "Business email compromise: mailbox rules and forwarding",
        "description": "Inbox rules and mailbox settings that forward, redirect, hide or delete mail, and which "
                       "accounts and IPs made them.",
        "mitre": ["T1114.003", "T1564.008", "T1078.004"],
        "queries": {
            "sentinel": [
                {"purpose": "Inbox rules and forwarding set up (Exchange Online)",
                 "query": f"OfficeActivity | where Operation in~ ({_kql_list(_RULES)}) "
                          '| where Parameters has_any ("ForwardTo", "RedirectTo", "ForwardAsAttachmentTo", '
                          '"ForwardingSmtpAddress", "DeleteMessage", "MoveToFolder", "MarkAsRead") '
                          "| project TimeGenerated, UserId, ClientIP, Operation, Parameters | order by TimeGenerated asc"},
                {"purpose": "Accounts signing in from more than one country",
                 "query": "SigninLogs | where ResultType == 0 | summarize countries = make_set(Location), "
                          "ips = make_set(IPAddress), n = count() by UserPrincipalName "
                          "| where array_length(countries) > 1 | order by n desc"},
            ],
            "splunk": [
                {"purpose": "Inbox rules and forwarding set up (Exchange Online)",
                 "query": 'index=* sourcetype="o365:management:activity" Operation IN ("New-InboxRule", '
                          '"Set-InboxRule", "UpdateInboxRules", "Set-Mailbox") | stats count min(_time) AS first '
                          "BY UserId, ClientIP, Operation"},
            ],
            "elastic": [
                {"purpose": "Inbox rules and forwarding set up (Exchange Online)", "options": {"language": "esql"},
                 "query": f"FROM logs-* | WHERE event.action IN ({_kql_list(_RULES)}) "
                          "| STATS n = COUNT(*), first = MIN(@timestamp) BY user.id, source.ip, event.action"},
            ],
            "wazuh": [
                {"purpose": "Inbox rules and forwarding set up (Office 365 module)", "options": {"language": "ppl"},
                 "query": "source=wazuh-alerts-* | where data.office365.Operation = 'New-InboxRule' or "
                          "data.office365.Operation = 'Set-InboxRule' or data.office365.Operation = "
                          "'UpdateInboxRules' or data.office365.Operation = 'Set-Mailbox' "
                          "| fields timestamp, data.office365.UserId, data.office365.ClientIP, "
                          "data.office365.Operation"},
            ],
            "secops": [
                {"purpose": "Inbox rules and forwarding set up (Exchange Online)",
                 "query": "metadata.product_event_type = /New-InboxRule|Set-InboxRule|UpdateInboxRules|Set-Mailbox/ "
                          "nocase"},
            ],
        },
    },
    "oauth_consent": {
        "title": "OAuth consent abuse: apps granted access",
        "description": "Users or admins consenting to applications, delegated permission grants and app role "
                       "assignments: how an illicit app gets standing access to mail and files.",
        "mitre": ["T1528", "T1098.003", "T1550.001"],
        "queries": {
            "sentinel": [
                {"purpose": "Consents and permission grants (Entra ID audit)",
                 "query": f"AuditLogs | where OperationName in ({_kql_list(_CONSENT)}) "
                          "| extend actor = tostring(InitiatedBy.user.userPrincipalName), "
                          "app = tostring(TargetResources[0].displayName) "
                          "| project TimeGenerated, OperationName, actor, app, Result | order by TimeGenerated asc"},
            ],
            "splunk": [
                {"purpose": "Consents and permission grants (Entra ID / Office 365 audit)",
                 "query": 'index=* ("Consent to application" OR "Add delegated permission grant" OR '
                          '"Add app role assignment to service principal") | stats count min(_time) AS first '
                          "BY sourcetype, user"},
            ],
            "elastic": [
                {"purpose": "Consents and permission grants (Entra ID / Office 365 audit)",
                 "options": {"language": "esql"},
                 "query": 'FROM logs-* | WHERE event.action RLIKE "(Consent to application|Add delegated permission '
                          'grant|Add app role assignment).*" | STATS n = COUNT(*), first = MIN(@timestamp) BY '
                          "user.id, event.action"},
            ],
            "wazuh": [
                {"purpose": "Consents and permission grants (Office 365 module)", "options": {"language": "ppl"},
                 "query": "source=wazuh-alerts-* | where data.office365.Operation = 'Consent to application.' or "
                          "data.office365.Operation = 'Add delegated permission grant.' or "
                          "data.office365.Operation = 'Add app role assignment to service principal.' "
                          "| fields timestamp, data.office365.UserId, data.office365.Operation"},
            ],
            "secops": [
                {"purpose": "Consents and permission grants",
                 "query": "metadata.product_event_type = /Consent to application|Add delegated permission grant|"
                          "Add app role assignment/ nocase"},
            ],
        },
    },
    "web_shell": {
        "title": "Web shell: web server spawning shells",
        "description": "A web server or application server process starting command shells or recon tools, the "
                       "usual sign of a web shell.",
        "mitre": ["T1505.003", "T1190", "T1059"],
        "queries": {
            "sentinel": [
                {"purpose": "Web server processes starting shells (Defender)", "options": {"api": "hunting"},
                 "query": f"DeviceProcessEvents | where InitiatingProcessFileName in~ ({_kql_list(_WEB)}) "
                          f"| where FileName in~ ({_kql_list(_SHELLS)}) "
                          "| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, "
                          "ProcessCommandLine | order by Timestamp asc"},
            ],
            "splunk": [
                {"purpose": "Web server processes starting shells (Sysmon 1)",
                 "query": 'index=* EventCode=1 (ParentImage="*\\\\w3wp.exe" OR ParentImage="*\\\\httpd.exe" OR '
                          'ParentImage="*\\\\nginx.exe" OR ParentImage="*\\\\tomcat*.exe" OR '
                          'ParentImage="*\\\\php-cgi.exe") (Image="*\\\\cmd.exe" OR Image="*\\\\powershell.exe" OR '
                          'Image="*\\\\pwsh.exe" OR Image="*\\\\whoami.exe" OR Image="*\\\\certutil.exe") '
                          "| stats count min(_time) AS first BY host, ParentImage, Image, CommandLine"},
            ],
            "elastic": [
                {"purpose": "Web server processes starting shells", "options": {"language": "eql", "index": "logs-*"},
                 "query": f"process where process.parent.name in~ ({_kql_list(_WEB)}) and "
                          f"process.name in~ ({_kql_list(_SHELLS)})"},
            ],
            "wazuh": [
                {"purpose": "Web server processes starting shells (Sysmon)", "options": {"language": "dsl"},
                 "query": '{"query": {"query_string": {"query": "data.win.eventdata.parentImage:(*w3wp.exe OR '
                          '*httpd.exe OR *nginx.exe OR *tomcat*.exe OR *php-cgi.exe) AND data.win.eventdata.image:'
                          '(*cmd.exe OR *powershell.exe OR *pwsh.exe OR *whoami.exe OR *certutil.exe)"}}, '
                          '"size": 500}'},
            ],
            "crowdstrike": [
                {"purpose": "Web server processes starting shells",
                 "query": r"#event_simpleName=ProcessRollup2 ParentBaseFileName=/^(w3wp|httpd|nginx|tomcat\d*|php-cgi)"
                          r"\.exe$/i FileName=/^(cmd|powershell|pwsh|whoami|net|certutil)\.exe$/i "
                          "| table([@timestamp, ComputerName, UserName, ParentBaseFileName, CommandLine])"},
            ],
            "sentinelone": [
                {"purpose": "Web server processes starting shells",
                 "query": f"dataSource.name='SentinelOne' event.type='Process Creation' src.process.name in:anycase "
                          f"({_sq(_WEB)}) tgt.process.name in:anycase ({_sq(_SHELLS)}) "
                          "| columns event.time, endpoint.name, src.process.name, tgt.process.cmdline"},
            ],
            "secops": [
                {"purpose": "Web server processes starting shells",
                 "query": 'metadata.event_type = "PROCESS_LAUNCH" and principal.process.file.full_path = '
                          r"/(w3wp|httpd|nginx|tomcat|php-cgi)[^\\]*\.exe$/ nocase and "
                          r"target.process.file.full_path = /(cmd|powershell|pwsh|whoami|certutil)\.exe$/ nocase"},
            ],
        },
    },
}


def listing(connections: list[dict]) -> list[dict]:
    out = []
    for name, p in PACKS.items():
        covered = [c for c in connections if c["platform"] in p["queries"]]
        out.append({"name": name, "title": p["title"], "description": p["description"], "mitre": p["mitre"],
                    "connections": [c["name"] for c in covered],
                    "queries": sum(len(p["queries"][c["platform"]]) for c in covered)})
    return out


def batch_for(name: str, connections: list[dict]) -> dict:
    p = PACKS.get(name)
    if p is None:
        raise SwitchboardError(f"No hunt pack {name!r}. Packs: {', '.join(PACKS)}.")
    queries = [{"connection": c["name"], **q, "options": dict(q.get("options") or {})}
               for c in connections for q in p["queries"].get(c["platform"], ())]
    if not queries:
        raise SwitchboardError(f"Hunt pack {name!r} has no connection in this case to run on (it covers "
                               f"{', '.join(p['queries'])}).")
    return {"group": {"kind": "hypothesis", "name": p["title"]},
            "batch": {"purpose": f"Hunt pack: {p['title']}", "queries": queries},
            "mitre": p["mitre"],
            "next": "Check index and field names against `describe`, adjust the queries if needed, then "
                    "create_group(**group) and submit_batch(**batch, group_id=<the new group's id>)."}
