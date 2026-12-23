"""Per-product log-file reference.

A curated map of where the well-known, internet-exposed / CISA-KEV products
write their logs, in what format, and the concrete on-disk signal an analyst
hunts for. This is the ground truth the log-diff interpretation is checked
against: to validate a detection you must know which file to read.

Knowledge-based and best-effort: paths vary by install method (package vs
container vs Windows), so each entry notes the common locations. Verify against
the actual deployment.
"""

from __future__ import annotations

import re
from typing import Any

LOGMAP: list[dict[str, Any]] = [
    {
        "vendor": "Apache", "product": "Log4j 2 (log4j-core)", "category": "Java library",
        "versions": "2.0-beta9 – 2.14.1 vulnerable (Log4Shell); 2.15.0/2.16.0 partial; fixed 2.17.1",
        "cves": ["CVE-2021-44228", "CVE-2021-45046", "CVE-2021-45105"],
        "logs": [
            {"path": "The host application's own log (stdout/stderr, or the configured RollingFile appender, e.g. /var/log/<app>/app.log, container stdout)", "format": "Log4j PatternLayout (text) or JSONLayout"},
        ],
        "signal": "A `${jndi:ldap://…}`, `${jndi:rmi://…}`, `${jndi:dns://…}` or obfuscated `${${lower:j}ndi:…}` string appearing in ANY logged field (User-Agent, URI, headers, form data). Pair with an outbound LDAP/RMI/DNS connection from the JVM.",
    },
    {
        "vendor": "Apache", "product": "HTTP Server (httpd)", "category": "Web server",
        "versions": "2.4.49 (path traversal/RCE), 2.4.50 (bypass)",
        "cves": ["CVE-2021-41773", "CVE-2021-42013"],
        "logs": [
            {"path": "/var/log/apache2/access.log, /var/log/httpd/access_log (Debian vs RHEL)", "format": "Common/Combined Log Format"},
            {"path": "/var/log/apache2/error.log, /var/log/httpd/error_log", "format": "Apache error log"},
        ],
        "signal": "Requests containing `/cgi-bin/.%2e/` or `%2e%2e/` encoded traversal to /bin/sh or /etc/passwd; 200/500 on URIs that should 404.",
    },
    {
        "vendor": "Apache", "product": "Tomcat", "category": "Java app server",
        "versions": "Ghostcat AJP (9.x/8.x/7.x); various deserialization",
        "cves": ["CVE-2020-1938", "CVE-2025-24813"],
        "logs": [
            {"path": "$CATALINA_BASE/logs/localhost_access_log.<date>.txt", "format": "Access log (pattern in server.xml AccessLogValve)"},
            {"path": "$CATALINA_BASE/logs/catalina.out, catalina.<date>.log", "format": "JULI / stdout"},
        ],
        "signal": "AJP (8009) requests setting javax.servlet.include.* attributes; unexpected PUT to writable paths; WAR/JSP writes under webapps/.",
    },
    {
        "vendor": "Apache", "product": "Solr", "category": "Search server",
        "versions": "pre-8.11.1 (via Log4Shell), 5.x RemoteStreaming RCE",
        "cves": ["CVE-2021-44228", "CVE-2019-0193", "CVE-2017-12629"],
        "logs": [
            {"path": "$SOLR_HOME/logs/solr.log, server/logs/solr.log (container: stdout)", "format": "Log4j2 PatternLayout"},
        ],
        "signal": "`path=/admin/cores`, `path=/<core>/select` with `params={…${jndi:…}…}`; `qt=/dataimport` or `stream.url=` / `stream.body=` parameters.",
    },
    {
        "vendor": "Apache", "product": "Struts 2", "category": "Java web framework",
        "versions": "2.3.x/2.5.x OGNL RCE",
        "cves": ["CVE-2017-5638", "CVE-2018-11776", "CVE-2023-50164"],
        "logs": [
            {"path": "Fronting Tomcat/JBoss access log + app log", "format": "Access log + Log4j/JULI"},
        ],
        "signal": "OGNL in the `Content-Type` header (`%{(#…)}`), or OGNL in URL/params (`${…}`/`%{…}`); file-upload path-traversal (`..`).",
    },
    {
        "vendor": "VMware", "product": "Spring Framework / Spring Boot", "category": "Java framework",
        "versions": "Spring4Shell (Core, JDK9+ WAR on Tomcat); Spring Cloud Gateway",
        "cves": ["CVE-2022-22965", "CVE-2022-22947"],
        "logs": [
            {"path": "Tomcat access log; app log (logback default: console or logs/spring.log)", "format": "Access log + Logback pattern"},
        ],
        "signal": "Params binding to `class.module.classLoader.*` (Spring4Shell); writes of a JSP into Tomcat ROOT; Gateway: `addResponseHeader`/SpEL in route filters.",
    },
    {
        "vendor": "nginx", "product": "nginx", "category": "Web server / proxy",
        "versions": "various (often the fronting proxy for a vulnerable app)",
        "cves": [],
        "logs": [
            {"path": "/var/log/nginx/access.log", "format": "Combined (default) or custom log_format"},
            {"path": "/var/log/nginx/error.log", "format": "nginx error log"},
        ],
        "signal": "As the edge proxy it records the attacker's request line, UA and body size for the backend CVE — correlate upstream 5xx with the app log.",
    },
    {
        "vendor": "Atlassian", "product": "Confluence Server/Data Center", "category": "Wiki",
        "versions": "OGNL injection; Jira/Confluence template injection",
        "cves": ["CVE-2022-26134", "CVE-2023-22527", "CVE-2021-26084"],
        "logs": [
            {"path": "<confluence-home>/logs/atlassian-confluence.log; install/logs/catalina.out", "format": "Log4j/Logback + Tomcat access log"},
        ],
        "signal": "OGNL `${…}` in the URL path (e.g. `/%24%7B…%7D/`) or in `/template/aui/text-inline.vm`; child processes spawned by the Confluence JVM.",
    },
    {
        "vendor": "Microsoft", "product": "Exchange Server (OWA/ECP)", "category": "Mail",
        "versions": "ProxyLogon, ProxyShell, ProxyNotShell",
        "cves": ["CVE-2021-26855", "CVE-2021-34473", "CVE-2022-41040"],
        "logs": [
            {"path": "%ExchangeInstallPath%\\Logging\\HttpProxy\\*.log (Autodiscover/EWS/Mapi)", "format": "Exchange HttpProxy CSV"},
            {"path": "C:\\inetpub\\logs\\LogFiles\\W3SVC1\\*.log", "format": "IIS W3C extended"},
            {"path": "%ExchangeInstallPath%\\Logging\\ECP\\Server\\*.log", "format": "ECP CSV"},
        ],
        "signal": "Autodiscover SSRF with `X-BEResource` cookie; `/ecp/` or `/autodiscover/autodiscover.json?@evil.com/…&Email=autodiscover`; webshell writes under aspnet_client / FrontEnd\\HttpProxy\\owa\\auth.",
    },
    {
        "vendor": "Microsoft", "product": "IIS / ASP.NET", "category": "Web server",
        "versions": "various (ViewState, upload, deserialization)",
        "cves": ["CVE-2026-142748"],
        "logs": [
            {"path": "C:\\inetpub\\logs\\LogFiles\\W3SVC<n>\\u_exYYMMDD.log", "format": "IIS W3C extended (fields configurable)"},
            {"path": "Windows Event Log: Application + Security (4688 process creation)", "format": "EVTX"},
        ],
        "signal": "POST to .aspx/.ashx with large `__VIEWSTATE`; w3wp.exe spawning cmd.exe/powershell.exe (Sysmon 1 / EID 4688); new files in wwwroot.",
    },
    {
        "vendor": "Citrix", "product": "NetScaler ADC / Gateway", "category": "ADC / VPN",
        "versions": "Citrix Bleed and pre-auth RCE",
        "cves": ["CVE-2023-4966", "CVE-2019-19781", "CVE-2023-3519"],
        "logs": [
            {"path": "/var/log/httpaccess.log, /var/log/httperror.log", "format": "NetScaler httpd access/error"},
            {"path": "/var/log/ns.log", "format": "NetScaler syslog"},
            {"path": "shell: /var/nstmp, /netscaler/portal/templates (webshell drops)", "format": "files"},
        ],
        "signal": "`/vpn/../vpns/` path traversal (CVE-2019-19781); POST to `/oauth/idp/.well-known/openid-configuration` (Bleed); .pl/.xml template writes under /netscaler/portal/templates.",
    },
    {
        "vendor": "Fortinet", "product": "FortiOS / FortiGate SSL-VPN", "category": "Firewall / VPN",
        "versions": "SSL-VPN pre-auth path traversal / heap overflow",
        "cves": ["CVE-2018-13379", "CVE-2022-42475", "CVE-2024-21762"],
        "logs": [
            {"path": "GUI/CLI event log; `diagnose debug` + syslog export to a collector", "format": "Fortinet event log (CEF/syslog)"},
            {"path": "/data/etc/… sslvpn session files (CVE-2018-13379 leaked these)", "format": "files"},
        ],
        "signal": "Requests to `/remote/fgt_lang?lang=/../../…/sslvpn_websession`; crafted `/remote/…` with long/overlong parameters; crashes in sslvpnd.",
    },
    {
        "vendor": "Ivanti", "product": "Connect Secure / Policy Secure", "category": "VPN",
        "versions": "auth bypass + command injection chain",
        "cves": ["CVE-2023-46805", "CVE-2024-21887", "CVE-2025-0282"],
        "logs": [
            {"path": "Admin > System > Log/Monitoring; syslog export; ICT (Integrity Checker Tool) output", "format": "Pulse/Ivanti syslog"},
        ],
        "signal": "`/api/v1/totp/user-backup-code/../../system/…` auth-bypass traversal; `/api/v1/license/keys-status/…` command injection; unexpected new files flagged by the ICT.",
    },
    {
        "vendor": "Progress", "product": "MOVEit Transfer", "category": "Managed file transfer",
        "versions": "SQL injection → webshell (human2.aspx)",
        "cves": ["CVE-2023-34362"],
        "logs": [
            {"path": "C:\\MOVEitTransfer\\Logs\\*; IIS W3SVC logs", "format": "App log + IIS W3C"},
            {"path": "wwwroot\\human2.aspx (the dropped webshell)", "format": "file"},
        ],
        "signal": "GET/POST to `/human2.aspx` or `/moveitisapi/moveitisapi.dll` with `X-siLock-*` headers; creation of human2.aspx; new FileSystem/FolderID rows.",
    },
    {
        "vendor": "GitLab", "product": "GitLab CE/EE", "category": "DevOps",
        "versions": "ExifTool RCE; account-takeover reset",
        "cves": ["CVE-2021-22205", "CVE-2023-7028"],
        "logs": [
            {"path": "/var/log/gitlab/gitlab-rails/production.log, production_json.log", "format": "Rails / JSON"},
            {"path": "/var/log/gitlab/gitlab-workhorse/current, nginx/gitlab_access.log", "format": "Workhorse / nginx"},
        ],
        "signal": "Unauthenticated POST to `/uploads/user` with a crafted DjVu image (ExifTool); git/ruby processes spawning shells; multiple password-reset emails to attacker addresses.",
    },
    {
        "vendor": "Jenkins", "product": "Jenkins", "category": "CI/CD",
        "versions": "file-read (args4j) → RCE; script console",
        "cves": ["CVE-2024-23897", "CVE-2018-1000861"],
        "logs": [
            {"path": "$JENKINS_HOME/logs/, systemd journal / container stdout", "format": "java.util.logging"},
            {"path": "Fronting reverse-proxy access log", "format": "access log"},
        ],
        "signal": "CLI connections using `@<path>` file-expansion (CVE-2024-23897); POST to `/script` or `/scriptText`; `/securityRealm/user/*/descriptorByName/*` (CVE-2018-1000861).",
    },
    {
        "vendor": "VMware", "product": "vCenter Server", "category": "Virtualization mgmt",
        "versions": "vSphere Client plugin RCE; DCERPC heap overflow",
        "cves": ["CVE-2021-21972", "CVE-2021-22005", "CVE-2023-34048"],
        "logs": [
            {"path": "/var/log/vmware/vsphere-ui/logs/vsphere_client_virgo.log", "format": "virgo (text)"},
            {"path": "/var/log/vmware/analytics/… ; /storage/log/vmware/", "format": "mixed"},
        ],
        "signal": "POST to `/ui/vropspluginui/rest/services/uploadova` (CVE-2021-21972); `/analytics/telemetry/ph/api/hyper/send` (CVE-2021-22005); .jsp writes under the vsphere-ui webapp.",
    },
    {
        "vendor": "Cisco", "product": "IOS XE Web UI", "category": "Network OS",
        "versions": "web UI privilege escalation → implant",
        "cves": ["CVE-2023-20198", "CVE-2023-20273"],
        "logs": [
            {"path": "syslog to collector; `show logging`; WSMA/web server logs", "format": "Cisco syslog"},
        ],
        "signal": "`%WEBUI-…-WEBSERVER_LOGGING` new local user creation from the web UI; HTTP POST installing the Lua implant; unexpected privilege-15 accounts.",
    },
    {
        "vendor": "Palo Alto", "product": "PAN-OS GlobalProtect / mgmt", "category": "Firewall",
        "versions": "telemetry command injection; mgmt auth bypass",
        "cves": ["CVE-2024-3400", "CVE-2024-0012", "CVE-2025-0108"],
        "logs": [
            {"path": "GlobalProtect / system logs; `/var/log/pan/`; telemetry files under /opt/pancfg", "format": "PAN-OS logs"},
        ],
        "signal": "SESSID cookie containing path-traversal/shell metacharacters (CVE-2024-3400); files written under the telemetry directory; cron jobs created by the device.",
    },
    {
        "vendor": "Oracle", "product": "WebLogic Server", "category": "Java app server",
        "versions": "T3/IIOP deserialization; console RCE",
        "cves": ["CVE-2020-14882", "CVE-2019-2725", "CVE-2017-10271"],
        "logs": [
            {"path": "<DOMAIN_HOME>/servers/<server>/logs/<server>.log, access.log", "format": "WebLogic server + access log"},
        ],
        "signal": "GET `/console/css/%252e%252e%252f…/consolejndi.portal` (CVE-2020-14882); POST to `/wls-wsat/CoordinatorPortType`; `/_async/AsyncResponseService` SOAP with gadget XML.",
    },
    {
        "vendor": "Adobe", "product": "ColdFusion", "category": "App server",
        "versions": "deserialization / access-control pre-auth RCE",
        "cves": ["CVE-2023-26360", "CVE-2023-29300", "CVE-2018-15961"],
        "logs": [
            {"path": "<cf>/cfusion/logs/application.log, exception.log; IIS/Apache access log", "format": "ColdFusion logs + access log"},
        ],
        "signal": "POST to `/cf_scripts/scripts/ajax/ckeditor/…` file upload; `_cfclient=true` with crafted template; .cfm/.jsp webshell writes under the webroot.",
    },
    {
        "vendor": "Zoho", "product": "ManageEngine (ADSelfService/ServiceDesk)", "category": "IT mgmt",
        "versions": "SAML/XNode pre-auth RCE",
        "cves": ["CVE-2021-40539", "CVE-2022-47966"],
        "logs": [
            {"path": "<product>/logs/*, access_log_*.txt; bundled Apache/Tomcat access log", "format": "product log + access log"},
        ],
        "signal": "Requests to `/help/admin-guide/Reports/ReportGenerate.jsp` or SAML `/samlLogin/…`; java spawning cmd/powershell; .jsp writes under the webapp.",
    },
    {
        "vendor": "PaperCut", "product": "PaperCut NG/MF", "category": "Print mgmt",
        "versions": "auth bypass → scripting RCE",
        "cves": ["CVE-2023-27350", "CVE-2023-27351"],
        "logs": [
            {"path": "[app-path]/server/logs/server.log; [app-path]/server/logs/web_access/*", "format": "PaperCut server log + web access"},
        ],
        "signal": "`/app?service=page/SetupCompleted` reaching the SetupCompleted page unauthenticated; enabling 'External device integration'; pc-app.exe/java spawning a shell via the scripting interface.",
    },
    {
        "vendor": "F5", "product": "BIG-IP iControl REST / TMUI", "category": "ADC",
        "versions": "auth bypass → RCE",
        "cves": ["CVE-2022-1388", "CVE-2020-5902"],
        "logs": [
            {"path": "/var/log/ltm, /var/log/audit, /var/log/restjavad.*.log", "format": "BIG-IP logs"},
        ],
        "signal": "POST `/mgmt/tm/util/bash` with `X-F5-Auth-Token`/Connection header smuggling (CVE-2022-1388); `/tmui/login.jsp/..;/` traversal (CVE-2020-5902).",
    },
    {
        "vendor": "Elastic", "product": "Elasticsearch / Kibana", "category": "Search / viz",
        "versions": "Groovy/Timelion RCE",
        "cves": ["CVE-2015-1427", "CVE-2019-7609"],
        "logs": [
            {"path": "/var/log/elasticsearch/*.log; /var/log/kibana/kibana.log", "format": "Elastic/Kibana log"},
        ],
        "signal": "`_search` with a Groovy `script_fields` payload; Kibana Timelion `.es(*).props()` prototype-pollution RCE; node process spawning shells.",
    },
    {
        "vendor": "Microsoft", "product": "SharePoint Server", "category": "Collaboration",
        "versions": "ToolShell / deserialization RCE",
        "cves": ["CVE-2025-53770", "CVE-2019-0604", "CVE-2020-1147"],
        "logs": [
            {"path": "C:\\inetpub\\logs\\LogFiles\\W3SVC*\\*.log", "format": "IIS W3C extended"},
            {"path": "%CommonProgramFiles%\\Microsoft Shared\\Web Server Extensions\\16\\LOGS\\*.log (ULS)", "format": "SharePoint ULS"},
        ],
        "signal": "POST to `/_layouts/15/ToolPane.aspx` with a `Referer: /_layouts/SignOut.aspx`; .aspx webshell (e.g. spinstall0.aspx) written under the LAYOUTS dir; w3wp.exe spawning cmd/powershell.",
    },
    {
        "vendor": "Apache", "product": "ActiveMQ", "category": "Message broker",
        "versions": "OpenWire deserialization RCE",
        "cves": ["CVE-2023-46604"],
        "logs": [
            {"path": "<activemq>/data/activemq.log; wrapper.log", "format": "Log4j / wrapper"},
        ],
        "signal": "OpenWire (61616) ExceptionResponse with a ClassPathXmlApplicationContext marshalled class pointing at an attacker XML; broker JVM fetching a remote .xml and spawning a process.",
    },
    {
        "vendor": "Synacor", "product": "Zimbra Collaboration", "category": "Mail",
        "versions": "XXE / memcached injection / Amavis RCE",
        "cves": ["CVE-2022-27925", "CVE-2022-41352", "CVE-2024-45519"],
        "logs": [
            {"path": "/opt/zimbra/log/mailbox.log, nginx.access.log, zmmailboxd.out", "format": "Zimbra / nginx"},
            {"path": "/var/log/zimbra.log (amavis/postfix)", "format": "syslog"},
        ],
        "signal": "POST to `/service/extension/backup/mboximport` with a crafted ZIP (path traversal → JSP); `/service/admin/soap` CRLF into memcached; amavis extracting a crafted .cpio/.tar.",
    },
    {
        "vendor": "ownCloud", "product": "ownCloud graphapi", "category": "File share",
        "versions": "phpinfo secret disclosure → RCE",
        "cves": ["CVE-2023-49103"],
        "logs": [
            {"path": "<data>/owncloud.log (JSON); fronting Apache/nginx access log", "format": "ownCloud JSON + access log"},
        ],
        "signal": "GET `/apps/graphapi/vendor/microsoft/microsoft-graph/tests/GetPhpInfo.php` (and `.../..%2f...`) returning env/secret dump.",
    },
    {
        "vendor": "SonicWall", "product": "SMA 100 / SSL-VPN", "category": "VPN",
        "versions": "pre-auth stack overflow / path traversal",
        "cves": ["CVE-2021-20038", "CVE-2019-7481", "CVE-2021-20016"],
        "logs": [
            {"path": "Appliance log export / syslog to collector; `/var/log/` on the SMA", "format": "SonicWall syslog"},
        ],
        "signal": "Requests to `/cgi-bin/` endpoints (e.g. `/__api__/v1/...`, `/cgi-bin/jarrewrite.sh`) with overlong parameters; crashes/restarts of the httpd.",
    },
    {
        "vendor": "Ivanti", "product": "Endpoint Manager Mobile (MobileIron Core)", "category": "MDM",
        "versions": "auth bypass API access → RCE",
        "cves": ["CVE-2023-35078", "CVE-2023-35081"],
        "logs": [
            {"path": "/mi/tomcat/logs/localhost_access_log.*; <mifs>/logs/*.log", "format": "Tomcat access + app log"},
        ],
        "signal": "Unauthenticated GET `/mifs/aad/api/v2/...` (e.g. `/api/v2/ping`, `/api/v2/authorized/users`); writes under the Tomcat webapps.",
    },
    {
        "vendor": "Barracuda", "product": "Email Security Gateway (ESG)", "category": "Mail gateway",
        "versions": "attachment .tar command injection",
        "cves": ["CVE-2023-2868"],
        "logs": [
            {"path": "Appliance mail/BNMIF logs; syslog export", "format": "Barracuda syslog"},
        ],
        "signal": "Inbound email with a crafted `.tar` attachment whose filename carries shell metacharacters; bsmtpd/perl spawning a reverse shell; persistence modules (SALTWATER/SEASPY).",
    },
    {
        "vendor": "JetBrains", "product": "TeamCity", "category": "CI/CD",
        "versions": "auth bypass → admin / RCE",
        "cves": ["CVE-2024-27198", "CVE-2023-42793"],
        "logs": [
            {"path": "<TeamCity>/logs/teamcity-server.log; teamcity-javaLogging-*.log; fronting access log", "format": "TeamCity log"},
        ],
        "signal": "Requests like `/hax?jsp=/app/rest/...` or `/res/../app/rest/server` (CVE-2024-27198) creating an admin token/user; `/app/rest/debug/processes` command exec; new admin accounts.",
    },
    {
        "vendor": "ConnectWise", "product": "ScreenConnect", "category": "Remote access",
        "versions": "auth bypass setup wizard → RCE",
        "cves": ["CVE-2024-1709", "CVE-2024-1708"],
        "logs": [
            {"path": "<ScreenConnect>\\App_Data\\Session.xml, User.xml; IIS/host access log", "format": "app XML + access log"},
        ],
        "signal": "Access to `/SetupWizard.aspx/<anything>` (trailing-path bypass) creating a new admin; new .aspx extensions under App_Extensions; ScreenConnect spawning cmd/powershell.",
    },
    {
        "vendor": "Microsoft", "product": "Windows (Print Spooler / privilege escalation)", "category": "Endpoint / OS",
        "versions": "PrintNightmare and local-privesc classes",
        "cves": ["CVE-2021-34527", "CVE-2021-1675", "CVE-2022-21999"],
        "logs": [
            {"path": "Event Log: Microsoft-Windows-PrintService/Operational (EID 316, 808)", "format": "EVTX"},
            {"path": "Security 4688 / Sysmon 1 (process create), Sysmon 7 (image load), 11 (file create under spool\\drivers)", "format": "EVTX / Sysmon"},
        ],
        "signal": "spoolsv.exe loading a DLL from `C:\\Windows\\System32\\spool\\drivers\\x64\\3\\*` or a UNC path; spoolsv.exe spawning cmd/rundll32; new printer driver added remotely.",
    },
    {
        "vendor": "Linux", "product": "Linux kernel (local privilege escalation)", "category": "Endpoint / OS",
        "versions": "Dirty Pipe, nf_tables, OverlayFS, etc.",
        "cves": ["CVE-2022-0847", "CVE-2024-1086", "CVE-2021-3493"],
        "logs": [
            {"path": "auditd: /var/log/audit/audit.log (syscall rules); /var/log/syslog, journald", "format": "auditd / syslog"},
            {"path": "EDR/eBPF telemetry (execve, setuid, capset)", "format": "EDR"},
        ],
        "signal": "A non-root process suddenly running with uid=0; unexpected setuid/capset; writes to normally read-only files; kernel oops/taint in dmesg. (Local privesc — no network service log.)",
    },
    {
        "vendor": "Google", "product": "Chrome / Chromium (browser)", "category": "Endpoint / client",
        "versions": "V8 / renderer 0-days (client-side)",
        "cves": ["CVE-2023-2033", "CVE-2024-4947", "CVE-2023-4863"],
        "logs": [
            {"path": "No server log. Endpoint EDR: chrome.exe child processes; Sysmon 1/7/11; proxy/web-gateway logs of the delivering URL", "format": "EDR / proxy"},
        ],
        "signal": "chrome.exe (renderer) spawning cmd/powershell or writing executables to %TEMP%; the malicious page URL in the web-proxy log. Client-side — patch is the control; detection is endpoint/EDR.",
    },
    {
        "vendor": "Microsoft", "product": "Office / Outlook (client)", "category": "Endpoint / client",
        "versions": "Follina, Outlook NTLM leak, OLE",
        "cves": ["CVE-2022-30190", "CVE-2023-23397", "CVE-2017-11882"],
        "logs": [
            {"path": "No server log. Endpoint: Security 4688 / Sysmon 1 (WINWORD/OUTLOOK spawning msdt/cmd), Sysmon 3 (outbound SMB for 23397)", "format": "EVTX / Sysmon"},
            {"path": "Exchange message tracking / transport logs for the delivering mail", "format": "Exchange tracking"},
        ],
        "signal": "winword.exe/outlook.exe spawning msdt.exe, powershell.exe or mshta.exe (Follina); outbound SMB (445) to an attacker host from a reminder (CVE-2023-23397); EQNEDT32.exe child processes.",
    },
]


def by_cve(cve_id: str) -> list[dict[str, Any]]:
    cve_id = cve_id.upper()
    return [e for e in LOGMAP if cve_id in [c.upper() for c in e.get("cves", [])]]


# ── KEV-driven coverage + on-demand AI generation ───────────────────────────
#
# The curated map above is authoritative. To cover *every* product in the CISA
# KEV catalogue without hand-writing hundreds of entries, the page lists the
# distinct KEV products and, for any not curated, generates a log reference with
# the LLM on demand and caches it in the database (the ``logmap`` table).

import json  # noqa: E402
import logging  # noqa: E402

from . import db, llm_log  # noqa: E402

_log = logging.getLogger(__name__)


def _norm(s: str) -> str:
    return " ".join(str(s or "").lower().split())


def _curated_index() -> dict[str, dict[str, Any]]:
    idx = {}
    for e in LOGMAP:
        idx[_norm(e["vendor"]) + "::" + _norm(e["product"])] = e
    return idx


def _load_gen() -> dict[str, dict[str, Any]]:
    rows = db.query("SELECT product_key, entry FROM logmap")
    out: dict[str, dict[str, Any]] = {}
    for r in rows:
        e = db.loads(r["entry"], None)
        if isinstance(e, dict):
            out[r["product_key"]] = e
    return out


def _save_gen(data: dict[str, dict[str, Any]]) -> None:
    now = db._now()
    for key, entry in data.items():
        db.execute(
            "INSERT INTO logmap(product_key,entry,updated_at) VALUES(?,?,?) "
            "ON CONFLICT(product_key) DO UPDATE SET entry=excluded.entry, updated_at=excluded.updated_at",
            (key, db.dumps(entry), now),
        )


def delete_gen(product_key: str) -> bool:
    """Remove one generated log-file reference entry (so it can be re-guessed)."""
    existed = bool(db.query_one("SELECT 1 FROM logmap WHERE product_key=?", (product_key,)))
    db.execute("DELETE FROM logmap WHERE product_key=?", (product_key,))
    return existed


def product_key(vendor: str, product: str) -> str:
    return _norm(vendor) + "::" + _norm(product)


def all_entries() -> list[dict[str, Any]]:
    """Curated entries first, then any AI-generated cached ones."""
    out = list(LOGMAP)
    curated = _curated_index()
    for key, e in _load_gen().items():
        if key not in curated:
            out.append({**e, "generated": True})
    return out


# ── Resolving in-container log-file paths for a lab capture ──────────────────
#
# When a PoC runs against a lab, the diff reads the container's stdout. Many apps
# log to a *file* instead (Apache access_log, Tomcat catalina.out, …). These
# helpers resolve which files to also read from inside the container, using the
# per-product reference above — and, when a product isn't covered, ask the LLM to
# guess and cache the guess so it shows up on the Log-file reference page.

# Absolute filesystem paths, restricted to a shell-safe charset (no quotes,
# spaces or metacharacters) so they can be read via `docker exec … tail`.
_PATH_RE = re.compile(r"/[A-Za-z0-9._\-/]+")


def _extract_paths(entry: dict[str, Any]) -> list[str]:
    """Pull concrete log-file paths out of a reference entry's `logs` field."""
    out: list[str] = []
    for l in (entry.get("logs") or []):
        for m in _PATH_RE.findall(str(l.get("path", ""))):
            m = m.rstrip("/,.")
            leaf = m.rsplit("/", 1)[-1]
            # Looks like a file (has an extension) or lives under a log dir.
            if (("." in leaf) or ("/log" in m)) and len(m) > 4 and m not in out:
                out.append(m)
    return out[:6]


def _cve_product(cve_entry: dict[str, Any]) -> tuple[str, str]:
    """Best (vendor, product) for a catalogue CVE, from its NVD affected list."""
    aff = ((cve_entry.get("nvd") or {}).get("affected")) or []
    if aff:
        return str(aff[0].get("vendor", "")), str(aff[0].get("product", ""))
    return "", ""


def resolve_log_paths(cve_entry: dict[str, Any]) -> list[str]:
    """Known in-container log-file paths for a CVE's product, from the reference
    (curated or previously generated). Empty if the product isn't covered yet."""
    cve_id = str(cve_entry.get("cve_id", "")).upper()
    ents = by_cve(cve_id) if cve_id else []
    if not ents:
        vendor, product = _cve_product(cve_entry)
        if product:
            e = _curated_index().get(product_key(vendor, product)) or _load_gen().get(product_key(vendor, product))
            if e:
                ents = [e]
    paths: list[str] = []
    for e in ents:
        for p in _extract_paths(e):
            if p not in paths:
                paths.append(p)
    return paths


def _has_entry(cve_entry: dict[str, Any]) -> bool:
    """Whether the Log-file reference already covers this CVE's product (even if
    that entry lists no file paths, e.g. a stdout-only app) — so we don't keep
    asking the LLM to guess the same product on every capture."""
    cve_id = str(cve_entry.get("cve_id", "")).upper()
    if cve_id and by_cve(cve_id):
        return True
    vendor, product = _cve_product(cve_entry)
    if product:
        key = product_key(vendor, product)
        return key in _curated_index() or key in _load_gen()
    return False


async def ensure_log_paths(cve_entry: dict[str, Any]) -> tuple[list[str], str]:
    """Resolve log-file paths for a CVE, asking the LLM to guess (and caching the
    guess into the Log-file reference, so it is visible on the logs page) when the
    product isn't covered. Returns (paths, source) where source is
    'reference' | 'ai-guess' | 'none'."""
    paths = resolve_log_paths(cve_entry)
    if paths:
        return paths, "reference"
    if _has_entry(cve_entry):
        return [], "reference"  # covered, but logs to stdout only — no file to read
    vendor, product = _cve_product(cve_entry)
    if not product:
        product = _norm(cve_entry.get("title") or "")[:60]
    if not product:
        return [], "none"
    try:
        from .llm import config as llm_config
        if not llm_config.resolve():
            return [], "none"
        ctx = str(cve_entry.get("description") or "")[:600]
        entry = await generate_entry(vendor, product, str(cve_entry.get("cve_id", "")), ctx)
        return _extract_paths(entry), "ai-guess"
    except Exception:
        _log.warning("log-path guess failed for %s", cve_entry.get("cve_id"), exc_info=True)
        return [], "none"


def kev_products(kev_data: dict[str, Any]) -> list[dict[str, Any]]:
    """Distinct (vendor, product) across the KEV catalogue, with coverage flag."""
    curated = _curated_index()
    gen = _load_gen()
    agg: dict[str, dict[str, Any]] = {}
    for v in kev_data.get("vulnerabilities", []):
        vendor, product = v.get("vendorProject", ""), v.get("product", "")
        key = product_key(vendor, product)
        row = agg.setdefault(key, {"vendor": vendor, "product": product, "count": 0,
                                   "sample_cve": v.get("cveID", ""), "cves": []})
        row["count"] += 1
        if len(row["cves"]) < 8:
            row["cves"].append(v.get("cveID", ""))
    for key, row in agg.items():
        row["coverage"] = "curated" if key in curated else ("generated" if key in gen else "none")
    return sorted(agg.values(), key=lambda r: r["count"], reverse=True)


_GEN_SYSTEM = """\
You are a detection engineer writing a LOG-FILE REFERENCE for one product, for a
security team hunting exploitation of its known vulnerabilities. Be accurate and
concrete; if a product is client-side (browser, Office, PDF, mobile app) with no
server log, say so and point to endpoint/EDR telemetry instead.

Answer with ONLY a compact JSON object, no markdown, of exactly this shape:
{"category":"<short>","versions":"<affected summary or '—'>",
 "logs":[{"path":"<where the log lives; common package/container/Windows paths>","format":"<log format>"}],
 "signal":"<the concrete on-disk / telemetry signal that exploitation leaves>"}"""


async def generate_entry(vendor: str, product: str, sample_cve: str = "", context: str = "") -> dict[str, Any]:
    """Generate and cache a log-file reference for one KEV product via the LLM."""
    from .llm import config as llm_config
    from .llm.base import LLMError
    from .llm.providers import build_client

    cfg = llm_config.resolve()
    if not cfg:
        raise LLMError("No LLM is configured.")
    body = (f"Product: {vendor} {product}\nExample KEV CVE: {sample_cve or '(unknown)'}\n"
            f"{('Context: ' + context) if context else ''}\n"
            "Write the log-file reference JSON for this product.")
    # Small structured task: minimal reasoning effort, and enough tokens that a
    # thinking budget can't starve the JSON output.
    client = build_client(cfg.provider, cfg.model, cfg.api_key, cfg.base_url, "low")
    try:
        reply = await llm_log.run_turn(
            client, _GEN_SYSTEM, [client.user_message(body)], [], 4000,
            use_case="logmap", cve_id=sample_cve, request=f"log paths: {vendor} {product}")
    finally:
        await client.close()
    text = (reply.text or "").strip()
    text = re.sub(r"^```(?:json)?|```$", "", text, flags=re.M).strip()
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        raise LLMError("The model did not return a usable reference (empty output).")
    data = json.loads(m.group(0))
    entry = {
        "vendor": vendor, "product": product,
        "category": str(data.get("category", "") or "")[:60],
        "versions": str(data.get("versions", "") or "")[:300],
        "logs": [{"path": str(l.get("path", ""))[:400], "format": str(l.get("format", ""))[:120]}
                 for l in (data.get("logs") or []) if isinstance(l, dict)][:6],
        "signal": str(data.get("signal", "") or "")[:1200],
        "cves": [sample_cve] if sample_cve else [],
        "generated": True,
    }
    cache = _load_gen()
    cache[product_key(vendor, product)] = entry
    _save_gen(cache)
    return entry
