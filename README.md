# Clod-SOC-Project-on-Azure-Honeypot-Microsoft-Sentinel

A cloud-native honeypot built on Microsoft Azure and monitored with
Microsoft Sentinel, capturing and geo-mapping real brute-force attacks
from the public internet in near real time.
 
## What it does
- Deploys an internet-facing Windows 11 VM as bait
- Streams Windows Security Event logs to a Log Analytics workspace
  via the Azure Monitor Agent + a Data Collection Rule
- Onboards Microsoft Sentinel, unified with Defender XDR
- Detects failed logon attempts (Event ID 4625 / brute force) with KQL
- Enriches attacker IPs with a 55K-row GeoIP Watchlist
- Visualizes attacker origin on a live world map (Azure Workbook)
 
## Stack
Azure VM · VNet/NSG · Microsoft Entra ID (RBAC) · Log Analytics ·
Azure Monitor Agent · Microsoft Sentinel · Defender XDR · KQL ·
Sentinel Watchlists · Azure Workbooks
 
## Key detection query (KQL)
```kql
let GeoIPDB_FULL = _GetWatchlist("geoip");
SecurityEvent
| where EventID == 4625
| evaluate ipv4_lookup(GeoIPDB_FULL, IpAddress, network)
| summarize FailureCount = count() by IpAddress, latitude,
            longitude, cityname, countryname
```
 
## Result
Unsolicited RDP/logon attempts observed from 9+ countries across
4 continents within a short exposure window — mapped live in Sentinel.
 
## Credits
Built following the Azure Sentinel honeypot lab pattern by Josh Madakor.
Reference video: youtu.be/g5JL2RIbThM
