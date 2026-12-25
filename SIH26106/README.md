# TraceMail

A working offline prototype for [Smart India Hackathon 2026, SIH26106](https://www.blinknbuild.in/Assets/SIH_2026_All_Problem_Statements_Master_Catalogue.pdf#page=124). The challenge is AI-Powered Email Threat Detection, GeoLocation and Forensic Intelligence Platform, sponsored by AICTE’s Cyber Security Cell. This independent build is based on the published catalogue.

## Run the demo

Open `index.html` in a recent Chrome or Edge browser. It works as a standalone file. The default case contains fictional addresses and simulated locations.

1. Review the six weighted findings. Select **View hops** to see the reported chain from oldest to newest.
2. Select **New analysis** and drop an authorized, non-sensitive .eml or .txt file up to 2 MB, or paste a message with full headers. Press **Analyze email**.
3. Inspect **Headers** and **Indicators**. When available, a SHA-256 fingerprint describes the exact imported file bytes. Editing the input removes that fingerprint. Related cases share public IPv4 relays or URL hosts. Shared services alone do not establish a campaign.
4. Select **Export report** to save JSON. It omits raw message text and URL paths but includes subjects, addresses, hostnames and other potentially sensitive metadata. Review before sharing.

## Build and test

From this directory, with Node.js 22 or later, run the following commands.

```powershell
node build.cjs
node test.cjs --browser
```

No package installation is required. The build bundles template.html, style.css, engine.js, ui.js and the three geographic data files into index.html. The workspace root has a standalone copy. Refresh it after a rebuild with `Copy-Item -LiteralPath .\index.html -Destination ..\index.html`.

The test command runs six engine tests and creates check.html and mobile.html. Opening check.html runs a synthetic file import and UI checks. Inspect the body element for data-passed="yes" or data-error. mobile.html presents a 390-pixel viewport.

## Design and limits

- engine.js unfolds headers, processes common MIME text parts and extracts up to 100 HTTP(S) links, filenames and up to 60 Received fields. It never requests those links or executes attachments. Malformed MIME, internationalized addresses, non-UTF-8 data and complex HTML can yield incomplete results.
- A multinomial naïve Bayes classifier trained on 36 synthetic English examples adds up to 8 points. Other scoring rules cover mismatches, reported authentication failures, requests, urgency, link domains and active file extensions. The score is capped at 100. Thresholds of 25 and 65 are illustrative. No independent accuracy evaluation has been performed.
- Authentication-Results and Received fields are untrusted claims. TraceMail reads the first authentication field without independent DNS or signature validation. An attacker can forge these fields. Location estimates describe network infrastructure only. IPv6, private addresses and missing data are left unmapped.
- Case history holds up to 20 entries in tab memory. Reloading clears it. The report is a triage aid. Preserve original evidence separately. There is no mailbox integration, independent malware inspection or automatic blocking.

## Data credits

The bundled snapshot uses [DB-IP Lite](https://db-ip.com/db/download/ip-to-country-lite) country ranges via [sapics/ip-location-db](https://github.com/sapics/ip-location-db/tree/main/dbip-country), under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). IPv4 ranges are merged, compacted and gzip-compressed. IP Geolocation by [DB-IP](https://db-ip.com). The app does not automatically update the snapshot.

Country marker coordinates come from [Google DSPL](https://github.com/google/dspl/blob/master/samples/google/canonical/countries.csv). Land outlines come from [Natural Earth](https://github.com/nvkelso/natural-earth-vector/blob/master/geojson/ne_110m_land.geojson).
