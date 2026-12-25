# TraceMail · SIH26106

Open [the local application](http://127.0.0.1:4320) while the server is running. Double-click **Start TraceMail.cmd** from this directory to restart it with Node installed. The server binds only to 127.0.0.1 and serves files from out. The older standalone prototype remains in SIH26106/index.html.

## Investigation workflow

[Connection status](CONNECTIONS.md) · [Editable Figma screens](https://www.figma.com/design/pWqiAQiC7fO91cnMiwANbw?node-id=1-51)

Expand **Email route** to compare the relay map with header evidence. Select a point or a step to change the active relay. Transit compares adjacent reported times with explicit time zones. Missing times stay unavailable, and reversed timestamps are flagged. Select a report in the signed-in vault to inspect its JSON before downloading it.

1. Explore the fictional demo. Select a map marker or a relay under the map, replay the route, or use the globe. Move the globe by dragging. Markers represent countries of network relays and cannot pinpoint a sender.
2. Choose **New analysis**. Drop an authorized .eml or .txt file up to 2 MB, or paste message source. Original file bytes are fingerprinted with SHA-256 when available. Editing a file’s text removes that fingerprint.
3. Expand a finding and compare with **Message**, **Headers** and **Indicators**. Headers may be forged. Authentication results come from the first Authentication-Results field. No independent DNS or signature validation occurs.
4. **Relationships** links emails, cases, domains and relay addresses within the local session. Shared infrastructure can be legitimate. **Timeline** shows reported hops in Received order, followed by the actual local analysis time.
5. Use **Ctrl K** or **Cmd K** to find a command, subject, domain or IP. Use arrow keys and Enter. Preferences and the collapsed sidebar persist in the browser. Local cases are held in tab memory, limited to 20. Reloading or clearing local history removes them.
6. **Export** saves JSON locally. **Cloud vault** requires a Supabase account and an explicit archive action for each non-demo report. It stores the report JSON in a private bucket and a UUID, owner, timestamp and score in Postgres. When the vault is open it subscribes to new rows for that owner. Raw bodies and full headers are excluded. Reports can contain personal metadata, including subjects, addresses, filenames and hosts. Review the export before archiving. Archived data persists beyond clearing local history.

## Development

Node 24 and npm were used. The project uses Next.js static export, TypeScript, React, Tailwind CSS and local shadcn-style components built from Radix primitives and class-variance-authority. Motion animates layout and evidence panels. GSAP drives finite route playback. ECharts, React Flow, MapLibre and the Supabase client load on demand. The globe has a Canvas fallback for devices without WebGL. No remote map tiles or third-party fonts are requested by the app.

```powershell
npm.cmd ci
npm.cmd run build
npm.cmd start
```

Use `npm.cmd run dev` for development. The prepare script bundles the shared SIH26106 analyzer as a web worker and extracts the repacked geographic data from the previous build. Run `node build.cjs` inside SIH26106 first if changing its dataset. The worker posts stages directly from parsing, MIME extraction, routing, classification and scoring. Quick jobs may finish before an intermediate stage is painted.

## Backend configuration

The local .env.local contains only a URL and publishable key. Never use an administrative key in the browser. For another Supabase project, apply supabase/migrations/202612220001_vault.sql once, copy .env.example to .env.local, fill in both values and rebuild. Configure the Auth site URL and allowed confirmation redirects for the actual app origin, including http://127.0.0.1:4320 for local use. Accounts may require email confirmation. The client shows a disconnected state when configuration is absent.

## Verification

- `npm.cmd test` runs six engine tests and local PostgreSQL RLS checks with PGlite fixtures for Supabase auth, storage and publication schemas.
- `npm.cmd run test:ui` uses installed Chrome against the running production server. It generates screenshots in screens at 1440, 820 and 390 pixels. Test cases use synthetic data. Account forms are inspected without submitting user credentials.
- `node --env-file=.env.local scripts/cloud-test.cjs` checks hosted Auth configuration and anonymous restrictions without uploading a report.
- For an authenticated acceptance check, use two signed-in sessions belonging to the same test user, archive a non-sensitive fixture, and confirm the second vault receives the report. A different user must see no such record.

## Limits and attribution

The weighted rules and a naïve Bayes classifier trained on 36 synthetic English samples are a prototype. The classifier contributes at most eight points. The 25 and 65 thresholds are heuristic. The model has no measured real-world accuracy. Some MIME formats, IDNs and non-English requests may be missed. No links are visited and no file contents are scanned for malware. Analysis covers up to 60 hops and 100 links. IPv6 and non-public ranges are left unmapped.

[DB-IP Lite](https://db-ip.com) IPv4 data is repacked under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). [Natural Earth](https://www.naturalearthdata.com/) land shapes and Google DSPL country coordinates are bundled. See [data sources](SIH26106/README.md) for provenance.

## Design references

- [Awwwards, Resn’s interactive feature presentation](https://assets.awwwards.com/awards/gallery/2020/10/resn-vanmoof.pdf#page=9) informed the user-controlled shift from overview to closer inspection.
- [Linear’s sidebar and command menu](https://linear.app/changelog/2022-06-09-inline-editing) informed keyboard navigation and the collapsible workspace.
- [Vercel Geist skeletons](https://vercel.com/geist/skeleton) informed loading placeholders tied to actual pending data.
- [Elastic Security investigations](https://www.elastic.co/docs/solutions/security/investigate) informed separate chronology and relationship views.
- [Rive](https://rive.app/docs/editor/state-machine/state-machine) and [dotLottie](https://lottiefiles.com/state-machines) state machines were evaluated. Here the live evidence defines the geometry, so the rendering and motion are controlled directly in code.
