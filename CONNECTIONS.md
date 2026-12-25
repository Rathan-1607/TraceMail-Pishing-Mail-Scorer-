# TraceMail connection report

Verified 22 December 2026 local time. A service is marked verified only after a successful operation. Public reference access does not imply access to a private workspace.

| Service | Status | Check and scope |
| --- | --- | --- |
| Figma | Connected and verified | Authenticated identity, created the [design file](https://www.figma.com/design/pWqiAQiC7fO91cnMiwANbw?node-id=1-51), inspected the design library, wrote three editable relay states with 12 Smart Animate transitions, and checked the rendered screen. [Play prototype](https://www.figma.com/proto/pWqiAQiC7fO91cnMiwANbw/TraceMail?node-id=1-51&starting-point-node-id=1%3A51). |
| Supabase | Connected and verified | TraceMail project healthy in Mumbai. PostgreSQL query confirmed owner policies, RLS, anonymous read denial, private Storage and Realtime publication. Signed-in application checks are separate from this administrative connection. |
| MagicPath | Awaiting authorization | [Connect MagicPath](https://chatgpt.com/plugins/plugin_asdk_app_6a883213fb288191aa91f89a5db31f60). Also opened the official browser sign-in. No authenticated project operations yet. |
| Mobbin | Awaiting authorization | [Connect Mobbin](https://chatgpt.com/plugins/plugin_asdk_app_69fdb9081018819193707354f21b366e). Reviewed the public [sidebar](https://mobbin.com/glossary/sidebar) and [command center](https://mobbin.com/explore/web/screens/command-center-design) references. The inspector keeps the route in view while revealing details. |
| Canva | Awaiting authorization | [Connect Canva](https://chatgpt.com/plugins/plugin_connector_68df33b1a2d081918778431a9cfca8ba). No access to private branding materials. |
| Adobe Express | Connected and verified | Searched the template library and received four technology and cybersecurity branding references. No premium content was purchased or imported. |

## Optional workflows

- [Google Stitch SDK](https://github.com/google-labs-code/stitch-sdk) supports a remote MCP endpoint with OAuth or API key credentials. No connected account was found.
- [v0 quickstart](https://v0.app/docs/api/v1/quickstart) documents the API and its account key. No connected account was found.
- [Rive state machines](https://rive.app/docs/editor/state-machine/state-machine) and [LottieFiles Creator and runtimes](https://docs.lottiefiles.com/en) support editor and runtime workflows. Native account connections are unavailable. TraceMail renders the route and transitions from case data in code.

## Data boundaries

Only fictional email evidence is used for design and automated browser tests. Local analysis uses a web worker. The cloud vault requires independent application sign-in. The user must explicitly archive a report before any email metadata is sent to Supabase. No authenticated user email was sent for verification.

## Implementation checks

The production build and six analyzer tests passed. PostgreSQL isolation tests passed with local fixtures. The hosted anonymous API returned 401 and its bucket list omitted the private archive. Browser tests passed at 1440, 820 and 390 pixels, including the inspector and signed-out vault. The authenticated upload, report preview and cross-session delivery still require signed-in sessions for an end-to-end test.
