# TraceMail for Outlook on this Windows PC

## Use it

1. Keep the Outlook server running. Double-click **Start Outlook.cmd** in the project root after a restart. The regular TraceMail app has a separate launcher and port.
2. Visit [the local setup page](https://localhost:4322/) and download **TraceMail.xml**. You can also choose the project's `outlook\manifest.xml` directly.
3. Sign in to [Outlook add-ins](https://aka.ms/olksideload). Under **My add-ins → Custom Addins → Add a custom add-in → Add from File**, pick the XML file. Review the requested **ReadItem** permission and install. A managed mailbox may require help from the Microsoft 365 administrator.
4. Open a received email, choose **Apps → TraceMail** or **Analyze with TraceMail** in the ribbon. The pane analyzes the open email when launched. If the email changes, click **Analyze current email** to scan the new selection.
5. Test with a fictional or known test email before relying on live results. Check the subject, sender, score, findings, reported authentication and relay information. For comparison, open the same EML in the main app.

Microsoft installation instructions: [Sideload Outlook add-ins](https://learn.microsoft.com/en-us/office/dev/add-ins/outlook/sideload-outlook-add-ins-for-testing).

## Requirements and boundaries

- This is a single-computer setup. Use Outlook on the web or desktop with a supported Microsoft mailbox and Mailbox 1.14. The add-in uses the read-mode Office.js EML API. If access fails or the message is protected, use the main app with an authorized EML file if available. The decoded EML limit is 2 MiB including attachments.
- Only the opened item's original message is requested. Office.js comes from Microsoft. The loopback server serves assets and accepts only GET and HEAD. The parser, attachment inspection, country lookup and scoring run in the pane and its worker. The panel keeps results in memory and doesn't archive them or change mailbox items. Use the main app for case management and export.
- Keep the Node version and installed dependencies used by the main app. The add-in reads the existing prepared worker, range data and model from `public`, the app icon and the shared forensic TypeScript modules. After updating those assets, restart the Outlook server. For a fresh checkout, complete the main project's usual build first.
- The endpoint binds to IPv4 loopback on port 4322. Keep that port dedicated to this project while the manifest is installed. If Outlook displays a certificate warning, check the local setup page and certificate before retrying.
- **Set up Outlook.cmd** creates a 90-day, non-CA localhost TLS certificate in the current Windows user's Personal store and requests trust for the public certificate in that user's Trusted Root store. Run it again after expiry. The server receives the private certificate through an in-memory pipe. No exported keys belong in the project.
- **Stop** with Ctrl+C in the Outlook launcher window. To stop a background instance, use PowerShell to inspect the exact process listening on port 4322 and stop only that TraceMail Outlook process.
- **Remove** TraceMail under **My add-ins → Custom Addins**, stop the server, then run `powershell.exe -NoProfile -File .\outlook\certificate.ps1 -Mode Remove` from the project directory. This removes TraceMail's labeled localhost certificates for the current user.

## Verification

Run `node outlook/test.cjs` in the project directory on Windows with Chrome installed. The test uses an ephemeral TLS certificate on a random loopback port. It replaces Office.js with a fictional mailbox and runs the actual local analysis pipeline. Live account installation, organization policies and protected messages require a separate Outlook test.
