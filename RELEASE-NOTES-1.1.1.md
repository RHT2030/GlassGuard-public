# GlassGuard 1.1.1 for Windows x64

## Upgrade

Exit GlassGuard from its tray menu and run the new installer. For continuous monitoring, keep the service selected and use the default all-users installation in Program Files. The portable build supports local monitoring. Existing 1.1.0 downloads remain in the parent installer folder.

After setup, open Settings and check that the service shows Running if selected. Check the active firewall profile, startup preference, mini-graph and historical totals. Re-enable Incognito for a new session if desired. Back up settings before upgrading. The settings backup omits the API key and PIN and does not contain traffic history.

## What changed

- Graph pause freezes the chart while traffic accounting continues. Incognito still pauses history recording.
- Automatic VirusTotal lookups pause during Incognito. A result that arrives after Incognito starts no longer writes an automatic alert. Manual hash lookups are still available.
- Suspicious results, missing verdicts and failed lookups no longer display as clean. Results are tied to the selected file hash.
- A listening socket no longer consumes an app's first connection prompt. Repeated requests can alert again once a prompt has been resolved.
- Failed database batches remain available for retry. Migrating older histories adds the duration column before indexing it. Retention applies to expired records inserted during the cleanup batch.
- The app verifies the registered Windows service process before sending messages. A denied or unconfirmed service action no longer triggers a local firewall action or a local export. A timeout can leave the service outcome unknown. Check the active state before trying again.
- The service refuses untrusted database ownership or linked database paths. Setup waits for the registered service to stop and reports problems instead of forcibly ending processes by name.
- The dashboard and mini-graph accept messages only from their own local pages. Both Clear All buttons require confirmation. Clearing traffic history retains app identities, rules and security alerts.
- Signature checks at startup share a concurrency limit. Hidden dashboards skip app icon lists, and Incognito skips new dashboard icon caching. Service traffic uses bounded messages and smaller pipe buffers.
- The self-contained runtime is .NET 10 LTS. See the [Microsoft support policy](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core) and [WebView2 security guidance](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/security).

## Release checks still needed on an isolated Windows machine

1. Upgrade a test installation with the service running. Verify database migration, startup and service reconnection. Test a service restart and a per-user installation separately.
2. Test rule creation, removal, profile changes and Lockdown on a disposable Windows VM with local console access. Verify the effective Windows firewall rules and connectivity.
3. Test sleep, wake, network changes and PIN expiry. Compare process CPU and private memory for the app, its WebView2 children and the service during matched idle, dashboard and mini-graph sessions.
4. Sign the app, service and installer with the publisher's code signing certificate before public distribution. Recreate checksums after signing.

## Suggested improvements

- Add a battery saver mode that reduces chart and tray refresh frequency while preserving alert handling and usage accounting.
- Give the mini-graph a compact service response containing just the latest rates, top app and graph points. It currently requests a full dashboard snapshot when visible.
- Show when the last service update arrived and clearly identify local fallback. Provide a retry control and a short diagnostic summary without network history or API keys.
