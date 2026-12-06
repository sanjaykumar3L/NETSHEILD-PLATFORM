# NetShield engineering checkpoint

Reviewed 2026-12-06. The installed-app screenshot and reported two-phone observations come from the user's test session. Device model, OS build and the specific binary used for those screenshots were not independently identified. This record changes no app code.

## Product and current state

NetShield provides on-device Wi-Fi observations and an optional Android local VPN for selected outbound peer destinations. The Flutter UI calls Kotlin services. A cloud backend is unnecessary for this test. Intended users need an accurate indication of what the app observed or blocked. A completed connection to a decoy port does not establish malicious intent.

| Component | Evidence and scope | Status |
|---|---|---|
| Canary | Windows completed a TCP connection to the phone's decoy port 8080. The on-device notification and event displayed the matching source and port. | Observed for this configuration |
| Firewall startup | The earlier phone screen showed a disabled toggle and “No directly connected Wi-Fi subnet available.” The newer build uses the Android route gateway predicate. | Earlier failure observed. Corrected build awaiting device result |
| Firewall filtering | The Kotlin service selects on-link prefixes, exempts the router, DNS and this phone, and counts packets read for dropping. The route test supplies gateway presence as input. | Code and helper tests available. Actual peer blocking unverified |
| Dashboard and settings | The supplied screenshots establish selected earlier rendered states. CI ran selected dashboard and network scanner widget tests. | Current firewall settings rendering, consent, failure recovery and actual state transitions unverified |
| Other detectors and ledger | This increment did not validate ARP, DNS, TLS, disconnect detection, network identity, signature provenance or deletion resistance. | No new assurance from the canary or firewall tests |
| Packaging | [Successful build and tests](https://github.com/sanjaykumar3L/NETSHEILD-PLATFORM/actions/runs/44486796209) for source 4fb9e5d3dc2ba6595365d21de57e8507e91fc28a, including Android unit tests and APK signature check. | Test-signed APK built. Production signing, upgrades and Play release unverified |

Use the tested APK previously delivered as NetShield-route-tested.apk, SHA-256 `b86c165baf1ddfbe241c12017b2a9ff14e25d3f6aa577164b36af0e6a4a072d5`. A later documentation commit does not imply a new binary. Different test signing keys can prevent an in-place upgrade. Preserve or export evidence before any uninstall. Do not assume uninstall is necessary.

## Relevant references

Reviewed 2026-12-06. Android Developers' [VPN guide](https://developer.android.com/develop/connectivity/vpn) is primary platform documentation on user consent, the local interface and one active VPN per user/profile. The [NetGuard maintainer's documentation](https://github.com/M66B/NetGuard) describes an existing no-root firewall. It establishes a useful product comparison. Its behavior and test coverage cannot establish NetShield's capabilities. No change to the product architecture follows from either reference.

## FW-DEVICE-01 • Verify outbound peer blocking

Use two owned Android phones connected as clients to the same independently hosted Wi-Fi. Keep the peer canary listening and note current addresses and counters. The laptop providing the hotspot is an excluded gateway. Use the protected phone as the connection origin.

1. With the firewall off, connect from the protected phone to the peer's decoy port. Confirm the peer logs the attempt and note the count. If baseline reachability fails, record the network setup and stop interpreting drop counts.
2. Enable “Block nearby Wi-Fi devices” on the protected phone and approve the Android VPN request if shown. Record the exact status. An existing VPN may be displaced. If activation fails, record device OS, app build, whether this phone is a hotspot client, and the complete status. Avoid collecting general browsing data.
3. With the firewall active, repeat the same connection. Look for an increase in the protected phone's drop counter with the peer destination and no matching new event on the peer. A browser error alone is inconclusive because the decoy closes successful connections too.
4. Confirm ordinary Internet access remains usable. Turn the firewall off and repeat the peer connection. A new peer event verifies recovery. Record timestamps, conditions and observations. This establishes only the tested direction, IP family, builds and network.

The first unresolved action is to observe activation of the route-tested build on the protected physical phone. The previous address pair was .87 for the protected phone and .80 for the peer. Use their current Wi-Fi addresses. Physical phone control is unavailable to the agent in this session. This package needs Android platform analysis and device QA. It does not require a redesign or a new backend.

## Follow-up and rollback

If startup still fails, inspect the Wi-Fi link and route selection on that OS and distinguish a missing route from an obsolete status string. The startup code can preserve old detail text when changing state to Starting. Check repeated start requests against the running tunnel. On a reproducible defect, add a test for the actual platform-object or state transition, correct that path, and rerun targeted and integration tests. If blocking fails despite activation, inspect the selected routes and peer reachability before making a broader filtering claim. A normal return to service after switching off, interruption and VPN revocation are separate checks. Avoid deploying or publishing this test artifact as a production firewall.

The private feature branch keeps the existing main branch unchanged. Documentation-only changes can be reverted separately. Preserve earlier signed test artifacts. Do not ask a user to discard app data as a rollback.
