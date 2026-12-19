# Changelog

## 0.2.2
- Externalized application JavaScript and CSS.
- Enforced a self-only script and stylesheet Content Security Policy.
- Cached the stylesheet and all required scripts for offline launch.
- Improved privacy status labels so informational signals are not presented as a device security score.
- Added IP lookup fallback and disclosure of third-party resolver requests.
- Hardened URL parsing, custom domain validation, and local data limits.
- Added a native SwiftUI iOS host app and Safari Content Blocker extension scaffold.
- Added opt-in DNS Settings integration using Cloudflare's malware-only resolver; requires the user to install and enable the DNS configuration.
- Added GitHub Actions regression checks and unsigned iOS Simulator build.

## Limitations
The PWA itself does not block Safari or other app traffic. Simulator builds are unsigned and do not prove real-device installation, entitlement approval, or runtime network behavior.
