## 0.2.4
- Restrict Service Worker caching to an explicit static asset allowlist; refuse no-store, no-cache, private, and Vary: * responses.
- Strengthen the PWA meta CSP and set Referrer-Policy to no-referrer.
- Narrow Safari tracker blocking resource types and remove Google Tag Manager from the default list to reduce site breakage.
- Add security regression tests for cache policy, CSP, and conservative tracker rules.

# Changelog

## 0.2.3
- Externalized application JavaScript and CSS and applied a self-only Content Security Policy.
- Updated the offline cache to include every local runtime asset.
- Improved privacy indicator wording and removed the misleading device security score.
- Added an IP lookup fallback and explicit disclosure that the selected third-party resolver receives the connection IP.
- Hardened URL parsing, custom domain validation, storage limits and regression coverage.
- Added a native SwiftUI host app and Safari Content Blocker extension scaffold.
- Added GitHub Actions checks for JavaScript, regression cases, property lists, XcodeGen generation, iOS Simulator compilation and embedded extension resources.
- Kept DNS Settings code and entitlement examples outside the free native app target pending Apple entitlement review.

## Limitations
The PWA does not block Safari or other app traffic. The iOS Simulator build is unsigned and does not prove real-device installation, entitlement approval, or runtime blocking. The current Safari blocker rules are a small tracker-rule prototype, not a complete malicious-site database.
