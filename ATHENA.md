# Athena Vantage fork

Upstream: anothaDev/luci-theme-vantage, v1.3.0 (b166c485).
Channel: testing; not a stable release.

The upstream package version 1.3.0 is kept. Athena packages use 1.3.0-r1001.
Athena dashboard changes are separate commits and must be rebased, not copied over newer upstream files.
Build locally with the matching ImmortalWrt buildroot; publish only the five Vantage packages (including luci-app-vantage-tailscale),
their Chinese translations and athenawrt-vantage-tiles. Never include system packages.
Sign packages.adb with a dedicated Athena APK P-256 key, never the upstream key or firmware usign key.
No upstream push automatically builds, signs or installs software. Upstream CI is retained disabled.
Migration from AthenaWrt p4 requires a simulated tagged-repository install and dedicated rollback backup;
old hotfix snapshots must not be applied across the package migration boundary.
