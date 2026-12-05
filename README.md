# tizenbrew-ntkprobe

Root-exploit research for a 2018 Samsung QN55Q6FNA (Tizen 4.0, Kant-M2 SoC), done through the TizenBrew homebrew app loader. Stopped 2026-12-02: the TV is retired.

## Status: stopped, not abandoned by choice

The work didn't fail outright — it pushed the TV into a degraded state during an unrelated service-menu session, and the TV has since failed completely. There's no fix in progress and none planned.

## What this got done

127 commits (`service-v2` through `v87h` here; the change log carries it on to `v102h`) built up a probe chain over TizenBrew's Node.js v4 runtime:
- Confirmed the `/dev/ntksys` physmap as the primary root vector for this SoC (califio/MADBugs research), with the rest of the chain (D-Bus `factory-service`, `kfactoryd`, `libfactory-interface.so`, SMACK label checks, `/dev/kfactory` r/w) explored but not landed.
- Built the push/tag/CDN workflow (`gh api` + jsDelivr tag pinning) used to get each probe version onto the TV without a rebuild.
- Documented real device behavior: Node v4 API gaps (`Buffer.allocUnsafe`), the WebSocket remote-control API and its ~2.5s key-spacing requirement, and that the engineer service menu (`MUTE 1 8 2 POWER`) needs real IR input — the WebSocket path can't reach it.

Full detail: `~/repos/arc-system/docs/samsung-tv.md` on ArcPro/ArcBook.

## Why it stopped

Entering the real engineer service menu on 2026-11-25 to set Type/Front Color (per the service manual) left the TV's Local Set field as `LS: NONE` with no UI path in this firmware to set it — not in the SVC menu, MRT Option, or Hospitality clone. A firmware re-flash (same version, forced) didn't restore it. Result: HDMI inputs still work, but Tizen smart features and internal apps do not, and the internal speaker uses the wrong EQ profile. The one remaining DIY option (ColorControl by Maassoft) wasn't tried; the real fix is a Samsung service center factory-init tool.

The TV failed completely on 2026-12-02 and was replaced with an ONN streaming device, which is Android TV, not Tizen — none of this repo applies to it.

## If anyone picks this back up

Don't, on this TV: it's bricked. For a *different* Tizen set, start from the `/dev/ntksys` physmap finding above and `docs/samsung-tv.md`'s "Key findings to date" section, not from scratch.
