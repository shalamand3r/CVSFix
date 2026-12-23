# CVSFix 💊
### Bypass jailbreak detection in CVS! (why the fuck do they have jailbreak detection in the first place it's a fucking pharmacy app)

---

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="CVSFixIconDark.png">
    <img src="CVSFixIconLight.png" width="280" alt="CVSFix icon" style="border-radius: 18px;">
  </picture>
</p>

---

## Compatibility

Supports **rootless jailbreaks** on iOS 16.0 and later (CVS requires iOS 16.0+). Tested on **iOS 17.0 with Dopamine**.

Download from **[Releases](https://github.com/shalamand3r/CVSFix/releases)** or **[Add my Sileo Repo](https://shalamand3r.github.io)**

---

## How it works

Hooks jailbreak path, URL scheme, `dyld` image, and `SIGTRAP` checks in `CVSOnlineiPhone` (`com.cvs.cvspharmacy`) so the app opens normally on rootless jailbreaks.

### Notes

- Targets `com.cvs.cvspharmacy`.
- Hooks `__opendir2` and `__kill` instead of `opendir` and `kill` because ElleKit 1.2 falls back to its recursive exception handler on those 2-instruction wrappers on iOS 17 (`SIGILL` after ~4-5s).

---

## Build

```sh
./build.sh
```

Produces `CVSFix.dylib` (ad-hoc signed with `ldid`). Copy `CVSFix.dylib` and `CVSFix.plist` to `/var/jb/Library/MobileSubstrate/DynamicLibraries/`.

---

<p align="center">
  <a href="https://github.com/shalamand3r/CVSFix/releases"><img src="https://img.shields.io/github/downloads/shalamand3r/CVSFix/total?style=plastic&logo=github&label=Downloads&color=fb4174"></a>
  <a href="https://ko-fi.com/shalamand3r"><img src="https://img.shields.io/badge/Support%20me-ff5e5b?style=plastic&logo=kofi&labelColor=555" alt="Support me on Ko-fi"></a>
</p>
