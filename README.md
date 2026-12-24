# FailStation — FWFORGE

![Category](https://img.shields.io/badge/RESEARCH-FAILSTATION-red?style=for-the-badge) ![Python](https://img.shields.io/badge/PYTHON-3.9%2B-green?style=for-the-badge&logo=python&logoColor=white) ![Author](https://img.shields.io/badge/AUTHOR-PEDRO%20ARAIZ%20(ARAIZCORP)-1f2937?style=for-the-badge) [![Stars](https://img.shields.io/github/stars/araizcorp/FailStation-FWFORGE?style=for-the-badge&color=gold)](https://github.com/araizcorp/FailStation-FWFORGE/stargazers)


**Repository:** `FailStation-FWFORGE`

SHA-512 length-extension exploit against firmware/manifest verifiers that sign with
`sha512(key || manifest)` instead of a real HMAC (as in `fw-verify`). It reimplements
SHA-512 in pure Python (constants derived as the integer cube root of the first 80
primes), appends `\n{"post_install":"pwn.sh"}` to the manifest while keeping a valid
signature, repackages the `.fsup` bundle reusing the original firmware signature
(that one is a true HMAC and cannot be forged), and drops it in the watched
`updates/incoming` directory. A file watcher (incron) then executes `post_install` as
root.

```bash
cd /tmp/fw && tar -xf /opt/failstation/firmware/firmware-14.10.fsup
python3 fw_length_extension.py   # brute-forces key length 16/8/24/32/...
# on success: bash -p  ->  euid=0(root)
```

Always forge from the pristine manifest — never extend an already-extended one.
For authorised testing only.

## Evidence

![manifest forgery](evidencias/13-forja-length-extension.png)

![pure-python SHA-512 implementation](evidencias/14-sha512-puro.png)

![root flag after post_install execution](evidencias/15-root-flag.png)

---
Part of [AraizCorp](https://github.com/araizcorp) security research — if the tool worked for you, leave a star on the corresponding repo.

---

> ⭐ **If this tool helped you, please leave a Star on [FailStation-FWFORGE](https://github.com/araizcorp/FailStation-FWFORGE)!**
