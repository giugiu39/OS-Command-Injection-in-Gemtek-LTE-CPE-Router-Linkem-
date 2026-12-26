---
title: OS Command Injection in Gemtek LTE CPE Router (Linkem) — Access Restriction Feature
severity: High
cwe: CWE-78 (Improper Neutralization of Special Elements used in an OS Command — 'OS Command Injection')
cvss_version: 3.1
cvss_score: 7.2
cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"
affected_vendor: Gemtek Technology Co., Ltd. (OEM manufacturer)
affected_distributor: Linkem S.p.A. (Italy)
affected_product: Linkem LTE CPE (fixed-wireless 4G modem-router)
affected_component: Web management interface — Access Restriction feature
patched_versions: None known
published: 2026-12-26
---

# OS Command Injection in Gemtek LTE CPE Router (Linkem) — Access Restriction Feature

## Summary

The web management interface of the Linkem LTE Customer Premises Equipment
(CPE), a fixed-wireless 4G modem-router manufactured by Gemtek Technology
Co., Ltd. and distributed by the Italian ISP Linkem S.p.A., contains an
authenticated OS command injection vulnerability in the "Access Restriction"
(parental control / content-filtering) feature.

A value submitted through the `acc_res_rule_N` parameter of the
`do_network_access_restriction` handler at `POST /cgi-bin/sysconf.cgi` is
stored without sanitization, later embedded verbatim into an `iptables`
command string by a shell script, and ultimately executed with `eval` as
`root` by the device's firewall script. An authenticated administrator (or
an attacker who has obtained administrative access, for example via the
device's default credentials) can execute arbitrary OS commands with full
root privileges on the router by submitting a crafted "HTTP Keyword" rule
through the standard web UI.

The vulnerability was identified and verified during an academic IoT
Security research project at the University of Calabria (UNICAL),
Department of Computer Engineering, Modeling, Electronics and Systems
Engineering (DIMES), as part of the Master's degree program in
Telecommunication Engineering, A.Y. 2025/2026.

## Affected Product

| Attribute | Value |
|---|---|
| Vendor (OEM) | Gemtek Technology Co., Ltd. |
| Distributor / ISP | Linkem S.p.A. (Italy) |
| Product | Linkem LTE CPE (fixed-wireless 4G modem-router) |
| CPU / Architecture | MIPS32 Release 2, little-endian (mipsel) |
| SoC | CNS3411 |
| C library | uClibc |
| Userland | BusyBox |
| Web server | lighttpd/1.4.35 |
| Firmware build date | 2019-05-15 (no firmware version string is exposed by the device or web UI) |
| Affected component | Web management interface — Access Restriction (parental control / content filtering) |
| Vulnerable endpoint | `POST /cgi-bin/sysconf.cgi` |
| Vulnerable server-side handler | `do_network_access_restriction` |
| Injectable parameter | `acc_res_rule_N` (specifically the keyword/URL sub-field of the semicolon-delimited rule record: `Name;Enable;...;Key`) |

No firmware version numbering scheme is exposed to the end user; the device
is identified by its build date and the component listed above. The product
appears to be end-of-life and is not believed to be receiving further
firmware updates from the vendor or distributor.

## Vulnerability Details

The "Access Restriction" feature allows an administrator to define
content-filtering rules (e.g. block access based on a URL or an "HTTP
Keyword") through the device's web management interface. Internally, the
value entered by the administrator passes through three cooperating
components of the firmware before being executed, none of which perform
input sanitization:

1. The CGI handler `do_network_access_restriction`, invoked via
   `POST /cgi-bin/sysconf.cgi`, reads the submitted rule fields using
   `get_cgi()` and persists them unmodified into the device's configuration
   store via `CMSSetValue()`. No character filtering, allow-listing, or
   escaping is applied to the keyword/URL sub-field before it is written to
   configuration.
2. The shell script `access_restriction.sh` later reads this configuration
   value and interpolates it, unescaped, into an `iptables` command string,
   which it writes back into the configuration store as a second value
   (`acc_res_cmd_N`).
3. The firewall initialization scripts `firewall.sh` / `firewall_v4.sh`
   execute this stored command string directly with `eval "$ACC_RES_CMD"`
   as part of applying firewall rules — a step that runs as `root`, both at
   the moment the rule is saved and again on every subsequent device boot.

Because step 2 constructs a shell command by string interpolation and step 3
evaluates the result with `eval`, any shell metacharacter surviving from the
original web form input is executed as a command. The one practical
restriction is that the semicolon (`;`) cannot be used as part of the
injected payload, because it is the field delimiter of the internal rule
format and is consumed by the parser in step 1 before the value reaches the
vulnerable `eval`. Command substitution (`$(...)` or backticks) is not
affected by this delimiter and is fully usable as an injection vector.

### Exploit Chain

```
 ┌────────────┐   HTTP POST /cgi-bin/sysconf.cgi
 │   USER     │   acc_res_rule_0 = "poc;1;;;;every;24hours;;;x$(id>/mnt/jffs2/PWNED)"
 │ (admin UI) │──────────────────────────────────────────────────────────────────┐
 └────────────┘                                                                  │
                                                                                  ▼
                                                                  ┌───────────────────────────┐
                                                                  │   sysconf.cgi             │
                                                                  │ do_network_access_        │
                                                                  │   restriction()           │
                                                                  │                            │
                                                                  │  get_cgi(acc_res_rule_0)  │
                                                                  │  → CMSSetValue()           │
                                                                  │  (NO sanitization)         │
                                                                  └─────────────┬─────────────┘
                                                                                │ writes
                                                                                ▼
                                                                  ┌───────────────────────────┐
                                                                  │   CONFIG STORE            │
                                                                  │ acc_res_rule_0 =           │
                                                                  │ "poc;1;;;;every;24hours;   │
                                                                  │  ;;;x$(id>/mnt/jffs2/      │
                                                                  │  PWNED)"                   │
                                                                  └─────────────┬─────────────┘
                                                                                │ read by
                                                                                ▼
                                                                  ┌───────────────────────────┐
                                                                  │ access_restriction.sh     │
                                                                  │                            │
                                                                  │ builds iptables command   │
                                                                  │ by string interpolation,  │
                                                                  │ embedding the keyword     │
                                                                  │ field verbatim            │
                                                                  │ (NO sanitization)         │
                                                                  └─────────────┬─────────────┘
                                                                                │ writes
                                                                                ▼
                                                                  ┌───────────────────────────┐
                                                                  │   CONFIG STORE            │
                                                                  │ acc_res_cmd_0 =            │
                                                                  │ 'iptables ... --string     │
                                                                  │  "...x$(id>/mnt/jffs2/     │
                                                                  │  PWNED)..." -j DROP'       │
                                                                  └─────────────┬─────────────┘
                                                                                │ read by
                                                                                ▼
                                                                  ┌───────────────────────────┐
                                                                  │ firewall.sh /             │
                                                                  │ firewall_v4.sh            │
                                                                  │                            │
                                                                  │ eval "$ACC_RES_CMD"       │
                                                                  │ ── runs as ROOT ──         │
                                                                  │ (on rule save AND on      │
                                                                  │  every boot)              │
                                                                  └─────────────┬─────────────┘
                                                                                │
                                                                                ▼
                                                                  ┌───────────────────────────┐
                                                                  │  ARBITRARY COMMAND         │
                                                                  │  EXECUTION AS ROOT         │
                                                                  └───────────────────────────┘
```

**Link 1 — Unsanitized storage.** `sysconf.cgi` accepts the rule value from
the web form and stores it verbatim via `CMSSetValue()`, with no character
filtering between `get_cgi()` and the configuration write.

**Link 2 — Unsafe command construction.** `access_restriction.sh` reads the
stored rule and builds an `iptables ... --string "..." -j DROP` command by
direct string interpolation, re-storing the result as `acc_res_cmd_N`.

**Link 3 — Execution via `eval` as root.** `firewall.sh` / `firewall_v4.sh`
executes the stored command string with `eval`, running as `root`, both
immediately when the rule is applied and again on every device reboot
(since firewall rules are re-applied from the persisted configuration at
boot time).

## Proof of Concept

The following PoC payload was used to confirm arbitrary command execution.
It writes the output of the `id` command to a file on the device's JFFS2
(writable) partition, demonstrating code execution as `root`:

```
x$(id>/mnt/jffs2/PWNED_F2)
```

Additional PoC payloads that were validated: `x$(ping -c1 <attacker-controlled
host inside the LAN>)` to confirm network-level command execution, and
`x$(touch /mnt/jffs2/PWNED_F2)` as a minimal filesystem-write confirmation.

The semicolon character cannot be used within the payload, as it is
consumed as the internal field delimiter of the rule record format before
the value reaches the vulnerable `eval`; command substitution via `$(...)`
or backticks is unaffected by this restriction.

### Steps to Reproduce (physical device)

1. Boot the device normally (option "Boot system code via Flash" at the
   pre-U-Boot menu).
2. In the web management UI, navigate to **Firewall → Access Restriction**
   and create a new rule.
3. Set the "Blocked Reason" to **HTTP Keyword** and enter the following
   value in the keyword field:
   ```
   x$(id>/mnt/jffs2/PWNED_F2)
   ```
4. Click **Apply**. The rule is accepted and saved by the web UI with no
   validation error, and the firewall rule is applied immediately.
5. To retrieve the result: power-cycle the device, enter the pre-boot menu,
   select the U-Boot CLI option, and run:
   ```
   setenv factory 2
   saveenv
   ```
6. Power-cycle again to boot into factory mode, which exposes an
   unauthenticated root shell over Telnet on the fixed factory-mode address
   `192.168.15.1`:
   ```
   telnet 192.168.15.1
   ```
7. From the resulting root shell, confirm execution:
   ```
   cat /mnt/jffs2/PWNED_F2
   # uid=0(root) gid=0(root)
   ```

### Verification Levels

The vulnerability was confirmed through three independent methods:

1. **Static analysis (Ghidra).** Disassembly of the MIPS32 `sysconf.cgi`
   binary confirmed the absence of any sanitization or validation between
   `get_cgi()` and `CMSSetValue()` for the affected parameter.
2. **Dynamic emulation (FirmAE).** The payload was executed successfully
   against the firmware running in an emulated environment.
3. **Physical device (2026-12-16).** The payload was injected via the
   production web UI in normal boot mode and verified via a factory-mode
   Telnet root shell, as described above.

## Impact

Successful exploitation grants arbitrary command execution as `root` on the
device, resulting in:

- Full read/write access to the device filesystem.
- Ability to install a persistent backdoor on the writable JFFS2 partition,
  surviving reboots.
- Interception or manipulation of the subscriber's network traffic, as the
  device sits in-line as the customer's sole internet gateway.
- Denial of service through intentional corruption of device configuration
  or firmware ("bricking").

Several factors present on observed deployments amplify the practical risk
of this vulnerability, although they are not strictly required for
exploitation given sufficient administrative access:

- Devices are commonly deployed with default administrative credentials.
- The web management interface is served over plaintext HTTP, with no HTTPS
  option.
- No CSRF protection is implemented on the web UI, which may allow the
  injection to be triggered via a malicious page visited by an
  already-authenticated administrator, without the administrator directly
  entering the payload.
- The device's system clock is not synchronized via NTP, which can hinder
  forensic timeline reconstruction after compromise.

## CVSS Score Justification

**CVSS 3.1 Vector:** `AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` — **Base Score: 7.2 (High)**

| Metric | Value | Justification |
|---|---|---|
| Attack Vector (AV) | Network (N) | The vulnerable endpoint is reached over HTTP through the device's management network interface. |
| Attack Complexity (AC) | Low (L) | No special conditions beyond submitting a crafted value through a standard web form field; the exploit chain executes deterministically. |
| Privileges Required (PR) | High (H) | Exploitation requires authenticated administrative access to the web management interface. |
| User Interaction (UI) | None (N) | The administrator who submits the payload is the attacker (or is acting under CSRF, given the interface's lack of CSRF protection); no separate victim interaction is needed to trigger the `eval`. |
| Scope (S) | Unchanged (U) | The vulnerable component (the web/CGI management plane) and the impacted component (the device's OS, executing as root) are governed by the same security authority. |
| Confidentiality (C) | High (H) | Root command execution grants unrestricted read access to all device data and in-line network traffic. |
| Integrity (I) | High (H) | Root command execution grants unrestricted modification of device configuration, firmware, and traffic. |
| Availability (A) | High (H) | Root command execution allows the device to be rendered inoperable. |

The requirement for `PR:H` (administrative authentication) is the primary
factor keeping the score out of the Critical band; this is partially
offset in practice by the common use of default credentials and the
absence of CSRF protection, which can allow exploitation that does not
require the attacker to independently obtain credentials.

## Mitigation

No vendor patch is known to exist for this issue, and the product line
appears to be end-of-life. In the absence of a firmware update, affected
users and operators are advised to:

- Restrict network access to the device's web management interface to
  trusted hosts only (e.g. via local firewall/ACL on the home network),
  and disable remote management if enabled.
- Change the device's administrative credentials from their factory
  defaults immediately after deployment.
- Where supported, segment the device from other hosts on the local
  network to limit the impact of a compromise.
- Monitor for unexpected changes to Access Restriction / firewall rules in
  the device configuration as a potential indicator of exploitation
  attempts.

## Disclosure Timeline

| Date | Event |
|---|---|
| 2026-12 | Vulnerability discovered during an academic IoT Security research project. |
| 2026-12-16 | Finding confirmed on a physical production device. |
| 2026-12-26 | Advisory published. |
| 2026-12-26 | CVE ID requested from MITRE CNA-LR. |

No vendor security contact or published disclosure channel (`security.txt`,
dedicated advisory program, or CERT coordination point) was identified for
Gemtek Technology Co., Ltd. or Linkem S.p.A. at the time of publication.
This advisory is published under a coordinated-disclosure-minded approach
given the apparent end-of-life status of the affected product and the
absence of an identified vendor intake channel.

## Credit

Discovered by Gianluca Perrotta, during the IoT Security course of the
Master's degree program in Telecommunication Engineering, University of
Calabria (UNICAL), Academic Year 2025/2026.

## References

- CWE-78: Improper Neutralization of Special Elements used in an OS Command
  ('OS Command Injection') — https://cwe.mitre.org/data/definitions/78.html
- FIRST CVSS 3.1 Specification Document —
  https://www.first.org/cvss/v3.1/specification-document
- FirmAE: Towards Large-Scale Emulation of IoT Firmware for Dynamic Analysis
  (project tooling used for dynamic verification)
- Ghidra — Software Reverse Engineering Framework (NSA) — https://ghidra-sre.org/
- Binwalk — Firmware Analysis Tool — https://github.com/ReFirmLabs/binwalk
