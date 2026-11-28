# IoT Security Handbook

A practical, pre-launch product security and hardening guide for IoT product teams, embedded engineers, QA, and authorised assessors building connected devices.

![License: CC BY 4.0](https://img.shields.io/badge/License-CC%20BY%204.0-lightgrey.svg?style=flat-square)
![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg?style=flat-square)

> **Scope and ethics**
> Assess and test only hardware, firmware, cloud endpoints, and mobile applications that your organisation builds, owns, or holds explicit written authorisation to evaluate. Define scope, test windows, and rollback plans in writing before connecting test gear to production infrastructure. If you discover a flaw in a third-party component or upstream SDK, follow coordinated vulnerability disclosure practices. Under India's Information Technology Act, 2000, unauthorised access, data extraction, or disruption of computer systems and networks carries civil and criminal liability—always operate within documented authorisation.

---

## Table of Contents

- [1. The IoT Attack Surface Explained for Builders](#1-the-iot-attack-surface-explained-for-builders)
- [2. Setting Up an Assessment Lab on Linux or Parrot OS](#2-setting-up-an-assessment-lab-on-linux-or-parrot-os)
- [3. Pre-Launch Security Assessment Areas](#3-pre-launch-security-assessment-areas)
  - [3.1 Debug Interfaces Locked or Disabled in Production](#31-debug-interfaces-locked-or-disabled-in-production)
  - [3.2 Secure Boot and Signed Firmware](#32-secure-boot-and-signed-firmware)
  - [3.3 No Hard-Coded Credentials or Keys in Firmware Images](#33-no-hard-coded-credentials-or-keys-in-firmware-images)
  - [3.4 Unique Per-Device Credentials](#34-unique-per-device-credentials)
  - [3.5 Encrypted Storage of Secrets](#35-encrypted-storage-of-secrets)
  - [3.6 Minimal Network Services and No Telnet](#36-minimal-network-services-and-no-telnet)
  - [3.7 TLS Everywhere with Certificate Validation](#37-tls-everywhere-with-certificate-validation)
  - [3.8 MQTT Broker Authentication and Topic ACLs](#38-mqtt-broker-authentication-and-topic-acls)
  - [3.9 BLE Pairing and Characteristic Permissions](#39-ble-pairing-and-characteristic-permissions)
  - [3.10 Secure OTA Updates with Rollback Protection](#310-secure-ota-updates-with-rollback-protection)
  - [3.11 Web Admin Hardening](#311-web-admin-hardening)
  - [3.12 Cloud API Authorisation and Rate Limits](#312-cloud-api-authorisation-and-rate-limits)
  - [3.13 Companion App Security](#313-companion-app-security)
  - [3.14 Logging and Privacy](#314-logging-and-privacy)
  - [3.15 Vulnerability Disclosure Policy and Update Support Period](#315-vulnerability-disclosure-policy-and-update-support-period)
- [4. Pre-Launch Security Checklist](#4-pre-launch-security-checklist)
- [5. Mapping to OWASP IoT Top 10 and ETSI EN 303 645](#5-mapping-to-owasp-iot-top-10-and-etsi-en-303-645)
- [6. Findings Report Template](#6-findings-report-template)
- [7. Free Tools by the Author](#7-free-tools-by-the-author)
- [8. Further Reading](#8-further-reading)
- [9. Contributing and License](#9-contributing-and-license)

---

## 1. The IoT Attack Surface Explained for Builders

Every connected product spans multiple engineering layers. Securing only the cloud backend leaves physical hardware, local radios, and update pipelines exposed.

| Attack Surface | What Exists Here | Typical Weaknesses | Primary Preventive Control |
| :--- | :--- | :--- | :--- |
| **Hardware Debug Ports** | UART, JTAG, SWD pads, exposed flash chips, test points | Unauthenticated root shells on serial consoles; full memory read/write via debug probes | Blow eFuses / disable debug interfaces in production silicon; require authenticated debug |
| **Firmware** | Bootloader, RTOS or embedded Linux image, configuration partitions | Hard-coded API keys, private certificates, unencrypted filesystems, unsigned updates | Cryptographic signature verification at boot, encrypted flash storage, secret scanning in CI |
| **Network Services** | Local HTTP/HTTPS admin UI, mDNS/UPnP, SSH, diagnostic daemons | Legacy Telnet enabled, default admin passwords, unauthenticated local APIs | Disable unused ports and services; enforce TLS and strong per-device authentication |
| **Radios** | Wi-Fi, BLE, Zigbee, LoRaWAN, Sub-GHz proprietary protocols | Just Works BLE pairing on sensitive characteristics, unencrypted local broadcasts | Enforce authenticated pairing (LE Secure Connections), link-layer encryption, strict GATT ACLs |
| **Cloud APIs** | REST/GraphQL endpoints, MQTT brokers, device provisioning services | Broken object-level authorisation (IDOR), wildcard MQTT subscriptions, missing rate limits | Per-device X.509 certificates, strict topic ACLs, tenant-scoped authorisation checks |
| **Companion App** | Android/iOS mobile apps, local SDKs, web dashboards | Embedded cloud keys in app binaries, cleartext local caching, disabled TLS pinning/checks | Store session tokens in OS Keystore/Keychain, enforce strict TLS validation, backend authz |

---

## 2. Setting Up an Assessment Lab on Linux or Parrot OS

An internal hardware and firmware verification bench lets QA and security engineers catch regressions before hardware goes to manufacturing.

### Bench Equipment Categories

* **USB-to-UART Serial Adapter (3.3V / 1.8V selectable):** Connects to device TX/RX pins to inspect boot logs and verify that production builds disable interactive console shells.
* **Logic Analyser:** Captures multi-channel digital signals (SPI, I2C, UART) to verify bus traffic and confirm sensitive data is not crossing internal buses in cleartext.
* **SPI Flash Programmer and SOIC Test Clips:** Reads external NOR/NAND flash memory directly to verify flash encryption and confirm that production images match signed release artifacts.
* **Digital Multimeter:** Identifies ground, VCC rail voltages, and continuity on board test points safely before attaching active probes.
* **Reference Development Boards (e.g., ESP32, Raspberry Pi):** Provides known-good targets for validating test harnesses, network isolation gateways, and protocol test suites.
* **Bluetooth Adapter (supporting BLE 5.x) and Software-Defined Radio (SDR):** Inspects local wireless advertisements, GATT service permissions, and sub-GHz transmissions inside a shielded test setup.

### Open-Source Assessment Software

| Tool | Purpose in Pre-Launch Verification |
| :--- | :--- |
| `binwalk` | Inspects firmware binaries for embedded filesystems, compression headers, and unexpected artifacts |
| `Ghidra` | Disassembles and decompiles compiled firmware binaries to audit custom parsers and crypto usage |
| `Wireshark` | Captures and inspects Ethernet, Wi-Fi, and BLE packet traces to verify encryption and protocol hygiene |
| `nmap` | Scans the device's local network interface to confirm only intended ports and services are listening |
| `mosquitto-clients` | Tests MQTT broker authentication, TLS enforcement, and topic publish/subscribe access controls |
| `bluetoothctl` / `gattool` | Enumerates BLE advertisements, pairing requirements, and GATT characteristic read/write permissions |
| `flashrom` | Interfaces with SPI programmers to read and verify external flash contents against golden images |
| `minicom` or `screen` | Connects to serial interfaces to monitor boot output and verify console lockout |
| `Burp Suite` or `mitmproxy` | Inspects HTTP/HTTPS traffic between companion apps, local web UIs, and cloud APIs |

### Installing Core Packages

On Debian-based distributions such as Parrot OS or Ubuntu, install standard command-line utilities through your distribution package manager:

~~~bash
sudo apt update
sudo apt install -y binwalk wireshark nmap mosquitto-clients bluez flashrom minicom screen
~~~

Install Ghidra and your preferred HTTP intercepting proxy from their official release channels into an isolated analyst workstation profile.

---

## 3. Pre-Launch Security Assessment Areas

### 3.1 Debug Interfaces Locked or Disabled in Production

* **What to check:** UART serial headers, JTAG/SWD debug pads, and bootloader console interrupts on production-representative PCBs.
* **How to verify:** Connect a voltage-matched USB-UART adapter to serial test points during power-on; attempt to interrupt the bootloader or access a login prompt, and verify whether a JTAG/SWD probe can halt the CPU or read memory.
* **What good looks like:** Boot logs are silenced or minimal in release builds, console input is ignored, bootloader interactive prompts are compiled out, and JTAG/SWD fuses are permanently blown or cryptographically locked.
* **Red flags:** Unauthenticated root shell on UART, U-Boot countdown prompt accepting keystrokes, or readable internal flash via SWD.
* **The fix:** Disable debug interfaces via hardware eFuses (such as ESP32 `DIS_DOWNLOAD_MODE` / JTAG disable or STM32 RDP Level 2), disable console login in init scripts, and remove verbose `printk` output in release builds.

### 3.2 Secure Boot and Signed Firmware

* **What to check:** Cryptographic signature verification from immutable ROM bootloader through application firmware.
* **How to verify:** Inspect fuse/option-byte configuration on a sample production unit and attempt to flash a locally modified or unsigned firmware image to verify rejection before execution.
* **What good looks like:** Hardware root of trust verifies a strong asymmetric signature (e.g., ECDSA P-256 or RSA-3072) on every stage of boot; tampered images fail verification and refuse to boot.
* **Red flags:** Secure boot disabled in factory provisioning scripts, development signing keys used in release builds, or checksum-only (CRC32/SHA-256 without signature) image checks.
* **The fix:** Enable hardware-backed Secure Boot during factory provisioning, keep private signing keys inside an HSM or KMS, and burn the public key hash into one-time programmable memory.

### 3.3 No Hard-Coded Credentials or Keys in Firmware Images

* **What to check:** Bootloaders, root filesystems, configuration blobs, and compiled binaries for static passwords, API keys, private TLS keys, or symmetric secrets.
* **How to verify:** Unpack the release firmware binary and scan extracted filesystems and strings for high-entropy blocks, PEM headers, and credential patterns.
* **What good looks like:** Zero private keys, static passwords, or shared cloud tokens exist inside the shared release firmware image; all secrets are injected per unit during factory provisioning.
* **Red flags:** Shared `privkey.pem`, hardcoded MQTT passwords, AWS/cloud access keys, or default backdoor accounts compiled into binaries.
* **The fix:** Remove all static secrets from source repositories and build artifacts, inject unique secrets into a secure element or encrypted NVS partition during manufacturing, and run automated secret scanning in CI.

### 3.4 Unique Per-Device Credentials

* **What to check:** Device identities, local admin passwords, Wi-Fi soft-AP passphrases, and cloud authentication credentials across multiple units.
* **How to verify:** Compare provisioning records and device certificates across at least two production units to confirm every device holds distinct cryptographic credentials.
* **What good looks like:** Each unit has a unique device certificate or unique randomly generated password printed on its physical label/QR code and stored securely on-device.
* **Red flags:** Identical default passwords (`admin`/`admin`), shared client certificates across a product batch, or credentials derived predictably from MAC addresses or serial numbers.
* **The fix:** Generate cryptographically random per-device secrets or issue individual X.509 device certificates via an automated factory provisioning service.

### 3.5 Encrypted Storage of Secrets

* **What to check:** On-device storage of Wi-Fi credentials, cloud tokens, private keys, and sensitive user data in flash or EEPROM.
* **How to verify:** Read the external flash partition or inspect partition dumps to confirm that credential partitions do not contain plaintext strings or raw private keys.
* **What good looks like:** Private keys reside inside a hardware Secure Element / TPM / TrustZone keystore and never leave in plaintext; flash partitions holding Wi-Fi keys or tokens use hardware-accelerated flash encryption with unique per-device keys.
* **Red flags:** Plaintext `wpa_supplicant.conf`, unencrypted NVS partitions containing refresh tokens, or a single shared AES key hardcoded in firmware to encrypt flash.
* **The fix:** Store private keys in a dedicated Secure Element (e.g., ATECC608 / SE050) or hardware keystore, and enable SoC flash encryption with per-device keys generated on-chip at first boot.

### 3.6 Minimal Network Services and No Telnet

* **What to check:** All listening TCP and UDP ports on Wi-Fi, Ethernet, and USB network interfaces.
* **How to verify:** Run a full TCP and UDP port scan against the device IP on an isolated lab subnet and review the running process list on a debug build.
* **What good looks like:** Only essential, documented services are reachable; legacy cleartext protocols (Telnet, FTP, unauthenticated HTTP) and factory test daemons are completely absent.
* **Red flags:** Open Telnet (port 23), unauthenticated debug ports, UPnP port-forwarding enabled by default, or development RPC daemons left running.
* **The fix:** Strip unnecessary network daemons from the build configuration, bind internal IPC services strictly to `127.0.0.1`, and enforce host firewall rules blocking unsolicited inbound connections.

### 3.7 TLS Everywhere with Certificate Validation

* **What to check:** All outbound connections from the device to cloud APIs, telemetry endpoints, NTP/time services, and OTA servers.
* **How to verify:** Capture device traffic on the lab gateway and test connection behaviour when presented with an untrusted, expired, or hostname-mismatched certificate.
* **What good looks like:** All external communication uses TLS 1.2 or TLS 1.3 with strong cipher suites, and the device strictly verifies certificate chains, expiration dates, and subject hostnames against a curated root CA bundle.
* **Red flags:** Plain HTTP telemetry, disabled certificate verification (`VERIFY_NONE` / `insecureSkipVerify`), acceptance of self-signed certificates in production, or outdated TLS 1.0/1.1 support.
* **The fix:** Enforce TLS 1.2+ across all network clients, bundle only required Root CAs, keep device system time synchronised via authenticated NTP/TLS so certificate expiry checks work reliably, and fail closed on any validation error.

### 3.8 MQTT Broker Authentication and Topic ACLs

* **What to check:** Broker connection authentication, transport encryption, and per-device topic publish/subscribe permissions.
* **How to verify:** Using test device credentials on a staging broker, attempt to connect without credentials, subscribe to wildcard topics (`#` or `+/+`), and publish to another device's command topic.
* **What good looks like:** Mutual TLS (mTLS) or strong per-device credentials are mandatory; each client can publish only to its own `devices/{device_id}/telemetry` topic and subscribe only to its own `devices/{device_id}/commands` topic.
* **Red flags:** Anonymous connections allowed, shared broker username/password across all devices, or unrestricted wildcard subscriptions allowing one device to read fleet traffic.
* **The fix:** Configure broker Access Control Lists (ACLs) bound to the authenticated client certificate Common Name (CN) or username, disable anonymous access, and require TLS on port 8883.

### 3.9 BLE Pairing and Characteristic Permissions

* **What to check:** Bluetooth Low Energy advertising payloads, pairing security mode, and GATT service/characteristic read, write, and notify permissions.
* **How to verify:** Enumerate GATT services and characteristics from a test central device before pairing, and verify whether sensitive operations (Wi-Fi provisioning, unlock commands, firmware control) succeed without authenticated bonding.
* **What good looks like:** Sensitive characteristics require encrypted, authenticated bonding (LE Secure Connections with MITM protection such as Passkey Entry or Out-of-Band pairing), and advertising packets contain no PII or static secrets.
* **Red flags:** Unauthenticated writes to command or Wi-Fi credential characteristics, reliance on "Just Works" pairing for high-impact actions, or sensitive identifiers broadcast in scan responses.
* **The fix:** Enforce Security Mode 1 Level 3 or Level 4 on all sensitive GATT attributes, reject unencrypted writes at the application layer, and restrict provisioning mode to explicit physical button presses with short timeouts.

### 3.10 Secure OTA Updates with Rollback Protection

* **What to check:** Over-the-air update transport security, package signature verification, version monotonicity checks, and power-loss resilience.
* **How to verify:** Attempt to deliver an unsigned update package, a package signed with a non-production key, and a validly signed older firmware version to verify that the device rejects all three cleanly.
* **What good looks like:** Firmware packages are downloaded over verified TLS, cryptographically verified before writing to the inactive partition, checked against a hardware anti-rollback counter, and automatically reverted on boot failure.
* **Red flags:** Updates fetched over HTTP, reliance on MD5/SHA-256 hashes without asymmetric signatures, or ability to downgrade a patched device to an older vulnerable firmware release.
* **The fix:** Implement signed firmware envelopes (e.g., SUIT or MCUboot signed images), store the minimum allowed firmware version in monotonic eFuses or secure storage, and use dual-bank A/B partitions for atomic failover.

### 3.11 Web Admin Hardening

* **What to check:** Local browser-based configuration portals hosted by the device (if applicable).
* **How to verify:** Inspect authentication flows, session cookies, CSRF protections, and input handling on all local web endpoints.
* **What good looks like:** Local admin interfaces are disabled once initial setup completes (or served over HTTPS), require unique credentials, set `HttpOnly` and `SameSite` cookie attributes, and validate all inputs strictly.
* **Red flags:** Unauthenticated configuration pages, default credentials, command injection in diagnostic ping/network tools, or cross-site request forgery allowing silent configuration changes.
* **The fix:** Avoid shipping a persistent local web server unless required; where needed, enforce strong authentication, CSRF tokens, strict input validation, and minimal privilege execution.

### 3.12 Cloud API Authorisation and Rate Limits

* **What to check:** Object-level authorisation, tenant isolation, token lifetimes, and request throttling across device and user endpoints.
* **How to verify:** Authenticate as User A / Device A and attempt to read or modify resources belonging to User B / Device B by substituting device IDs, serial numbers, or telemetry keys.
* **What good looks like:** Every API request verifies that the authenticated caller owns or is explicitly paired with the target `device_id`; short-lived tokens and per-endpoint rate limits protect authentication and provisioning routes.
* **Red flags:** Sequential device IDs accessible without ownership checks (IDOR), permanent non-expiring API tokens, or unlimited OTP/pairing attempts.
* **The fix:** Enforce server-side ownership checks on every resource lookup, use non-predictable UUIDs, implement short-lived JWT/OAuth tokens with rotation, and apply rate limiting at the API gateway.

### 3.13 Companion App Security

* **What to check:** Android (APK/AAB) and iOS (IPA) mobile applications for embedded secrets, insecure local storage, exported components, and network security settings.
* **How to verify:** Inspect compiled app manifests, network security configs, local storage directories during runtime, and outbound traffic through a test proxy.
* **What good looks like:** Session tokens are stored in Android Keystore / iOS Keychain, cleartext traffic is blocked platform-wide, debuggable flags are disabled, and exported Android activities/receivers validate callers.
* **Red flags:** Cloud API keys or BLE encryption keys hardcoded in app resources, tokens written to unencrypted `SharedPreferences` or `NSUserDefaults`, or `usesCleartextTraffic="true"`.
* **The fix:** Delegate privileged cloud operations to authenticated backend endpoints, store credentials exclusively in OS hardware-backed keystores, and enforce strict platform transport security policies.

### 3.14 Logging and Privacy

* **What to check:** Data collected by the device and cloud backend, telemetry minimisation, log sanitisation, and factory reset behaviour.
* **How to verify:** Review device logs, network payloads, and post-factory-reset flash/storage states to confirm user data and credentials are purged cleanly.
* **What good looks like:** Only telemetry strictly needed for product operation is collected; tokens and passwords are never written to logs; factory reset wipes all user data, Wi-Fi credentials, and cloud bindings.
* **Red flags:** Passwords or session tokens logged in debug telemetry, continuous collection of unrequested sensor/location data, or residual Wi-Fi credentials surviving a factory reset.
* **The fix:** Strip secrets from all log formatters, document data flows in a privacy notice, and verify that factory reset erases user NVS partitions and revokes cloud device bindings.

### 3.15 Vulnerability Disclosure Policy and Update Support Period

* **What to check:** Public security contact channels, coordinated disclosure process, SBOM tracking, and stated security update lifecycle.
* **How to verify:** Confirm that `/.well-known/security.txt` or a published security page exists, routes to a monitored inbox, and clearly states the device's minimum security support window.
* **What good looks like:** A published Vulnerability Disclosure Policy (VDP) with a dedicated contact email and PGP key, an accurate Software Bill of Materials (SBOM) for rapid CVE triage, and a transparent end-of-support date.
* **Red flags:** No reachable security contact for external researchers, unmaintained third-party SDKs with known critical vulnerabilities, or undocumented update lifetimes.
* **The fix:** Publish a clear VDP and `security.txt`, generate an SBOM during every release build, and define a documented security patch commitment before launch.

---

## 4. Pre-Launch Security Checklist

Use this checklist as a release gate sign-off before locking production firmware and manufacturing builds:

- [ ] **Hardware Debug Locked:** UART console shell disabled; JTAG/SWD fuses permanently disabled or authenticated on production units.
- [ ] **Secure Boot Active:** Hardware root of trust verifies asymmetric firmware signatures on every boot stage.
- [ ] **Clean Firmware Image:** Release binary scanned for hard-coded passwords, private keys, API tokens, and development certificates.
- [ ] **Unique Device Identities:** Every manufactured unit provisioned with unique credentials or an individual X.509 certificate.
- [ ] **Secrets Protected at Rest:** Private keys stored in a Secure Element/keystore; flash partitions containing Wi-Fi/cloud secrets encrypted.
- [ ] **Minimal Attack Surface:** Unused network services, Telnet, FTP, and factory test daemons removed from production builds.
- [ ] **Strict TLS Validation:** All outbound connections use TLS 1.2+ with full certificate chain and hostname verification enabled.
- [ ] **MQTT Hardened:** Anonymous broker access disabled; TLS enforced; per-device topic publish/subscribe ACLs verified.
- [ ] **BLE Permissions Locked:** Sensitive GATT characteristics require authenticated, encrypted pairing; no secrets in advertisements.
- [ ] **Signed OTA with Anti-Rollback:** OTA updates require valid asymmetric signatures and reject downgrade attempts.
- [ ] **Local Web UI Hardened:** Disabled when unneeded, or protected with HTTPS, strong auth, CSRF tokens, and input validation.
- [ ] **Cloud APIs Authorised:** Object-level ownership checks, token expiry, and rate limits verified across all endpoints.
- [ ] **Companion App Hardened:** No embedded backend secrets; OS Keystore/Keychain used for tokens; cleartext traffic disabled.
- [ ] **Privacy & Factory Reset Verified:** Logs free of secrets; factory reset wipes all local user data and unbinds cloud ownership.
- [ ] **VDP & SBOM Ready:** Security contact published, SBOM archived for the release build, and support window documented.

---

## 5. Mapping to OWASP IoT Top 10 and ETSI EN 303 645

Aligning internal pre-launch checks with established international baselines helps product teams satisfy enterprise procurement reviews and consumer IoT regulations.

| Product Control Area | OWASP IoT Top 10 Alignment | ETSI EN 303 645 Provision Alignment |
| :--- | :--- | :--- |
| **Unique Per-Device Credentials** | Weak, Guessable, or Hardcoded Passwords | Provision 5.1: No universal default passwords; unique per-device credentials |
| **Vulnerability Disclosure & Support** | Lack of Device Management | Provision 5.2 & 5.3: Implement a vulnerability disclosure policy and keep software updated |
| **Encrypted Storage of Secrets** | Insecure Data Transfer and Storage | Provision 5.4: Store sensitive security parameters securely in persistent storage |
| **TLS & MQTT/BLE Encryption** | Insecure Data Transfer and Storage; Insecure Ecosystem Interfaces | Provision 5.5: Communicate securely using best-practice cryptography |
| **Minimal Services & Debug Lockout** | Insecure Network Services; Lack of Physical Hardening | Provision 5.6: Minimise exposed attack surfaces across network and physical interfaces |
| **Secure Boot & Signed OTA** | Insecure Update Mechanism | Provision 5.7: Ensure software integrity via secure boot and verified updates |
| **Logging, Privacy & Factory Reset** | Insufficient Privacy Protection | Provision 5.8, 5.11 & 5.13: Protect personal data, allow easy data deletion, and validate inputs |
| **Resilience & Safe Failure Modes** | Lack of Device Management | Provision 5.9 & 5.10: Make systems resilient to outages and examine system telemetry |

---

## 6. Findings Report Template

Use this structure when logging pre-launch assessment findings in your internal issue tracker so engineering teams have everything needed to reproduce and verify a fix.

~~~markdown
### [FINDING-ID] Short, Descriptive Title

- **Severity:** Critical / High / Medium / Low / Informational
- **Affected Component:** Firmware vX.Y.Z / Hardware Rev B / Cloud API / Mobile App vX.Y
- **Assessment Area:** e.g., 3.10 Secure OTA Updates with Rollback Protection
- **Status:** Open / In Progress / Verified Fixed

#### Summary
A concise two-sentence description of the weakness and the condition under which it occurs.

#### Evidence & Reproduction Steps
1. Environment and build version tested (e.g., `firmware-release-1.4.2.bin` on staging unit `#04`).
2. Step-by-step actions taken to observe the behaviour.
3. Relevant log excerpt, configuration snippet, or packet capture summary (redact any sensitive keys).

#### Impact
Explain the concrete operational, safety, or privacy consequence if shipped to production (e.g., an attacker with local network access could intercept device telemetry or modify device configuration).

#### Remediation
Specific engineering change required to resolve the root cause (e.g., enable MCUboot signature verification and blow the secure boot eFuse in the factory provisioning script).

#### Verification Criteria
How QA or security will confirm the fix before closing the ticket.
~~~

---

## 7. Free Tools by the Author

Browser-based, zero-dependency utilities built for fast pre-launch checks without uploading proprietary files to external servers:

* **FirmwareLens** — https://shrijeetdev.github.io/firmware-lens/
  Client-side firmware triage tool for inspecting your own firmware images directly in the browser. Generates a Shannon entropy chart to spot unencrypted vs. compressed/encrypted regions, scans for embedded filesystem signatures, and flags unexpected strings or secrets locally.
* **KeyLeak** — https://shrijeetdev.github.io/keyleak/
  Browser-local secret and API key detector for scanning frontend bundles, web admin assets, and text artifacts for accidentally exposed tokens, keys, and credentials before deployment.

---

## 8. Further Reading

* **OWASP Internet of Things Project** — https://owasp.org
  Guidance on IoT attack surface areas, firmware security testing methodology, and the OWASP IoT Top 10.
* **ETSI EN 303 645 (Cyber Security for Consumer Internet of Things)** — https://www.etsi.org
  Baseline technical standard defining foundational security and privacy requirements for connected consumer devices.
* **Indian Computer Emergency Response Team (CERT-In)** — https://www.cert-in.org.in
  National cyber security advisories, vulnerability notes, and incident reporting guidelines for organisations operating in India.

---

## 9. Contributing and License

Contributions that improve defensive clarity, add verification steps, or update standards mappings are welcome.

1. Fork the repository at https://github.com/shrijeetdev/iot-security-handbook.
2. Create a feature branch for your changes.
3. Keep all examples defensive, vendor-neutral, and free of live exploit payloads or proprietary device dumps.
4. Open a pull request describing the section updated and why it helps builders.

### License

* **Documentation and prose:** Licensed under Creative Commons Attribution 4.0 International (CC BY 4.0) — https://creativecommons.org/licenses/by/4.0/
* **Command examples and report templates:** Licensed under the MIT License — https://opensource.org/licenses/MIT

---

Maintained by Shrijeet Singh (https://shrijeetsingh.com). If this helped you, a star helps others find it.
