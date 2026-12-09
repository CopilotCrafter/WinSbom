# Official SBOM requirements: overview, explanations and references

**Status: 9 December 2026.** This document collects the known official requirements and guidelines for Software Bills of Materials (SBOMs). Each entry gives its legal weight, what it requires and its source. The focus is on manufacturers of industrial and semiconductor equipment selling into the EU, but the main US and Asian documents are included.

> This is a technical summary, not legal advice. Regulations and standards in this field change often; always check the primary source linked in [section 9](#9-references) before relying on a statement.

---

## Contents

1. [At a glance](#1-at-a-glance)
2. [Binding law](#2-binding-law)
3. [Government technical guidelines](#3-government-technical-guidelines)
4. [Format and identifier standards](#4-format-and-identifier-standards)
5. [Industrial and sector standards](#5-industrial-and-sector-standards)
6. [Field-by-field comparison](#6-field-by-field-comparison)
7. [Vulnerability information, VEX and SBOM distribution](#7-vulnerability-information-vex-and-sbom-distribution)
8. [Timeline and what it means for an equipment manufacturer](#8-timeline-and-what-it-means-for-an-equipment-manufacturer)
9. [References](#9-references)

---

## 1. At a glance

| # | Document | Issuer | Type | Binding? | SBOM content defined? |
|---|---|---|---|---|---|
| 1 | Cyber Resilience Act, Regulation (EU) 2024/2847 | EU | Regulation | **Yes**, for products with digital elements on the EU market | Only "commonly used, machine-readable, at least top-level dependencies" |
| 2 | Commission CRA guidance C(2026) 5252 | European Commission | Interpretive guidance | No | Explains scope, not fields |
| 3 | FD&C Act §524B + FDA premarket cybersecurity guidance | US Congress / FDA | Law + guidance | **Yes**, for "cyber devices" (medical) | Yes, via guidance |
| 4 | OMB M-26-05 (replaces M-22-18 / M-23-16) | US OMB | Federal procurement policy | SBOM now optional, per agency/contract | Points to CISA minimum elements |
| 5 | BSI TR-03183-2 v2.1.0 | Germany, BSI | Technical guideline | No (but the most detailed CRA-oriented spec) | **Yes, very detailed** |
| 6 | 2026 Minimum Elements for an SBOM | CISA + 17 partner agencies incl. BSI, ANSSI, METI, CERT-In | Joint guidance | No | **Yes** (17 fields, 6 practices) |
| 7 | NTIA Minimum Elements (2021) | US NTIA | Guidance | No, **superseded** by #6 | Yes (7 fields) |
| 8 | ENISA Technical Advisory for SBOM | ENISA | Technical advisory | No | Lifecycle and practices |
| 9 | Technical Guidelines on SBOM, QBOM/CBOM, AIBOM, HBOM v2.0 | India, CERT-In | Technical guideline | No (referenced by Indian regulators) | Yes (21 fields) |
| 10 | Guidance on Introduction of SBOM for Software Management v2.0 | Japan, METI | Guidance | No | Process and contract model |
| 11 | CycloneDX (ECMA-424) / SPDX (ISO/IEC 5962) | Ecma / ISO-IEC | Format standards | Become de-facto mandatory through #1, #5, #6 | Data model |
| 12 | IEC 62443-4-1, -3-3 | IEC | Industrial security standards | Contractual / certification | Component inventory, not "SBOM" format |
| 13 | SEMI E187, E188, E191/E191.1 | SEMI | Semiconductor equipment standards | Contractual (fab purchase specs) | E191 defines status reporting; SBOM content optional |
| 14 | PCI DSS v4.0, Req. 6.3.2 | PCI SSC | Industry standard | Contractual (payment industry) | Inventory of components |

---

## 2. Binding law

### 2.1 EU Cyber Resilience Act (CRA) — Regulation (EU) 2024/2847

**Who:** manufacturers of hardware and software "products with digital elements" placed on the EU market. Industrial equipment with control PCs and software is in scope unless covered by a sector exclusion (e.g. medical devices, motor vehicles, aviation).

**Key dates:**

* In force since 10 December 2024.
* Reporting obligations (Art. 14) apply from **11 September 2026**.
* All other obligations, including the SBOM, apply from **11 December 2027**.

**What it requires on SBOMs:**

| Provision | Requirement | Explanation |
|---|---|---|
| Annex I, Part II (1) | Identify and document vulnerabilities and components, *including by drawing up an SBOM in a commonly used and machine-readable format covering at the very least the top-level dependencies* | The only explicit SBOM duty. "Machine-readable" excludes PDFs/spreadsheets; "commonly used" in practice means CycloneDX or SPDX. Top-level dependencies are the legal minimum, but deeper coverage is recommended by every guideline below. |
| Annex I, Part II (2)–(8) | Address and remediate vulnerabilities without delay, regular testing, publish information on fixed vulnerabilities, coordinated vulnerability disclosure (CVD) policy, contact address, secure update distribution, free security updates | The SBOM is the input for these processes: without it, you cannot tell whether a new CVE affects your product. |
| Art. 13(2)–(3), Annex VII | Cybersecurity risk assessment and technical documentation | The SBOM is part of the technical documentation. It must be given to a market surveillance authority on reasoned request. It does **not** have to be published. |
| Art. 13(8) | Support period reflecting expected use, as a rule at least 5 years | The SBOM must be kept current for every version still supported. |
| Art. 13(9) | Security updates remain available for at least 10 years after release (or the support period, if longer) | Old versions' SBOMs remain relevant for that time. |
| Art. 13(13) | Keep technical documentation and the EU declaration of conformity for at least 10 years after placing on the market, or the support period if longer | Archive one SBOM per released version. |
| Art. 13(24) | The Commission *may* specify the SBOM format and elements by implementing act | **Not adopted** as of December 2026. Until then the law is technology-neutral. |
| Annex II, point 9 | If the manufacturer chooses to make the SBOM available to users, the user information must say where to find it | Publication is voluntary. |
| Art. 14 | Notify actively exploited vulnerabilities and severe incidents to the CSIRT coordinator and ENISA via the Single Reporting Platform: early warning within 24 h, notification within 72 h, final report within 14 days after a fix is available (vulnerabilities) or one month (incidents) | Needs an up-to-date SBOM per shipped version to decide quickly whether a new exploited vulnerability affects you. Applies from 11 Sep 2026 **also to products already on the market**. |

**Supporting documents (not binding):**

* **Commission guidance C(2026) 5252** (adopted 27 July 2026 after public consultation from March 2026): clarifies scope, remote data processing, open source, substantial modification and support periods. It is the Commission's interpretation; only the Court of Justice can interpret the CRA authoritatively.
* **Harmonised standards (mandate M/606):**
  * EN 40000-1-1 (vocabulary) and EN 40000-1-2 (principles, risk management, lifecycle) were published by CEN-CENELEC in November 2026.
  * **EN 40000-1-3 (vulnerability handling)**, the standard that will detail SBOM and vulnerability handling, had missed its 30 November 2026 deadline as of 7 December 2026. The draft prEN 40000-1-3 is available for orientation.
  * Once a harmonised standard is cited in the Official Journal, following it gives a presumption of conformity.

### 2.2 United States — medical devices: FD&C Act §524B

* **Who:** manufacturers of "cyber devices", i.e. medical devices that include software, can connect to the internet and could be vulnerable.
* **What:** §524B(b)(3) requires an SBOM covering commercial, open-source and off-the-shelf components in premarket submissions.
* **How:** the FDA guidance *Cybersecurity in Medical Devices: Quality System Considerations and Content of Premarket Submissions* describes the expected content. Its current revision is dated 3 February 2026 and supersedes the June 2025 version. Beyond the SBOM itself, it asks for support status and end-of-support dates of components and an assessment of known vulnerabilities.
* **Relevance:** only if you build medical devices. Shown here because it is the strictest legally binding SBOM duty outside the EU.

### 2.3 United States — federal procurement

* **2021–2025:**
  * Executive Order 14028 (May 2021) started US SBOM policy.
  * OMB memoranda M-22-18 and M-23-16 required federal agencies to collect secure-software-development attestations and allowed them to demand SBOMs.
  * EO 14306 (June 2025) amended EO 14028.
* **Since 23 January 2026:**
  * OMB **M-26-05** *Adopting a Risk-based Approach to Software and Hardware Security* rescinded M-22-18 and M-23-16.
  * Agencies must still keep complete software and hardware inventories. They *may* continue to use the attestation form and *may* require SBOMs in contracts, referring to the CISA minimum elements.
  * For cloud services, an SBOM of the runtime environment on request is suggested.
* **Consequence:** in the US, SBOMs for federal customers are now a contract matter per agency, not a government-wide rule.

---

## 3. Government technical guidelines

### 3.1 BSI TR-03183-2 v2.1.0 (Germany) — the reference for CRA-ready SBOMs

* **Issuer:** Federal Office for Information Security (BSI).
* **Versions:** v1.0 (Jul 2023), v1.1 (Nov 2023), v2.0.0 (Oct 2024), **v2.1.0 (Aug 2025, current)**.
* **Status:** non-binding guideline, written as preparation for the CRA. BSI states it does not give a presumption of conformity. It is nevertheless the most concrete public SBOM specification in the EU, and ENISA's advisory builds on it.
* **CycloneDX taxonomy:** BSI publishes its own CycloneDX property taxonomy on GitHub (`bsi:component:*`).

**Formal requirements:**

* **Format:** CycloneDX ≥ 1.6 or SPDX ≥ 3.0.1, in JSON or XML.
* **Versions:** one SBOM per software version. Corrections create a new SBOM revision; the version itself does not change.
* **Scope:** a "delivery item SBOM" listing everything delivered.
  * Dependencies must be resolved at least down to the first component that is *not* part of the delivery, recursively.
  * Unknown dependencies must be declared as incomplete.
* **No vulnerability information inside the SBOM.** Vulnerability status belongs in separate documents; CSAF/VEX is recommended. Reason: the SBOM describes a fixed version, whereas vulnerability knowledge changes daily.

**Data fields:**

| Level | Required | Additional (required if it exists) | Optional |
|---|---|---|---|
| SBOM | Creator of the SBOM (e-mail or URL); timestamp | SBOM URI | — |
| Component | Component creator (e-mail or URL); name; version; filename of the component; dependencies on other components; distribution licences (SPDX expressions or LicenseRef); SHA-512 hash of the deployable component; executable property; archive property; structured property | URI of the source code; URI of the deployable form; other unique identifiers (CPE, purl, …); original licences | Effective licence; hash of the source code; URL of the security.txt |

* **Licences:** "distribution licence" means the licence under which *you* pass the component on. "Original licence" means the licence chosen by the component's creator.
* **Executable / archive / structured properties:** describe whether the delivered file is executable, an archive, or structured data. This helps tools decide how to analyse it.

### 3.2 2026 Minimum Elements for an SBOM (CISA and international partners)

* **Published:** 29 July 2026.
* **Authors:** CISA, NSA and FBI with 15 partner agencies, including ASD's ACSC (Australia), Canadian Cyber Centre, NÚKIB (Czechia), ANSSI (France), **BSI (Germany)**, CERT-In (India), ACN (Italy), METI and NCO (Japan), NIS/NCSC and KISA (Korea), NCSC-NL, NCSC-NZ, NASK (Poland) and NBU (Slovakia). The European Commission (DG CONNECT) contributed.
* **Replaces:** the NTIA 2021 minimum elements. The August 2025 CISA draft was revised after public comment.
* **Status:** non-binding, but it is now the common international baseline and is referenced by US procurement (M-26-05).

**Data fields (17):**

| Field | New / changed vs 2021 | Meaning |
|---|---|---|
| SBOM Author | changed (was "Author of SBOM data") | The entity that created the SBOM, not the tool |
| SBOM Author Signature | **new** | Digital signature proving origin and integrity |
| SBOM Data Format Name / Version | **new** | E.g. CycloneDX 1.6. Deprecated format versions should not be used |
| SBOM Generation Context | **new** | Lifecycle phase in which the SBOM was produced (source, build, deployed/runtime…) |
| SBOM Timestamp | changed | Time of the last change of the SBOM data |
| SBOM Tool Name / Version | **new** | Generating tool, or "unknown" |
| SBOM Version | **new** | Revision identifier of the SBOM itself |
| Component Name | changed | Name given by the producer; several names allowed |
| Component Version | changed | Producer's version, or "unknown" |
| Component Producer | changed (was "Supplier name") | Entity that created the component |
| Component Identifiers | changed (was "Other unique identifiers") | At least one common identifier, e.g. CPE or purl |
| Component Dependency Relationship | changed | Which component needs which |
| Component Hash Value / Hash Algorithm | **new** | Cryptographic hash of the executable artifact, preferably with an algorithm approved by an authority such as NIST |
| Component License | **new** | Licence identifiers, including proprietary terms |

**Practices (6):**

* **Coverage:** list all components, including transitive ones, with no minimum depth (replaces "Depth").
* **Explicitly identifying unknown information:** say whether data is unknown or deliberately withheld (replaces "Known unknowns").
* **Frequency:** new SBOM for each build or release; update it when information is corrected.
* **Machine-processable data:** interoperable formats such as SPDX and CycloneDX.
* **Distribution and delivery:** share promptly, with access control that does not block authorised use.
* **Accommodation of updates:** accept and promptly fix corrections (replaces "Accommodation of mistakes").

### 3.3 NTIA Minimum Elements (2021) — superseded

Historical baseline. It had seven data fields:

* supplier;
* component name;
* version;
* other unique identifiers;
* dependency relationship;
* author of SBOM data;
* timestamp.

It also covered automation support and the practices frequency, depth, known unknowns, distribution, access control and accommodation of mistakes. Many contracts and tools still refer to it; the 2026 elements are a superset.

### 3.4 ENISA Technical Advisory for Software Bill of Materials (October 2026)

* **Published:** 22 October 2026, building on ENISA's *SBOM Analysis – Towards an Implementation Guide* (Dec 2025) and the *SBOM Adoption State of Play 2026* survey (June 2026).
* **Status:** non-binding. It is explicitly not a legal interpretation of the CRA and creates no obligations. AIBOM, HBOM and CBOM are out of scope.
* **Content:**
  * A six-stage SBOM lifecycle: generate, validate, sign, store, use, maintain.
  * Integration into CI/CD.
  * Security controls: access management, pipeline integrity, provenance, tamper-evident storage.
  * Use of VEX to prioritise vulnerabilities.
  * Open-source tooling.
* **Relevance:** the clearest signal of what EU authorities expect in practice, aimed especially at SMEs.

### 3.5 India — CERT-In Technical Guidelines v2.0 (9 July 2025)

* Covers SBOM, QBOM/CBOM (quantum/cryptographic), AIBOM and HBOM. Version 1.0 (October 2024) covered only SBOM.
* Defines 21 minimum SBOM data fields, e.g. component name, supplier, version, description, licence, hashes, identifiers, dependencies, vulnerabilities and patch status, end-of-life date.
* Addressed to government, public sector, essential services and software exporters. Financial regulators (e.g. RBI advisory 11/2024) have pointed regulated entities to it.

### 3.6 Japan — METI Guidance on Introduction of SBOM v2.0 (29 August 2024)

* Practical guidance for software suppliers, from SBOM introduction to vulnerability management.
* Version 2.0 added a vulnerability-management process model, an SBOM compliance model and an **SBOM contract model**: what procurer and supplier should agree on requirements, responsibilities, costs and rights.
* Useful when Japanese customers ask for SBOMs in purchase contracts.

### 3.7 A Shared Vision of SBOM for Cybersecurity (September 2025)

* Joint statement by CISA, NSA and international partners (METI, NCO and others) on why SBOMs matter and how they should be used.
* No field list. It is the political basis for the 2026 minimum elements.

---

## 4. Format and identifier standards

| Standard | Current status | Role |
|---|---|---|
| **CycloneDX — ECMA-424** | 1st edition (June 2024) = CycloneDX 1.6; **2nd edition (December 2025) = CycloneDX 1.7**. ISO/IEC fast-track as DIS 27055 is in progress | SBOM, VEX, CBOM, HBOM data model; JSON, XML, Protobuf. BSI requires ≥ 1.6 |
| **SPDX — ISO/IEC 5962** | ISO/IEC 5962:2021 = SPDX 2.2.1. SPDX 3.0 is under ISO ballot as ISO/IEC DIS 5962 (2026). Current community version 3.0.1 | SBOM and licence data model; BSI requires ≥ 3.0.1 |
| **SPDX License List / expressions** | Continuously updated | Licence identifiers (`MIT`, `Apache-2.0`, `LicenseRef-…`) required by BSI and CISA |
| **Package URL (purl) — ECMA-427** | Published December 2025 | Identifier for packages (`pkg:nuget/Newtonsoft.Json@13.0.3`) |
| **CPE 2.3 — NIST IR 7695** | Stable | Identifier used by the US National Vulnerability Database (NVD) |
| **CSAF 2.0 — OASIS** | OASIS Standard | Machine-readable security advisories and VEX; recommended by BSI |
| **VEX** | CISA *Minimum Requirements for VEX* (2023) | States whether a product is affected by a vulnerability; formats: CSAF VEX profile, CycloneDX VEX, OpenVEX |
| **security.txt — RFC 9116** | IETF RFC | Machine-readable security contact; optional field in BSI TR-03183-2 |

---

## 5. Industrial and sector standards

### 5.1 IEC 62443 (industrial automation and control systems)

* **IEC 62443-4-1:2018** (secure product development lifecycle, product suppliers):
  * Practice SM-9 requires identifying and managing the security of externally provided (third-party, open-source) components.
  * Practice SM-10 covers custom components developed by third parties.
  * The defect management practices (DM) require tracking and handling vulnerabilities in those components.
  * The standard does not prescribe an SBOM *format*; an SBOM is the usual evidence.
* **IEC 62443-3-3** SR 7.8 *Control system component inventory* and **62443-4-2** CR 3.4 *Software and information integrity*: an inventory and integrity verification on the system/component side.
* **Status:** not a law, but often required in tenders and for ISASecure / IECEE certification. It is also expected to inform the vertical CRA standards for industrial components.

### 5.2 SEMI standards (semiconductor fab equipment)

| Standard | Status | SBOM relevance |
|---|---|---|
| **SEMI E187-0122** *Specification for Cybersecurity of Fab Equipment* | Published January 2022, current. Applies to Windows/Linux computing devices on fab equipment, not PLCs | Requires a vendor-supported OS, a documented patch procedure, endpoint protection, network security and security logging. **No explicit SBOM**, but a vulnerability-free state at shipment presumes knowing the components |
| **SEMI E187 major revision** (SNARF 7317) | Draft; balloting targeted for 2026 | Introduces security levels SL1–SL3 based on IEC 62443. SL1 includes pre-shipment vulnerability and malware scans and timely remediation of supplier-identified vulnerabilities. SL3 stresses traceability and complete technical documentation |
| **SEMI E188** *Malware Free Equipment Integration* | Published 2022 | Malware scanning at integration, upgrade and restoration. The supplier must report what software was installed |
| **SEMI E191** *Computing Device Cybersecurity Status Reporting* (current revision E191-0326) and **E191.1** *SECS-II Protocol for …* | E191 published October 2024; E191.1 (E191.1-0326) maps it to SECS-II/GEM | The factory host can query each network-connected computing device of the tool via SECS-II status variables. The first revision reports device ID, OS manufacturer, OS name, OS version and OS build. The standard defines the *reporting mechanism*. **It does not require SBOM content**; SBOM reporting is foreseen as optional, with further subordinate standards (e.g. gRPC/Protobuf) in work |

Major chipmakers (TSMC first) reference E187 in purchase specifications. For an equipment supplier selling into the EU, the SEMI standards and the CRA overlap: the CRA requires the SBOM by law, and E191 is the channel a fab may use to query software status from the tool.

### 5.3 Other sectors (for completeness)

* **PCI DSS v4.0, requirement 6.3.2:** maintain an inventory of bespoke and custom software and third-party components, to manage vulnerabilities and patches. Payment industry only.
* **Medical devices:** FDA §524B (see 2.2). EU medical devices are excluded from the CRA but covered by MDR/IVDR cybersecurity guidance (MDCG 2019-16), which also expects a component list.

---

## 6. Field-by-field comparison

✔ = required, (✔) = required if available / additional, ○ = optional or recommended, – = not addressed.

| Field | CRA (law) | BSI TR-03183-2 v2.1 | CISA 2026 | NTIA 2021 |
|---|---|---|---|---|
| Machine-readable, common format | ✔ | ✔ CycloneDX ≥ 1.6 / SPDX ≥ 3.0.1 | ✔ | ✔ |
| Coverage | ✔ top-level minimum | ✔ delivery item, recursive to first external | ✔ all, incl. transitive | ○ top-level minimum |
| SBOM author / creator | – | ✔ (e-mail/URL) | ✔ | ✔ |
| SBOM timestamp | – | ✔ | ✔ | ✔ |
| SBOM author signature | – | – | ✔ | – |
| SBOM format name/version | – | (implicit) | ✔ | – |
| SBOM tool name/version | – | – | ✔ | – |
| SBOM generation context | – | – | ✔ | – |
| SBOM version / one per software version | – | ✔ | ✔ | – |
| Component creator / producer | – | ✔ | ✔ | ✔ (supplier) |
| Component name | – | ✔ | ✔ | ✔ |
| Component version | – | ✔ | ✔ | ✔ |
| Unique identifiers (purl, CPE) | – | (✔) | ✔ | ✔ |
| Dependencies | ✔ (top-level) | ✔ | ✔ | ✔ |
| Hash | – | ✔ **SHA-512** of deployable | ✔ (algorithm stated) | – |
| Licence | – | ✔ distribution, (✔) original | ✔ | – |
| Filename | – | ✔ | – | – |
| Executable / archive / structured | – | ✔ | – | – |
| Source / download URI | – | (✔) | – | – |
| security.txt / contact | ✔ contact (Annex II) | ○ | – | – |
| Unknowns declared | – | ✔ (incomplete marking) | ✔ | ✔ |
| Vulnerability data inside SBOM | – | ✘ **not allowed** | – | – |

**Practical rule:** an SBOM that meets BSI TR-03183-2 plus the CISA 2026 tool/context/signature fields satisfies every list above.

---

## 7. Vulnerability information, VEX and SBOM distribution

* **Separate SBOM and vulnerability status:**
  * BSI forbids vulnerability data in the SBOM and recommends CSAF.
  * CISA and ENISA recommend VEX, so customers learn whether a CVE in a component actually affects the product (affected / not affected with justification / fixed / under investigation).
* **Publication is not required:**
  * Under the CRA, the SBOM goes to market surveillance on request.
  * Sharing with customers is voluntary (Annex II point 9), or contractual (e.g. SEMI purchase specs, METI contract model, US agency contracts).
* **Integrity:** CISA 2026 adds the author signature. ENISA recommends signing and tamper-evident storage.
* **Exploited vulnerabilities:**
  * CRA Art. 14 reporting relies on the EU Vulnerability Database (EUVD), the CISA KEV catalogue and your own monitoring.
  * The SBOM of every supported version must be re-checked continuously, not only at release.

---

## 8. Timeline and what it means for an equipment manufacturer

| Date | Event |
|---|---|
| Jan 2022 | SEMI E187 / E188 published |
| Jul 2021 → Jul 2026 | NTIA minimum elements, replaced by the CISA 2026 minimum elements (29 Jul 2026) |
| Jun 2024 / Dec 2025 | CycloneDX 1.6 → ECMA-424 1st ed.; CycloneDX 1.7 → 2nd ed. |
| Oct 2024 | SEMI E191/E191.1 published; BSI TR-03183-2 v2.0.0 |
| 10 Dec 2024 | CRA enters into force |
| Jul 2025 | CERT-In guidelines v2.0 |
| Aug 2025 | BSI TR-03183-2 v2.1.0 |
| 23 Jan 2026 | OMB M-26-05 rescinds M-22-18 / M-23-16 |
| 3 Feb 2026 | FDA premarket cybersecurity guidance revision |
| 11 Jun 2026 | CRA: rules on conformity assessment bodies apply |
| 27 Jul 2026 | Commission CRA guidance C(2026) 5252 |
| **11 Sep 2026** | **CRA Art. 14 reporting of actively exploited vulnerabilities and severe incidents applies** |
| 22 Oct 2026 | ENISA Technical Advisory for SBOM |
| Nov 2026 | EN 40000-1-1 and EN 40000-1-2 published; EN 40000-1-3 (vulnerability handling) pending |
| **11 Dec 2027** | **CRA fully applicable — SBOM, vulnerability handling, CE marking** |

**Checklist for a fab-equipment manufacturer:**

1. **One SBOM per released tool software version**, archived ≥ 10 years.
   * Use CycloneDX ≥ 1.6, filled to BSI TR-03183-2.
   * Add the CISA 2026 fields: tool, generation context, SBOM version and signature.
2. **Cover the whole delivery:**
   * your own software and its NuGet/C++ dependencies;
   * the OS image;
   * runtimes;
   * PLC runtime (e.g. TwinCAT) and libraries;
   * drivers and third-party applications.
   * Declare what is unknown.
3. **Vulnerability handling:**
   * Continuous monitoring of all supported versions (NVD, OSV, CISA KEV, EUVD, vendor CSAF such as CERT@VDE).
   * Triage results published as **CSAF VEX**.
   * Art. 14 reporting process ready since 11 Sep 2026.
4. **Customer side:**
   * Answer E187 purchase specifications (supported OS, patch procedure, pre-shipment vulnerability and malware scan).
   * Be ready to report status through **SEMI E191/E191.1** on the GEM interface.
   * Agree SBOM sharing terms in contracts.
5. **Watch:** EN 40000-1-3 publication and citation, a possible CRA implementing act under Art. 13(24), BSI TR-03183-2 updates, the SEMI E187 revision ballot.

The [WinSbom](../README.md) tool in this repository implements points 1–3 (BSI profile, `validate`, CSAF VEX, release registry and `monitor`).

---

## 9. References

**EU**

* Regulation (EU) 2024/2847 (Cyber Resilience Act), EUR-Lex: https://eur-lex.europa.eu/eli/reg/2024/2847/oj
* European Commission, CRA implementation page: https://digital-strategy.ec.europa.eu/en/factpages/cyber-resilience-act-implementation
* Commission guidance on the CRA, C(2026) 5252 (27 July 2026), via the Commission CRA pages above
* CEN-CENELEC JTC 13 / prEN 40000-1-3 *Cybersecurity requirements for products with digital elements – Part 1-3: Vulnerability handling*: https://standards.iteh.ai/catalog/standards/cen/487254bf-baa1-48e9-be33-658b37f6fb90/pren-40000-1-3
* ENISA Technical Advisory for Software Bill of Materials (Oct 2026): https://www.enisa.europa.eu/publications/enisa-technical-advisory-for-software-bill-of-materials
* ENISA SBOM Adoption State of Play 2026: https://www.enisa.europa.eu/sites/default/files/2026-06/SBOM%20Adoption%20State%20of%20Play%202026.pdf
* ENISA EU Vulnerability Database: https://euvd.enisa.europa.eu

**Germany**

* BSI TR-03183 overview: https://www.bsi.bund.de/dok/TR-03183-en
* BSI TR-03183-2 v2.1.0 (PDF): https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03183/BSI-TR-03183-2_v2_1_0.pdf
* BSI CycloneDX property taxonomy: https://github.com/BSI-Bund/tr-03183-cyclonedx-property-taxonomy

**United States**

* 2026 Minimum Elements for an SBOM (CISA et al.), mirrored by ASD's ACSC: https://www.cyber.gov.au/business-government/supplier-cyber-risk-management/managing-cyber-supply-chains/2026-minimum-elements-for-a-software-bill-of-materials
* CISA SBOM resources: https://www.cisa.gov/sbom
* NTIA Minimum Elements (2021, superseded): https://www.ntia.gov/report/2021/minimum-elements-software-bill-materials-sbom
* OMB M-26-05 (23 Jan 2026): https://www.whitehouse.gov/wp-content/uploads/2026/01/M-26-05-Adopting-a-Risk-based-Approach-to-Software-and-Hardware-Security.pdf
* FDA cybersecurity resources and premarket guidance: https://www.fda.gov/medical-devices/medical-device-cybersecurity/cybersecurity-resources-medical-device-manufacturers-guidance-resources-and-faqs

**Asia**

* CERT-In Technical Guidelines on SBOM, QBOM & CBOM, AIBOM, HBOM v2.0: https://cert-in.org.in/PDF/TechnicalGuidelines-on-SBOM,QBOM&CBOM,AIBOM_and_HBOM_ver2.0.pdf
* METI Guidance on Introduction of SBOM v2.0 (English): https://www.meti.go.jp/english/policy/safety_security/cybersecurity/downloadfiles/sbom_tebiki02_en.pdf

**Formats and identifiers**

* ECMA-424 CycloneDX: https://ecma-international.org/publications-and-standards/standards/ecma-424/
* ISO/IEC 5962 SPDX (DIS for SPDX 3.0): https://www.iso.org/standard/93810.html
* ECMA-427 Package URL: https://www.ecma-international.org/publications-and-standards/standards/ecma-427/
* OASIS CSAF 2.0: https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html
* RFC 9116 security.txt: https://www.rfc-editor.org/rfc/rfc9116

**Industrial / semiconductor**

* IEC 62443-4-1:2018: https://webstore.iec.ch/en/publication/33615
* SEMI cybersecurity standards (E187, E188, E191): https://www.semi.org/en/industry-groups/semiconductor-cybersecurity/standards
* SEMI E187 major revision (Standards Watch, Aug 2026): https://www.semi.org/en/standards-watch-2026-aug/e187-major-revision-tiered-security-levels
* SEMI E191 / E191.1 overview: https://www.semi.org/en/standards-watch-2024-dec/new-semi-cybersecurity-standards-address-the-challenges-of-diverse-computing-devices-on-factory-networks

---

*Maintained in [CopilotCrafter/WinSbom](https://github.com/CopilotCrafter/WinSbom). A Word version (`SBOM-Requirements.docx`) is generated from this file.*
