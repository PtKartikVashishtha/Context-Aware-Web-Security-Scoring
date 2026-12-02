# Student Action Items & Verification Queries (TODO_FOR_STUDENT.md)

**Project:** Context-Aware AI and Web Security Risk Analyzer (CAQ-WSRA)  
**Student:** Kartik Vashishtha (Enrollment: 10019050923)  
**Supervisor:** Dr. Amar Arora, Assistant Professor  
**Branch:** `report-fixes`  
**Date:** 2026-11-29  

---

> [!IMPORTANT]
> In accordance with Ground Rule 1, this file tracks all items that require student confirmation, external authorization verification, physical hardware specifics, or personal academic inputs. No numbers, claims, or institutional details will ever be invented.

---

## 1. Project Title & Acronym Clarification
- **Acronym:** **CAQ-WSRA**
- **Report Title:** *Context-Aware AI and Web Security Risk Analyzer (CAQ-WSRA)*
- **Question for Student:** Where does the letter **"Q"** in **CAQ** originate?
  - Does it stand for **Context-Aware Quality Web Security Risk Analyzer**, **Context-Aware Quantitative Web Security Risk Analyzer**, or **Context-Aware Quick Web Security Risk Analyzer**?
  - *Current assumption in code:* The engine code references `CAQWSRAOrchestrator` and `caq-juice-shop`. Please specify your preferred official expansion for the viva panel.

---

## 2. Authorization and Ethical Considerations for Scanned Targets
- **Target 1: OWASP Juice Shop (`http://caq-juice-shop:3000`)**
  - **Status:** Local benchmark Docker container. No ethical or authorization concerns.
- **Target 2: Amazon India (`https://www.amazon.in`)**
  - **Status:** Scanned using passive spidering / header inspection only.
  - **Ethical declaration in report:** The report must clearly state that no intrusive, state-changing, or denial-of-service active scanning was conducted against Amazon.in; all observations were strictly passive header and route cataloging.
- **Target 3: Shree Nakshatralok (`https://shree-nakshatralok.vercel.app`)**
  - **Action Required by Student:** Please confirm whether you own, authored, or obtained explicit authorized permission to scan this Vercel deployment.
  - *Ground Rule Constraint:* Do not state in the final report that you had written authorization unless you confirm this. If unconfirmed, the report will describe it as an observational passive reconnaissance scan of a public student web project.

---

## 3. Physical Hardware Specifications
- **Current Draft in Report:**
  - Processor: AMD Ryzen / Intel Core i7 (8 Cores, 16 Threads, 3.8 GHz)
  - System Memory: 16 GB DDR4 @ 3200 MHz
  - Storage: 512 GB NVMe M.2 SSD
- **Action Required by Student:** Please confirm the exact machine you used to run the training and scans (e.g., your laptop model, exact processor name like *Intel Core i7-12700H* or *AMD Ryzen 7 5800H*, and RAM capacity). If left as-is, we will list the generic laboratory workstation configuration.

---

## 4. Formal Signatures and Submission Dates
- **Inner Pages:**
  - Certificate by Supervisor (Page i): Signature and date line left blank for Dr. Amar Arora.
  - Declaration by Student (Page ii): Signature and date line left blank for Kartik Vashishtha.
- **Action Required by Student:** Print the compiled report, physically sign the declaration, and obtain Dr. Amar Arora's physical signature prior to spiral binding.

---

## 5. Defense / Viva Preparation: Top 10 Anticipated Examiner Questions
*(A dedicated briefing document with detailed model answers will be provided in the final project handover).*
1. *Why is CRS on a [0, 100] scale when observed scores are around 0.5 to 1.2?*
2. *Why did you use balanced class weights in Stage 1 and unweighted calibration in Stage 2?*
3. *How do you address the ZAP-to-CVE identity gap when ZAP outputs CWEs, not CVEs?*
4. *How did you verify that AHP weights are consistent and free from circular logic?*
5. *Why is the 88.89% recall accompanied by a 1.78% precision, and why is this acceptable in vulnerability screening?*
6. *How do you break ties in integer priority ranks when two findings have identical CRS?*
7. *Is there double-counting between the ML score M_proxy and the threat parameter K?*
8. *Why did you use a random train/test split rather than a temporal cutoff, and what is the effect of temporal leakage?*
9. *What is the difference between exact cohort proxies (Level A) and category fallbacks (Level C)?*
10. *Why did Cross-Domain JavaScript Inclusion rank #1 on Amazon.in over missing CSP headers?*
