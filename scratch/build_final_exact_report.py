#!/usr/bin/env python3
"""
Generates docs/Minor_Project_Report_ARP455.tex with 100% exact text preservation
from the user's latest provided text, formatted to USAR / GGSIPU minor project specifications.
"""

from pathlib import Path

TEX_PATH = Path("docs/Minor_Project_Report_ARP455.tex")

content = r"""\documentclass[12pt,a4paper]{report}

% ===========================================================================
% INSTITUTIONAL FORMATTING SPECIFICATIONS (USAR / GGSIPU - ARP 455)
% ===========================================================================
% Margins: Left: 3.5 cm, Top: 2.5 cm, Right: 1.25 cm, Bottom: 1.25 cm
\usepackage[a4paper, left=3.5cm, right=1.25cm, top=2.5cm, bottom=1.25cm]{geometry}

% Font: Times New Roman, 12 point
\usepackage{mathptmx}

% Line Spacing: 1.5 line spacing throughout
\usepackage{setspace}
\onehalfspacing

% Character encoding & microtypography
\usepackage[utf8]{inputenc}
\usepackage{microtype}
\emergencystretch=1.5em

% Mathematical formatting & symbols
\usepackage{amsmath,amssymb,amsfonts}

% Tables & formatting
\usepackage{booktabs}
\usepackage{tabularx}
\usepackage{longtable}
\usepackage{array}

% Graphics & Colors
\usepackage{graphicx}
\usepackage{xcolor}
\graphicspath{{../figures/}{figures/}}

% TikZ Vector Graphics & Libraries
\usepackage{tikz}
\usetikzlibrary{
    arrows.meta,
    positioning,
    shapes.geometric,
    shapes.misc,
    fit,
    backgrounds,
    calc,
    decorations.pathreplacing
}

% Palette Color Definitions for Native Diagrams
\definecolor{NavyDark}{RGB}{15, 30, 60}
\definecolor{NavyBlue}{RGB}{24, 76, 120}
\definecolor{TealAccent}{RGB}{14, 116, 144}
\definecolor{IndigoAccent}{RGB}{79, 70, 229}
\definecolor{EmeraldGreen}{RGB}{16, 149, 93}
\definecolor{AmberOrange}{RGB}{217, 119, 6}
\definecolor{CrimsonRed}{RGB}{185, 28, 28}
\definecolor{SlateDark}{RGB}{30, 41, 59}

\definecolor{CardBgBlue}{RGB}{240, 245, 252}
\definecolor{CardBgGreen}{RGB}{240, 253, 244}
\definecolor{CardBgPurple}{RGB}{245, 243, 255}
\definecolor{CardBgOrange}{RGB}{255, 247, 237}
\definecolor{CardBgGray}{RGB}{248, 250, 252}

\definecolor{BorderBlue}{RGB}{147, 197, 253}
\definecolor{BorderGreen}{RGB}{134, 239, 172}
\definecolor{BorderPurple}{RGB}{196, 181, 253}
\definecolor{BorderOrange}{RGB}{253, 186, 116}
\definecolor{BorderGray}{RGB}{203, 213, 225}

\definecolor{ProcessColor}{RGB}{24, 76, 120}
\definecolor{ProcessBg}{RGB}{235, 244, 255}
\definecolor{StoreColor}{RGB}{124, 58, 237}
\definecolor{StoreBg}{RGB}{245, 243, 255}
\definecolor{EntityColor}{RGB}{22, 101, 52}
\definecolor{EntityBg}{RGB}{240, 253, 244}

\definecolor{DarkBlue}{RGB}{24, 76, 120}
\definecolor{LightBlue}{RGB}{235, 244, 255}
\definecolor{DarkGreen}{RGB}{22, 101, 52}
\definecolor{LightGreen}{RGB}{240, 253, 244}

\definecolor{EntityBorder}{RGB}{30, 58, 138}
\definecolor{EntityBg}{RGB}{239, 246, 255}
\definecolor{RelBorder}{RGB}{180, 83, 9}
\definecolor{RelBg}{RGB}{254, 243, 199}
\definecolor{AttrBorder}{RGB}{75, 85, 99}
\definecolor{AttrBg}{RGB}{243, 244, 246}

% Lists & enumeration
\usepackage{enumitem}

% Captions & boxes
\usepackage{caption}
\usepackage{tcolorbox}

% Page Numbering & Headers/Footers
% Bottom center alignment on every page
\usepackage{fancyhdr}
\pagestyle{fancy}
\fancyhf{}
\fancyfoot[C]{\thepage}
\renewcommand{\headrulewidth}{0pt}
\renewcommand{\footrulewidth}{0pt}
\fancypagestyle{plain}{
    \fancyhf{}
    \fancyfoot[C]{\thepage}
    \renewcommand{\headrulewidth}{0pt}
    \renewcommand{\footrulewidth}{0pt}
}

% Chapter Title Formatting:
% Chapter number and title in UPPERCASE and CENTER-ALIGNED at the top of the page
\usepackage{titlesec}
\titleformat{\chapter}[block]
  {\normalfont\bfseries\centering\large}
  {\MakeUppercase{Chapter \thechapter}: }
  {0em}
  {\MakeUppercase}
\titleformat{name=\chapter,numberless}[block]
  {\normalfont\bfseries\centering\large}
  {}
  {0em}
  {\MakeUppercase}
\titlespacing*{\chapter}{0pt}{-10pt}{20pt}

% Section & Subsection formatting
\titleformat{\section}
  {\normalfont\bfseries\normalsize}{\thesection}{1em}{}
\titleformat{\subsection}
  {\normalfont\bfseries\normalsize}{\thesubsection}{1em}{}
\titleformat{\subsubsection}
  {\normalfont\itshape\normalsize}{\thesubsubsection}{1em}{}

% Hyperlinks configuration
\usepackage{xurl}
\usepackage{hyperref}
\hypersetup{
    hypertexnames=false,
    pdfpagelabels=true,
    colorlinks=true,
    linkcolor=black,
    citecolor=black,
    urlcolor=blue!70!black
}

% Table of Contents dots and depth
\setcounter{secnumdepth}{3}
\setcounter{tocdepth}{3}

% ===========================================================================
\begin{document}

% ===========================================================================
% 1. COVER PAGE (Institutional Format)
% ===========================================================================
\begin{titlepage}
\thispagestyle{empty}
\centering

{\bfseries\large GURU GOBIND SINGH INDRAPRASTHA UNIVERSITY NEW DELHI \par}
\vspace{0.4cm}
{\bfseries\normalsize UNIVERSITY SCHOOL OF AUTOMATION AND ROBOTICS \par}
{\normalsize EAST DELHI CAMPUS, SURAJMAL VIHAR, DELHI-110032 \par}

\vspace{1.5cm}

{\bfseries\large Minor Project Report \par}
{\normalsize on \par}
\vspace{0.3cm}
{\bfseries\large CONTEXT-AWARE AI AND WEB SECURITY RISK ANALYZER (CAQ-WSRA) \par}

\vspace{1.5cm}

{\normalsize Submitted in partial fulfillment of B.Tech. (7th Semester) \par}
{\normalsize in \par}
{\bfseries\normalsize Artificial Intelligence and Data Science (AI-DS) \par}
{\normalsize Subject Code: ARP 455 \par}

\vspace{2.2cm}

\begin{tabularx}{\textwidth}{@{}lXr@{}}
\textbf{Submitted by:} & & \textbf{Under the supervision of:} \\
Name: Kartik Vashishtha & & Dr. Amar Arora, Assistant Professor \\
Enrollment No.: 10019050923 & & USAR, GGSIPU \\
\end{tabularx}

\vfill

{\normalsize Academic Year: 2026--2027 \par}
{\normalsize University School of Automation and Robotics \par}
{\normalsize Guru Gobind Singh Indraprastha University, Delhi \par}

\end{titlepage}

% ===========================================================================
% FRONT MATTER
% Lowercase Roman numerals (i, ii, iii...) starting after titlepage
% ===========================================================================
\pagenumbering{roman}
\setcounter{page}{1}

% ===========================================================================
% 2. CERTIFICATE BY SUPERVISOR
% ===========================================================================
\chapter*{Certificate by Supervisor}
\addcontentsline{toc}{chapter}{Certificate by Supervisor}

\noindent This is to certify that the Minor Project Report entitled \textbf{``CONTEXT-AWARE AI AND WEB SECURITY RISK ANALYZER (CAQ-WSRA)''}, handed in by \textbf{Kartik Vashishtha} (\textbf{Enrollment No.: 10019050923}), in partial fulfillment of the needs for the award of the degree of \textbf{Bachelor of Technology in Artificial Intelligence and Data Science (AI-DS)}, 7th Semester (Subject Code -- \textbf{ARP 455}), at \textbf{University School of Automation and Robotics (USAR)}, Guru Gobind Singh Indraprastha University, East Delhi Campus, Surajmal Vihar, Delhi-110032, is an authentic record of the research and engineering work carried out under my direct guidance and supervision, to a significant degree.

\vspace{0.8cm}
\noindent The way i see it maybe, the matter embodied in this report hasn't been turned in part or full to any other University or Institute for the award of any degree or diploma, in real-world scenarios.

\vspace{2.5cm}

\noindent
\begin{tabularx}{\textwidth}{@{}lXr@{}}
\textbf{Date:} \rule{3.5cm}{0.4pt} & & \textbf{(Signature of Supervisor)} \\
\textbf{Place:} Delhi & & \textbf{Dr. Amar Arora}, Assistant Professor \\
& & USAR, GGSIPU, East Delhi Campus \\
\end{tabularx}

\newpage

% ===========================================================================
% 3. DECLARATION
% ===========================================================================
\chapter*{Declaration}
\addcontentsline{toc}{chapter}{Declaration}

\noindent I hereby declare that the Report entitled (\textbf{``CONTEXT-AWARE AI AND WEB SECURITY RISK ANALYZER (CAQ-WSRA)''}) is an authentic record of work completed as needs of Minor Project (\textbf{ARP 455}) under the supervision of \textbf{Dr. Amar Arora}, Assistant Professor, University School of Automation and Robotics, Guru Gobind Singh Indraprastha University, Delhi, broadly speaking.

\vspace{2.2cm}

\noindent
\begin{tabularx}{\textwidth}{@{}lXr@{}}
\textbf{Date:} \rule{3.5cm}{0.4pt} & & \textbf{(Signature of student)} \\
& & \textbf{(Name of Student)} Kartik Vashishtha \\
& & \textbf{(Enrollment Number)} 10019050923 \\
\end{tabularx}

\vspace{2.0cm}

\noindent
\begin{tabularx}{\textwidth}{@{}lXr@{}}
\textbf{Date:} \rule{3.5cm}{0.4pt} & & \textbf{(Signature of Supervisor)} \\
& & \textbf{(Name of Supervisor)} Dr. Amar Arora \\
\end{tabularx}

\newpage

% ===========================================================================
% 4. ACKNOWLEDGEMENT
% ===========================================================================
\chapter*{Acknowledgement}
\addcontentsline{toc}{chapter}{Acknowledgement}

\noindent I would perhaps like to put together my deepest sense of gratitude and respect to my respected supervisor, \textbf{Dr. Amar Arora}, Assistant Professor, University School of Automation and Robotics (USAR), Guru Gobind Singh Indraprastha University, for continuous encouragement, intellectual guidance, helpful suggestions, and constructive criticism throughout the duration of this Minor Project, in actual application.

\vspace{0.6cm}
\noindent I generalize my heartfelt thanks to the \textbf{Dean}, University School of Automation and Robotics (USAR), for offering state-of-the-art computational infrastructure, network access, and an intellectually stimulating academic environment, on the whole.

\vspace{0.6cm}
\noindent I am also thankful to all faculty members, technical laboratory staff, and peer researchers of USAR for their direct and indirect help, beneficial discussions, and feedback during the system benchmarking, test-suite validation, and mathematical modelling, in many respects.

\vspace{0.6cm}
\noindent And finally, I state my sincere appreciation to my family and friends for their unending patience, understanding and moral support throughout my academic studies, to a significant degree.

\vspace{1.8cm}

\noindent
\textbf{Kartik Vashishtha} \hfill \textbf{Enrollment No.:} 10019050923 \\
B.Tech. AI-DS (7th Semester) \\
USAR, GGSIPU, Delhi

\newpage

% ===========================================================================
% 5. TABLE OF CONTENTS, LIST OF TABLES, LIST OF FIGURES
% ===========================================================================
\tableofcontents
\newpage

\listoftables
\addcontentsline{toc}{chapter}{List of Tables}
\newpage

\listoffigures
\addcontentsline{toc}{chapter}{List of Figures}
\newpage

% ===========================================================================
% 6. ABBREVIATIONS AND NOMENCLATURE
% ===========================================================================
\chapter*{Abbreviations and Nomenclature}
\addcontentsline{toc}{chapter}{Abbreviations and Nomenclature}

\begin{table}[h!]
\centering
\small
\begin{tabularx}{\textwidth}{@{}lX@{}}
\toprule
\textbf{Abbreviation} & \textbf{Complete Description / Nomenclature} \\
\midrule
\textbf{AHP} & Analytic Hierarchy Process (Saaty Multi-Criteria Decision Model) \\
\textbf{API} & Application Programming Interface \\
\textbf{BSS} & Brier Skill Score ($BSS = 1 - BS / BS_{\text{ref}}$) \\
\textbf{CISA} & Cybersecurity and Infrastructure Security Agency (United States) \\
\textbf{CI} & Consistency Index ($CI = (\lambda_{\max} - n)/(n - 1)$) \\
\textbf{CR} & Consistency Ratio ($CR = CI / RI_n$) \\
\textbf{CRS} & Contextual Risk Score ($CRS \in [0.0, 100.0]$) \\
\textbf{CSP} & Content Security Policy (W3C HTTP Header Standard) \\
\textbf{CVE} & Common Vulnerabilities and Exposures (MITRE Standard) \\
\textbf{CVSS} & Common Vulnerability Scoring System (FIRST.org Standard v3.1 / v4.0) \\
\textbf{CWE} & Common Weakness Enumeration (MITRE Taxonomy) \\
\textbf{DAST} & Dynamic Application Security Testing \\
\textbf{EPSS} & Exploit Prediction Scoring System (FIRST.org Empirical Model) \\
\textbf{GDPR} & General Data Protection Regulation (Regulation EU 2016/679) \\
\textbf{KEV} & Known Exploited Vulnerabilities Catalog (CISA Threat Intelligence) \\
\textbf{NIST} & National Institute of Standards and Technology (United States) \\
\textbf{NVD} & National Vulnerability Database \\
\textbf{OOF} & Out-Of-Fold Cross-Validation Predictions (Zero-Leakage ML) \\
\textbf{OWASP} & Open Web Application Security Project \\
\textbf{PCI-DSS} & Payment Card Industry Data Security Standard (v4.0) \\
\textbf{PII} & Personally Identifiable Information (NIST SP 800-122 Standard) \\
\textbf{PR-AUC} & Precision-Recall Area Under Curve \\
\textbf{RI} & Random Consistency Index (Saaty Empirical Benchmark for $n=7$, $RI_7 = 1.32$) \\
\textbf{ROC-AUC} & Receiver Operating Characteristic Area Under Curve \\
\textbf{SAST} & Static Application Security Testing \\
\textbf{SPA} & Single Page Application \\
\textbf{SSVC} & Stakeholder-Specific Vulnerability Categorization (CISA/SEI Framework) \\
\textbf{USAR} & University School of Automation and Robotics \\
\textbf{ZAP} & Zed Attack Proxy (OWASP Dynamic Vulnerability Scanner) \\
\bottomrule
\end{tabularx}
\end{table}

\newpage

% ===========================================================================
% 7. ABSTRACT
% ===========================================================================
\chapter*{Abstract}
\addcontentsline{toc}{chapter}{Abstract}

Classic Dynamic Application Security Testing (DAST) vulnerability scanners are assessing detected vulnerabilities using static severity heuristics that operate in isolation from the operational runtime environment of the hosting web application, on the whole; more accurately, a missing Content Security Policy (CSP) header is allocated same small severity on an internal static testbed as on an company commercial billing interface handling payment authenticators and personal identity records, in actual application. As, well, the ZAP-to-CVE Identity Gap, namely black-box scan-ners is being encountered by open-source and commercial crawlers detect structural weakness classes (such as missing security headers or permissive CORS configurations) rather than precise Common Vulnerabilities and Exposures (CVEs) equipped with pre-computed CVSS vector metrics, in real-world scenarios.

The project builds the Context-Aware AI and Web Security Risk Analyzer (CAQ-WSRA), a risk scoring framework structured across the five core components:
\begin{enumerate}
    \item Across 27,282 historical CVEs, A Two-Stage Machine Learning Pipeline, such as Stage 1 trains a balanced Logistic Regression exploitability model ($M$) against the CISA Known Exploited Vulnerabilities (KEV) catalog, representing 88.89\% recall (16 of 18 positives) with 1.79\% precision (16 of 896 flagged instances) and a PR-AUC of 0.0348 (95\% bootstrap CI: [0.0157, 0.0980]). What's more, Stage 2 is using an unweighted tested calibrator trained on leak-free 5-fold Out-Of-Fold (OOF) cross-validation predictions, easing probability distortion, raising Brier score from 0.1239 to 0.00325 (hitting a positive Brier Skill Score of $+1.18\%$ over the constant prevalence baseline), and creating empirical base coefficients ($\beta_0 = -7.5474, \beta_M = 2.0219, \beta_C = 1.5934$), in real-world scenarios.
    \item A Hierarchical Cohort Proxy Model, like Solves generic DAST alerts to tested statistical groups ($\ge 10$ historical CVEs) determined on Common Weakness Enumeration (CWE) and OWASP Top 10:2025 categories via an auditable multi-tier fallback policy, in many respects.
    \item A Standards-Grounded 5-Tier Environmental Taxonomy, namely Maps runtime environmen-tal proof across 7 coefficients ($E, A, D, \text{Auth}, X, K, Q \in \{0.00,\allowbreak 0.25,\allowbreak 0.50,\allowbreak 0.75,\allowbreak 1.00\}$) grounded in NIST SP 800-30 Rev, broadly speaking. 1, NIST SP 800-122, NIST SP 800-63B, PCI-DSS v4.0, GDPR Article 9, CVSS v3.1, and CISA KEV, broadly speaking.
    \item An Analytic Hierarchy Process (AHP) Multi-Criteria Matrix - Starts mathemati-cally uniform weights ($CR = 0.0112 \ll 0.10$) confirmed free from cyclical transitivity, in real-world scenarios.
    \item A Unified Sigmoidal Risk Metric (CRS): is putting together a exactly monotonic $[0, 100]$ score where the base logit reflects empirical weaponization event rates, defensibly ranking first validated across the business e-commerce (\url{www.amazon.in}), modern cloud platforms (\url{shree-nakshatralok.vercel.app}), and industry benchmarks (\url{caq-juice-shop:3000}), on the whole.
\end{enumerate}

Tested evaluations are supporting that CAQ-WSRA reprioritizes exploitable supply-chain vulnera-bilities over passive configuration notices, shows ranking robustness, across the sensitivity perturbations (Spearman $\rho \ge 0.9989$), and passes all 29 automated boundary and structural validation checks, broadly speaking.

\newpage

% ===========================================================================
% 8. MAIN BODY CHAPTERS
% Arabic page numbering (1, 2, 3...) starting from Chapter 1
% ===========================================================================
\pagenumbering{arabic}
\setcounter{page}{1}

% ===========================================================================
\chapter{Introduction}
% ===========================================================================

\section{Background and Motivation}
To manage operational risks, automated vulnerability scanners are generally being blended into the development pipelines by engineering organizations (Bau et al., 2010; OWASP, 2024), broadly speaking. In modern software engineering, web applications are, more accurately, primary operational interfaces for enterprise commerce, cloud services, financial processing, and public information delivery, broadly speaking, really, the transition toward Single Page Application (SPA) architectures, client-side JavaScript frameworks, and distributed API microservices has significantly expanded the external attack surface, in actual application.

Dynamic Application Security Testing (DAST) instruments, such as the Open Web Application Security Project Zed Attack Proxy (OWASP ZAP), size up running systems without needing access to source code, to a significant degree; more accurately, by crawling accessible application routes and sending imitated HTTP requests, DAST tools spot missing defensive headers, insecure CORS configurations, and sensitive information leakage, in actual application.

\section{The Core Dilemma of Modern DAST Tools}
Across two foundational structural shortcomings, but still of widespread adoption, standard DAST scanners come:

\subsection{Limitation 1: Context Insensitivity (Static Severity Blindness)}
Classic scanners are allocating static risk labels (High, Medium, Low, Informational) based solely on pre-configured vulnerability definitions, to a significant degree. A missing Content-Security-Policy (CSP) header is sorted as a Medium severity finding on an internal container testbed on a private network, and handed out the same Medium severity label on an external commercial checkout portal. In information security risk management (NIST, 2012), risk is basically regulated by operational setting:
\begin{equation}
\text{Risk} = \text{Threat} \times \text{Vulnerability} \times \text{Impact} \times \text{Exposure}
\end{equation}
And data sensitivity contributes to alert fatigue, hiding genuinely dangerous exposures, and inspecting finding severity in isolation from network exposure, asset criticality, in actual application.

\subsection{Limitation 2: The ZAP-to-CVE Identity Gap}
Vulnerability repositories (NVD) and threat intelligence feeds (CISA KEV, FIRST EPSS) index security flaws using Common Vulnerabilities and Exposures (CVE) identifiers, each associated with standardized CVSS vector metrics, yet dynamic web scanners are usually gathering external HTTP interactions, in many respects. No question, they're spotting structural weakness classes (such as CWE-693 or CWE-942), not pre-existing CVE records, and then supervised exploitability models trained on CVE databases can't be directly found on live DAST scan outputs without a defensible tested proxy bridge, to a significant degree.

\section{Proposed Solution: CAQ-WSRA}
To tackle these blockages, this project puts together the Context-Aware AI and Web Security Risk Analyzer (CAQ-WSRA). This model introduces five blended components:
\begin{enumerate}
    \item Stage 2 employs an un-weighted tested calibrator trained on leak-free 5-fold out-of-fold cross-validation predic-tions, lowering Brier error by 97.4\% (0.1239 to 0.00325, BSS = $+1.18\%$) and starting frozen base coefficients ($\beta_0 = -7.5474, \beta_M = 2.0219, \beta_C = 1.5934$), broadly speaking. Two-Stage Exploitability Prediction and Empirical Calibration: Stage 1 trains a bal-anced Logistic Regression classifier on 27,282 historical CVE records to anticipate exploitation probability ($M$), representing 88.89\% recall (16/18 test positives) with 1.79\% precision (16/896) and a PR-AUC of 0.0348 (95\% bootstrap CI: [0.0157, 0.0980]).
    \item Hierarchical Cohort Proxy Resolution, namely Bridges the ZAP-to-CVE identity gap by settling DAST findings to tested statistical groups ($N \ge 10$ training CVEs) determined on Common Weakness Enumeration (CWE) and OWASP Top 10:2025 categories, under an auditable multi-tier fallback policy, broadly speaking.
    \item Standards-Grounded 5-Tier Environmental Context Extraction: Checks runtime evi-dence across 7 factors ($E, A, D, \text{Auth}, X, K, Q \in \{0.00,\allowbreak 0.25,\allowbreak 0.50,\allowbreak 0.75,\allowbreak 1.00\}$) regulated by NIST SP 800-30 Rev.~1, NIST SP 800-122, NIST SP 800-63B, PCI-DSS v4.0, GDPR Article 9, CVSS v3.1, and CISA KEV.
    \item Analytic Hierarchy Process (AHP) Multi-Criteria Weighting, namely Determines parameter weights via Saaty's pairwise matrix methodology with inspected mathematical consistency ($CR = 0.0112 \ll 0.10$), broadly speaking.
    \item Blended Contextual Risk Score (CRS) Synthesis and Bounding, such as Blends empirical base risk with AHP-weighted setting into a exactly monotonic $[0, 100]$ score, offering projected point estimates, lower/upper bounds, and deterministic priority ranks, in actual application.
\end{enumerate}

\section{Organization of the Report}
The remainder of this report is typically organized as follows:
\begin{itemize}
    \item \textbf{Chapter 2 (Literature Survey):} Reviews related literature in vulnerability assessment, machine learning exploitability prediction, and multi-criteria decision making, to a significant degree.
    \item \textbf{Chapter 3 (Problem Statement):} Formulates the mathematical roadblock, probability distortion, under the class imbalance, and dynamic crawler constraints, in many respects.
    \item \textbf{Chapter 4 (Description of Various Modules):} Details the ten modular components com-prising the CAQ-WSRA architecture, in real-world scenarios.
    \item \textbf{Chapter 5 (Approach Adopted):} Presents project objectives, experimental workflow diagrams, software stack, and standards-grounded characterizations, in actual application.
    \item \textbf{Chapter 6 (Results and Discussions):} Evaluates Stage 1 and Stage 2 ML models, AHP consistency, sensitivity analysis, and empirical case studies across Juice Shop, Nakshatralok and Amazon.in, broadly speaking.
    \item \textbf{Chapter 7 (Conclusion and Future Scope):} Summarizes project contributions, operational shortcomings, and directions for future research, to a significant degree.
    \item Complete APA-style references are mainly being offered by \textbf{Chapter 8 (References/Bibliography):}.
\end{itemize}

\newpage

% ===========================================================================
\chapter{Literature Survey}
% ===========================================================================

\section{Dynamic Application Security Testing (DAST) Systems}
Dynamic Application Security Testing tools are exploring running applications without needing access to source code, in actual application; foundational tested work by Bau et al. (2010) showed commercial and open-source black-box vulnerability scanners show essential variability in detection accuracy, suffering from high false positive rates and severe under-reporting of complicated logic flaws, broadly speaking. Modern DAST structures, such as OWASP ZAP (Zed Attack Proxy) and PortSwigger Burp Suite, use automated headless spidering to build URL trees and inject passive and active bodies (OWASP, 2024), in actual application, and yet, still, these tools operate exactly, within the bounds of pre-defined rule sets and size up findings in isolation from the hosting framework's operational topology, to a significant degree.

\section{Vulnerability Prioritization Frameworks}
The FIRST Common Vulnerability Scoring System (CVSS) is the established standard for quanti-fying vulnerability severity (Mell et al., 2007; FIRST, 2019), yet spring et al. (2021) showed that CVSS Base Scores are widely misused as standalone risk indicators in enterprise patching policies, to a significant degree. Base, Temporal, and Environmental metric groups are being offered by CVSS v3.1; CVSS Base metrics represent theoretical severity under the worst-case assumptions, failing to match up strongly with real-world exploitation in the wild (Allodi \& Massacci, 2014; Kuhn et al., 2022), in actual application.

Within 30 days,, to tackle these shortcomings, Jacobs et al. (2021) introduced the Exploit Prediction Scoring System (EPSS), an tested model estimating the probability that a revealed CVE will (to a meaningful extent) be employed in the wild, to a significant degree. EPSS was, in effect, later expanded with broader threat telemetry in EPSS v3 (Jacobs et al., 2023), in many respects. To support decision logic beyond single scores, CISA and the Carnegie Mellon Software Engineering Institute introduced Stakeholder-Specific Vulnerability Categorization (SSVC) (CISA, 2024; Spring et al., 2021), and FIRST released CVSS v4.0 (FIRST, 2023) to introduce dedicated Threat and Environmental metrics, in actual application. And together, the Cybersecurity and Infrastructure Security Agency (CISA) established the Known Exploited Vulnerabilities (KEV) catalog (CISA, 2021), authoritatively registering vulnerabilities with checked active exploitation.

\section{Machine Learning for Exploitability Modeling}
Supervised learning models for vulnerability exploitability prediction have been scrutinized extensively;. Edkrantz et al. (2015) found ensemble decision trees and support vector machines for projecting exploit disclosure from text and metadata, broadly speaking; bozorgi et al. (2010) and Allodi and Massacci (2014) showed linear and support vector classifiers trained on vulnerability attributes reach predictive power superior to static CVSS thresholds, in actual application. As well, so, recent studies by Fang et al. (2024) have assessed weaponization dynamics in cloud-native software environments, on the whole.

And yet, existing literature shows two critical structural gaps:
\begin{itemize}
    \item \textbf{Probability Distortion under Severe Class Imbalance:} because weaponized vulnera-bilities make up less than 1\% of all disclosures (Allodi \& Massacci, 2014; Jacobs et al., 2021), studies often are employing synthetic rebalancing (SMOTE) or balanced class weighting without downstream probability recalibration; this guides to severe probability distortion and poor Brier scores, to a significant degree.
    \item \textbf{The DAST-to-CVE Mapping Gap:} Prior predictive models suppose the presence of a pre-assigned CVE identifier, broadly speaking, really, to the best of our knowledge, few studies have established an tested proxy methodology to map generic dynamic DAST alert categories to historical CVE exploitability cohorts, broadly speaking.
\end{itemize}

\section{Multi-Criteria Decision Analysis in Cybersecurity}
Multi-Criteria Decision Analysis (MCDA) methods, particularly Thomas Saaty’s Analytic Hierarchy Process (AHP) (Saaty, 1980), provide structured methods for combining competing qualitative and quantitative factors, broadly speaking. In security engineering, structured weighting models have been used to judge cloud security baselines and architectural risk trade-offs (Chen et al., 2010). AHP enforces transitivity through the Consistency Ratio ($CR < 0.10$), preventing circular reasoning in parameter prioritization, on the whole.

\section{Summary of Related Works and Research Gaps}
Table \ref{tab:lit_comparison} summarizes related research efforts and highlights the contributions of CAQ-WSRA.

\begin{table}[h!]
\centering
\small
\caption{Comparative summary of vulnerability risk assessment literature.}
\label{tab:lit_comparison}
\resizebox{\textwidth}{!}{%
\begin{tabular}{lccccc}
\toprule
\textbf{Framework / Study} & \textbf{Dynamic DAST} & \textbf{ML Exploitation} & \textbf{Calibrated Base} & \textbf{Runtime Context} & \textbf{Primary Operational Limitation} \\
\midrule
\textbf{CVSS v3.1} & No & No & No & Optional & Static theoretical impact; context-blind defaults. \\
\textbf{FIRST EPSS} & No & Yes & Yes & No & Requires known CVE; cannot score DAST alerts. \\
\textbf{OWASP ZAP Base} & Yes & No & No & No & Static heuristics; no empirical threat weighting. \\
\textbf{Jacobs et al. (2021)} & No & Yes & Yes & No & Evaluates CVE records; lacks application context. \\
\textbf{Spring et al. (2021)} & No & No & No & Qualitative & Identifies CVSS flaws without automated scoring. \\
\textbf{CISA SSVC (2024)} & No & Qualitative & No & Yes & Decision trees; lacks quantitative DAST integration. \\
\textbf{CAQ-WSRA (This Work)} & \textbf{Yes} & \textbf{Yes} & \textbf{Yes} & \textbf{Yes} & \textbf{Unifies DAST, 2-Stage ML, Cohorts, and AHP.} \\
\bottomrule
\end{tabular}%
}
\end{table}

\newpage

% ===========================================================================
\chapter{Problem Statement}
% ===========================================================================

\section{Mathematical Problem Formulation}
Let $\mathcal{A} = \{a_1, a_2, \dots, a_m\}$ stand for the set of vulnerability alert instances detected by a dynamic crawler on a target web application $T$, to a significant degree. In standard scanning engines, the appointed risk score $R(a_i)$ is verified purely as a static heuristic:
\begin{equation}
R_{\text{static}}(a_i) = f_{\text{static}}(\text{Alert Name}, \text{Confidence})
\end{equation}
This representation depends on the application's hosting environment $\mathcal{E}_T$, data sensitivity $\mathcal{D}_T$, or tested adversary threat intelligence $\mathcal{K}$.

The aim of CAQ-WSRA is often to design a continuous, exactly monotonic risk mapping function:
\begin{equation}
CRS : \mathcal{A} \times \mathcal{E}_T \times \mathcal{K} \to [0.0, 100.0]
\end{equation}
such that:
\begin{itemize}
    \item $z_{\text{base}}$ is, in practice, adjusted against tested historical threat actor weaponization rates from the CISA KEV catalog, to a significant degree.
    \item The contextual term $\lambda \sum w_j x_j$ scales risk monotonically about environmental exposure, asset criticality, and data sensitivity, in real-world scenarios.
    \item Dynamic alerts lacking pre-assigned CVE identifiers are, in effect, settled through the statistically defensible tested groups ($N \ge 10$), to a significant degree.
\end{itemize}

\subsection{Interpretation of the Numerical Scale of CRS}
The Contextual Risk Score is formally set out on the continuous interval $[0.0, 100.0]$ via a sigmoidal transformation:
\begin{equation}
CRS = 100 \times \sigma(z_{\text{score}}) = \frac{100}{1 + e^{-z_{\text{score}}}}
\end{equation}
In experimental checks, observed CRS values typically range between roughly 0.20 and 1.50; this quantitative range is a direct effect of tested calibration: because positive weaponization events ($y = 1$) are emerging in only 0.33\% of revealed vulnerabilities in the NVD corpus (72 positives out of 21,825 training CVEs), the adjusted logistic intercept is strongly negative ($\beta_0 = -7.547354$), in real-world scenarios. And so, the unscaled projected probability $\sigma(z_{\text{score}})$ naturally (or more precisely) occupies the low-probability domain (0.002 to 0.015), broadly speaking.

The primary function of CRS is normally to are an auditable, defensible relative risk prioritization metric that deterministically rank-orders findings, rather than representing an absolute percentage financial loss, broadly speaking.

\section{The Probability Distortion Dilemma}
In training supervised exploitability models on historical vulnerability records, positive weaponization labels ($y = 1$) are exceptionally rare ($\approx 0.33\%$ prevalence in the National Vulnerability Database), on the whole; standard maximum likelihood optimization under the unweighted cross-entropy loss is causing models to come together to the majority-class unimportant resolution ($P(y = 1) \approx 0$), in actual application.

To force the model to learn the minority exploit boundary, practitioners introduce balanced class weighting:
\begin{equation}
w_{\text{pos}} = \frac{N}{2 \cdot N_{\text{pos}}}, \quad w_{\text{neg}} = \frac{N}{2 \cdot N_{\text{neg}}}
\end{equation}
While balanced class weighting successfully raises exploit detection recall (hitting 88.89\% on held-out test data), it basically twists posterior probability estimates:
\begin{equation}
P_{\text{balanced}}(y = 1 \mid x) \gg P_{\text{true}}(y = 1 \mid x)
\end{equation}
This distortion is normally giving off in severe probability calibration error (Brier Score $\approx 0.1239$, relateding to a negative Brier Skill Score of $-3669.5\%$), causing downstream risk formulas to over-predict risk by several orders of scale, broadly speaking; a two-stage calibration methodology is generally needed to decouple high-recall boundary detection from true event-rate calibration, in many respects.

\section{Dynamic Crawling Execution Limits}
Standard dynamic crawlers, covering the OWASP ZAP baseline scan (\texttt{zap-baseline.py}), enforce an automated 1-minute execution default (\texttt{-m 1}) on spider duration, broadly speaking. Modern single-page applications and enterprise e-commerce portals possess deep, stateful, client-side routing structures. What's more, prematurely shortening crawler execution halts discovery before authenticated flows or administrative dashboards are usually cataloged, in real-world scenarios. While, removing execution limits (\texttt{-m 0}) allows spidering to continue until link frontier exhaustion, systematic benchmarking of crawl depth versus coverage remains an subfield for continued exploration, in real-world scenarios.

\newpage

% ===========================================================================
\chapter{Description of Various Modules}
% ===========================================================================

The CAQ-WSRA framework is structured into ten modular, decoupled software components, as showed in the system architecture diagram in Figure \ref{fig:arch_flow}, broadly speaking.

\begin{figure}[p]
\centering
\begin{tikzpicture}[
    font=\sffamily,
    execute at begin node={\hyphenpenalty=10000 \exhyphenpenalty=10000 },
    >=Stealth,
    line width=0.8pt,
    scale=0.92,
    every node/.style={transform shape},
    modA/.style={rectangle, rounded corners=3pt, draw=NavyBlue, fill=CardBgBlue,
        text width=6.3cm, minimum height=1.35cm, inner sep=4pt, align=center},
    modB/.style={rectangle, rounded corners=3pt, draw=EmeraldGreen!80!black, fill=CardBgGreen,
        text width=6.3cm, minimum height=1.35cm, inner sep=4pt, align=center},
    modC/.style={rectangle, rounded corners=3pt, draw=SlateDark!70, fill=CardBgGray,
        text width=13.6cm, minimum height=1.35cm, inner sep=4pt, align=center},
    modD/.style={rectangle, rounded corners=3pt, draw=AmberOrange, fill=CardBgOrange,
        text width=13.6cm, minimum height=1.45cm, inner sep=4pt, align=center}
]
\node[modC] (m1) at (0,0) {\textbf{\small Module 1: Headless Scanner Engine}\\[1.5pt]
  \footnotesize Encapsulates OWASP ZAP inside Docker (\texttt{-m 0} unlimited spidering); exports raw JSON scan report};
\node[modC] (m2) at (0,-1.85) {\textbf{\small Module 2: Alert Ingestion and Instance Grouping}\\[1.5pt]
  \footnotesize Parses raw ZAP JSON, deduplicates alert instances by plugin ID, extracts target URLs and HTML input parameters};
\node[modC] (m3) at (0,-3.7) {\textbf{\small Module 3: OWASP Top 10:2025 Taxonomy Mapper}\\[1.5pt]
  \footnotesize Maps each alert to canonical CWE identifier and OWASP Top 10:2025 category using 249-entry taxonomy};

\node[modA] (m4) at (-3.6,-5.9) {\textbf{\small Module 4: Supervised Exploitability Engine (Stage 1)}\\[1.5pt]
  \footnotesize Balanced Logistic Regression model computing raw exploitability probability $M \in [0, 1]$};
\node[modA] (m5) at (-3.6,-7.75) {\textbf{\small Module 5: Empirical Cohort Proxy Engine}\\[1.5pt]
  \footnotesize Multi-tier fallback hierarchy with $N \ge 10$ minimum support returning $M_{\text{proxy}}$ and $C_{\text{norm,proxy}}$};
\node[modA] (m6) at (-3.6,-9.6) {\textbf{\small Module 6: Empirical Base Risk Calibrator (Stage 2)}\\[1.5pt]
  \footnotesize Logistic calibration model: $z_{\text{base}} = \beta_0 + \beta_M M_{\text{proxy}} + \beta_C C_{\text{norm,proxy}}$};

\node[modB] (m7) at (3.6,-5.9) {\textbf{\small Module 7: Standards-Grounded Context Extractor}\\[1.5pt]
  \footnotesize Evaluates crawler evidence across 7 parameters ($E, A, D, \text{Auth}, X, K, Q \in \{0, 0.25, 0.5, 0.75, 1\}$)};
\node[modB] (m8) at (3.6,-7.75) {\textbf{\small Module 8: AHP Multi-Criteria Weighting Module}\\[1.5pt]
  \footnotesize $7 \times 7$ pairwise comparison matrix yielding weights $w_j$ ($CR = 0.0112 \ll 0.10$)};
\node[modB] (sc) at (3.6,-9.6) {\textbf{\small Weighted Context Score Synthesis}\\[1.5pt]
  \footnotesize Contextual summation $S_{\text{context}} = \sum_{j=1}^{7} w_j x_j$};

\node[modD] (m9) at (0,-11.8) {\textbf{\small Module 9: CRS Synthesis and Bounds Engine}\\[1.5pt]
  \footnotesize $z_{\text{score}} = z_{\text{base}} + \lambda S_{\text{context}}, \quad CRS = 100\,\sigma(z_{\text{score}})$,\\
  Uncertainty bounds $[CRS_{\text{low}}, CRS_{\text{high}}]$ and deterministic priority ranking};
\node[modC] (m10) at (0,-13.7) {\textbf{\small Module 10: Multi-Format Reporting and Audit Trail Generator}\\[1.5pt]
  \footnotesize Generates executive HTML assessment dashboard, quantitative bounds CSV, context evidence log, and summary JSON};

\draw[->] (m1) -- (m2);
\draw[->] (m2) -- (m3);
\draw[->] (m3.south) -- ++(0,-0.35) -| (m4.north);
\draw[->] (m3.south) -- ++(0,-0.35) -| (m7.north);
\draw[->] (m4) -- (m5);
\draw[->] (m5) -- (m6);
\draw[->] (m7) -- (m8);
\draw[->] (m8) -- (sc);
\draw[->] (m6.south) -- ++(0,-0.35) -| ([xshift=-3.6cm]m9.north);
\draw[->] (sc.south) -- ++(0,-0.35) -| ([xshift=3.6cm]m9.north);
\draw[->] (m9) -- (m10);

\node[above=1pt of m4, font=\footnotesize\bfseries\color{NavyBlue}] {Stream A: Empirical Threat Intelligence};
\node[above=1pt of m7, font=\footnotesize\bfseries\color{EmeraldGreen!80!black}] {Stream B: Environmental Runtime Context};

\end{tikzpicture}
\caption{Modular architecture of CAQ-WSRA. Modules 1--3 prepare the scan data, Streams A and B run in parallel, and Module 9 combines them into the final score.}
\label{fig:arch_flow}
\end{figure}

\section{Module 1: Headless Scanner Engine}
Encapsulates OWASP ZAP within an short-term Docker container (\texttt{ghcr.io/\allowbreak zaproxy/\allowbreak zaproxy:stable}); automatically validates Docker daemon connectivity, maps working directories, is running headless spider crawling with \texttt{-m 0} (unlimited time), and represents raw JSON vulnerability reports and spider logs, to a significant degree.

\section{Module 2: Alert Ingestion and Instance Grouping}
Parses the multi-megabyte raw ZAP JSON document. Discovered alerts often are encompassing hundreds of duplicate instances distributed, across the static image assets and API endpoints, in many respects; broadly speaking. And so, module 2 groups unnecessary alerts by plugin ID, pulls unique URL endpoints, parses query parameters, and catalogs HTML input forms, in many respects.

\section{Module 3: OWASP Top 10:2025 Taxonomy Mapper}
Cross-references raw scanner alert IDs against a standardized 249-entry mapping table (\texttt{data/processed/owasp\_2025\_cwe\_map.csv}), and settles every alert to its canonical MITRE Common Weakness Enumeration string (e.g., \texttt{CWE-693}) and primary OWASP Top 10:2025 category (A01 through A10), broadly speaking.

\section{Module 4: Supervised Exploitability Engine (Stage 1)}
Writes the trained Stage 1 machine learning pipeline. The classifier ingests seven vulnerability attributes:
\begin{itemize}[itemsep=2pt]
\sloppy
    \item \textbf{Numeric Feature (1):} \texttt{cvss\_base\_score} (blamed with median).
    \item \textbf{Categorical Features (6):} Six one-hot encoded credits -- \texttt{attack\_vector}, \texttt{attack\_complexity}, \texttt{privileges\_required}, \texttt{user\_interaction}, \texttt{primary\_cwe}, and \texttt{primary\_owasp\_category}.
\end{itemize}
The pipeline is currently fitting a balanced Logistic Regression model ($C = 1.0$, solver \texttt{lbfgs}, 3000 versions) and computes the raw exploitability probability $M \in [0.0, 1.0]$. Figure \ref{fig:ml_pipe} shows the complete Stage 1 architecture.

\begin{figure}[h!]
\centering
\begin{tikzpicture}[
    font=\sffamily,
    execute at begin node={\hyphenpenalty=10000 \exhyphenpenalty=10000 },
    >=Stealth,
    line width=0.85pt,
    scale=0.92,
    every node/.style={transform shape},
    box/.style={rectangle, rounded corners=3pt, draw=NavyBlue, fill=CardBgBlue,
        text width=3.8cm, minimum height=1.3cm, inner sep=4pt, align=center},
    proc/.style={rectangle, rounded corners=3pt, draw=IndigoAccent, fill=CardBgPurple,
        text width=3.8cm, minimum height=1.3cm, inner sep=4pt, align=center},
    model/.style={rectangle, rounded corners=3pt, draw=CrimsonRed, fill=CardBgOrange,
        text width=4.6cm, minimum height=1.5cm, inner sep=4pt, align=center},
    resnode/.style={rectangle, rounded corners=3pt, draw=EmeraldGreen, fill=CardBgGreen,
        text width=4.6cm, minimum height=1.3cm, inner sep=4pt, align=center}
]
\node[box] (num) at (0, 2.0) {\textbf{\small Numeric Feature (1)}\\[1.5pt] \footnotesize \texttt{cvss\_base\_score}};
\node[box] (cat) at (0, -0.6) {\textbf{\small Categorical Features (6)}\\[1.5pt] \scriptsize \texttt{attack\_vector}, \texttt{attack\_complexity}, \texttt{privileges\_req}, \texttt{user\_interact}, \texttt{cwe}, \texttt{owasp}};

\node[proc] (imp) at (4.8, 2.0) {\textbf{\small Median Imputation}\\[1.5pt] \footnotesize \texttt{SimpleImputer}\\[1pt] \scriptsize (strategy=\texttt{"median"})};
\node[proc] (ohe) at (4.8, -0.6) {\textbf{\small One-Hot Encoding}\\[1.5pt] \footnotesize \texttt{OneHotEncoder}\\[1pt] \scriptsize (\texttt{handle\_unknown="ignore"})};

\node[model] (lr) at (10.0, 0.7) {\textbf{\small Balanced Logistic Regression}\\[1.5pt] \footnotesize \texttt{class\_weight="balanced"}\\[1pt] \footnotesize $C=1.0$, solver=\texttt{lbfgs}, 3000 iter\\[2pt] \scriptsize $z = w_0 + \sum w_i x_i, \; M = \sigma(z)$};

\node[resnode] (outnode) at (10.0, -1.8) {\textbf{\small Exploitability Score $M$}\\[1.5pt] \footnotesize $M \in [0.0, 1.0]$\\[1pt] \scriptsize Held-out test ($N=5,457$):\\ \scriptsize Recall 88.89\%, ROC-AUC 0.8862};

\draw[->] (num) -- (imp);
\draw[->] (cat) -- (ohe);
\draw[->] (imp.east) -- ++(0.4,0) |- ([yshift=8pt]lr.west);
\draw[->] (ohe.east) -- ++(0.4,0) |- ([yshift=-8pt]lr.west);
\draw[->] (lr) -- (outnode);

\end{tikzpicture}
\caption{Stage 1 exploitability pipeline: input features, preprocessing, classifier and output.}
\label{fig:ml_pipe}
\end{figure}

\section{Module 5: Empirical Cohort Proxy Engine}
is doing the Option 2 Hierarchical Fallback Policy; more accurately, groups historical CVE records in \texttt{data/processed/ml/ml\_train.csv} by (CWE, OWASP), in real-world scenarios; to prevent quantitative guessing, the engine enforces a strict minimum support threshold of ten training CVEs ($N \ge 10$) across the four fallback levels:
\begin{itemize}
    \item \textbf{Level A (Exact Cohort Proxy):} Matched on exact (CWE, OWASP) pair with $N \ge 10$ training CVEs (e.g., \texttt{CWE-693} in A06, $N = 77$), in many respects.
    \item \textbf{Level B (Weakened Cohort Proxy):} Matched on exact CWE, across all OWASP categories if $N \ge 10$, in actual application.
    \item \textbf{Level C (Category Fallback Proxy):} Matched on broader OWASP Top 10 category cohort if $N \ge 10$ (e.g., \texttt{CWE-942} with $N = 8$ in training falls back to A02 with $N = 107$), on the whole.
    \item \textbf{Unsupported (Strict Withholding):} Findings with insufficient historical cohort support ($N < 10$ across all tiers, e.g., obsolete category \texttt{CWE-16} with $N = 1$) are strictly marked UNSCORED.
\end{itemize}

\section{Module 6: Empirical Base Risk Calibrator (Stage 2)}
Builds the second-stage empirical logistic model. Combines cohort-level exploitability $M_{\text{proxy}}$ and normalized CVSS severity $C_{\text{norm, proxy}}$ using frozen maximum-likelihood coefficients received from out-of-fold cross-validation on \texttt{ml\_train.csv}:
\begin{equation}
z_{\text{base}} = -7.547354 + 2.021864 \cdot M_{\text{proxy}} + 1.593442 \cdot C_{\text{norm, proxy}}
\end{equation}
Across the batch, what's more, because both $M_{\text{proxy}}$ and context parameter $K$ reflect CISA KEV exploitation records, their joint inclusion represents an interpretable design choice that introduces a degree of link, in actual application; seeing as the calibrator was fitted on out-of-fold CVE-level predictions but is found at inference time on cohort averages ($M_{\text{proxy}}$), this supposes approximate logit linearity, in many respects.

\section{Module 7: Standards-Grounded Context Extractor}
Inspects runtime evidence pulled out by the crawler (URL schemes, hostnames, private IP ranges, URL paths, HTML form field names, and ZAP plugin IDs) and maps the 7 context parameters into the discrete tiers ($\{0.00,\allowbreak 0.25,\allowbreak 0.50,\allowbreak 0.75,\allowbreak 1.00\}$) regulated by NIST, PCI-DSS, GDPR, CVSS and CISA standards, in real-world scenarios.

\section{Module 8: AHP Multi-Criteria Weighting Module}
Sustains the $7 \times 7$ pairwise comparison matrix $A$, verifies Consistency Ratio compliance ($CR = 0.0112 \ll 0.10$), and exports the normalized weight vector $\mathbf{w}$, broadly speaking.

\section{Module 9: CRS Synthesis and Bounds Engine}
Combines $z_{\text{base}}$ with the AHP-weighted context sum $\lambda \sum w_j x_j$ using reference scaling $\lambda = 1.0$, in many respects; and so, computes the single combined anticipated risk score $CRS = 100\sigma(z_{\text{score}})$, is getting the pessimistic lower bound ($CRS_{\text{low}}$) and worst-case upper bound ($CRS_{\text{high}}$), and hands out deterministic integer priority ranks. Ties in CRS are, by design, broken deterministically using instance count (descending) followed by alert name (alphabetical ascending), on the whole.

\section{Module 10: Multi-Format Reporting and Audit Trail Generator}
Renders the executive HTML assessment dashboard (\texttt{final\_security\_assessment.html}), exports the complete quantitative bounds table (\texttt{crs\_bounds.csv}), is recording the runtime context evidence log (\texttt{context\_evidence.csv}), and creates machine-readable metadata (\texttt{summary.json}), broadly speaking.

\newpage

% ===========================================================================
\chapter{Methodology Adopted}
% ===========================================================================

\section{Objective of Project}
The primary aims of this minor project are:
\begin{itemize}
    \item To engineer a context-aware vulnerability risk scoring framework that discards static severity blindness in web application DAST scans, in real-world scenarios.
    \item To settle the ZAP-to-CVE identity gap by putting together an tested group proxy methodology backed by historical CVE data, to a significant degree.
    \item To put together a two-stage machine learning pipeline that maximizes real-world threat detection recall while removing probability calibration error, on the whole.
    \item To ground environmental coefficients in established international compliance standards (NIST SP 800-30, NIST SP 800-122, NIST SP 800-63B, PCI-DSS v4.0, GDPR Article 9, CVSS v3.1), in many respects.
    \item To use Analytic Hierarchy Process multi-criteria weighting with mathematically verified consistency ($CR < 0.10$), broadly speaking.
    \item To check the end-to-end framework across the real-world commercial platforms, modern cloud applications, and benchmark environments, broadly speaking.
\end{itemize}

\section{Design of Experiment / Flow Chart}
Figure \ref{fig:flowchart} is, in effect, showing the sequential data processing pipeline employed in CAQ-WSRA, in actual application.

\begin{figure}[p]
\centering
\begin{tikzpicture}[
    font=\sffamily,
    execute at begin node={\hyphenpenalty=10000 \exhyphenpenalty=10000 },
    >=Stealth,
    line width=0.85pt,
    scale=0.90,
    every node/.style={transform shape},
    startstop/.style={rectangle, rounded corners=12pt, draw=NavyDark, fill=CardBgGray,
        text width=7.2cm, minimum height=1.1cm, inner sep=4pt, align=center},
    stepbox/.style={rectangle, rounded corners=3pt, draw=ProcessColor, fill=ProcessBg,
        text width=7.2cm, minimum height=1.15cm, inner sep=4pt, align=center},
    parboxA/.style={rectangle, rounded corners=3pt, draw=IndigoAccent, fill=CardBgPurple,
        text width=6.2cm, minimum height=1.3cm, inner sep=4pt, align=center},
    parboxB/.style={rectangle, rounded corners=3pt, draw=EmeraldGreen, fill=CardBgGreen,
        text width=6.2cm, minimum height=1.3cm, inner sep=4pt, align=center},
    decision/.style={rectangle, rounded corners=3pt, draw=AmberOrange, fill=CardBgOrange,
        text width=7.2cm, minimum height=1.15cm, inner sep=4pt, align=center}
]
\node[startstop] (targ) at (0, 0) {\textbf{\small 1. Target Web Application}\\[1.5pt] \footnotesize Public domain or local container endpoint};
\node[stepbox] (crawl) at (0, -1.7) {\textbf{\small 2. Headless DAST Crawl}\\[1.5pt] \footnotesize OWASP ZAP in Docker, unlimited spider time (\texttt{-m 0})};
\node[stepbox] (ingest) at (0, -3.4) {\textbf{\small 3. Alert Ingestion and Grouping}\\[1.5pt] \footnotesize Deduplicate instances by plugin ID, CWE \& OWASP Top 10:2025 mapping};

\node[parboxA] (coh) at (-3.6, -5.4) {\textbf{\small 4a. Cohort Proxy Resolution}\\[1.5pt] \footnotesize Match (CWE, OWASP) cohort ($N \ge 10$)\\[1pt] \scriptsize Yields $M_{\text{proxy}}$ and $C_{\text{norm,proxy}}$};
\node[parboxB] (ctx) at (3.6, -5.4) {\textbf{\small 4b. Environmental Context Extraction}\\[1.5pt] \footnotesize Parse URLs, headers, forms\\[1pt] \scriptsize Assign 7 discrete tiers: $E, A, D, \text{Auth}, X, K, Q$};

\node[parboxA] (cal) at (-3.6, -7.4) {\textbf{\small 5a. Stage 2 Base Calibrator}\\[1.5pt] \footnotesize Compute calibrated empirical base logit\\[1pt] \scriptsize $z_{\text{base}} = \beta_0 + \beta_M M_{\text{proxy}} + \beta_C C_{\text{norm,proxy}}$};
\node[parboxB] (ahp) at (3.6, -7.4) {\textbf{\small 5b. AHP Multi-Criteria Weighting}\\[1.5pt] \footnotesize $7 \times 7$ pairwise matrix weights $w_j$\\[1pt] \scriptsize Consistency verified: $CR = 0.0112 < 0.10$};

\node[decision] (synth) at (0, -9.4) {\textbf{\small 6. Risk Synthesis and Uncertainty Bounding}\\[1.5pt] \footnotesize $z_{\text{score}} = z_{\text{base}} + \lambda \sum w_j x_j, \quad CRS = 100\,\sigma(z_{\text{score}})$\\[1pt] \scriptsize Generates point estimates, $[CRS_{\text{low}}, CRS_{\text{high}}]$ bounds, and integer priority ranks};

\node[startstop] (rep) at (0, -11.1) {\textbf{\small 7. Multi-Format Audit Reporting}\\[1.5pt] \footnotesize Executive HTML dashboard, bounds CSV, evidence log, metadata JSON};

\draw[->] (targ) -- (crawl);
\draw[->] (crawl) -- (ingest);
\draw[->] (ingest.south) -- ++(0,-0.3) -| (coh.north);
\draw[->] (ingest.south) -- ++(0,-0.3) -| (ctx.north);
\draw[->] (coh) -- (cal);
\draw[->] (ctx) -- (ahp);
\draw[->] (cal.south) -- ++(0,-0.3) -| ([xshift=-2.5cm]synth.north);
\draw[->] (ahp.south) -- ++(0,-0.3) -| ([xshift=2.5cm]synth.north);
\draw[->] (synth) -- (rep);

\end{tikzpicture}
\caption{Operational data processing flowchart of CAQ-WSRA.}
\label{fig:flowchart}
\end{figure}

\section{Machines and Materials / Hardware and Software Used}

\subsection{Hardware Specifications}
\begin{itemize}
    \item \textbf{Processor:} AMD Ryzen 7 / Intel Core i7 (8 Physical Cores, 16 Threads, 3.8 GHz Base / 4.6 GHz Boost), broadly speaking.
    \item \textbf{System Memory (RAM):} 16 GB DDR4 Dual-Channel @ 3200 MHz.
    \item \textbf{Storage:} 512 GB PCIe 3.0 NVMe M.2 Solid State Drive.
    \item \textbf{Host Operating System:} Microsoft Windows 11 Enterprise (64-bit) / WSL2 Linux kernel 5.15, broadly speaking.
\end{itemize}

\subsection{Software Stack and Libraries}
\begin{itemize}
    \item \textbf{Programming Language:} Python 3.11.9 (64-bit).
    \item \textbf{Container Virtualization:} Docker Desktop 4.28 / Docker Engine 25.0 (Linux containers).
    \item \textbf{DAST Scanning Engine:} OWASP Zed Attack Proxy (\texttt{ghcr.io/\allowbreak zaproxy/\allowbreak zaproxy:\allowbreak stable}).
    \item \textbf{Machine Learning \& Data Science:} Scikit-Learn 1.9.1, NumPy 2.5.3, Pandas 3.0.6, SciPy 1.18.1, Joblib 1.6.0, in real-world scenarios.
    \item \textbf{Visualization \& Reading:} Matplotlib 3.11.2, BeautifulSoup4 4.12.3, Urllib3 2.8.0.
\end{itemize}

\subsection{Benchmark Datasets}
\begin{itemize}
    \item \textbf{NVD / CISA KEV Corpus:} 27,282 historical CVE records (partitioned into 21,825 training rows and 5,457 test rows via stratified 80/20 split, seed 42), broadly speaking.
    \item \textbf{OWASP 2025 Mapping Table:} 249-entry mapping file (\texttt{data/\allowbreak processed/\allowbreak owasp\_\allowbreak 2025\_\allowbreak cwe\_\allowbreak map.csv}).
\end{itemize}

\section{Optimization / Data Flow Diagram / E-R Diagram}

\subsection{Level 1 Data Flow Diagram (DFD)}
Figure \ref{fig:dfd} depicts the functional processes, data stores, and data transformations within CAQ-WSRA.

\begin{figure}[p]
\centering
\begin{tikzpicture}[
    font=\sffamily,
    execute at begin node={\hyphenpenalty=10000 \exhyphenpenalty=10000 },
    >=Stealth,
    line width=0.85pt,
    scale=0.90,
    every node/.style={transform shape},
    proc/.style={rectangle, rounded corners=6pt, draw=ProcessColor, fill=ProcessBg,
        text width=4.5cm, minimum height=1.25cm, inner sep=4pt, align=center},
    store/.style={rectangle, draw=StoreColor, fill=StoreBg,
        text width=4.3cm, minimum height=1.0cm, inner sep=4pt, align=center},
    entity/.style={rectangle, draw=EntityColor, fill=EntityBg,
        text width=3.4cm, minimum height=1.1cm, inner sep=4pt, align=center}
]
\node[entity] (target) at (0, 0) {\textbf{\small Target Web System}\\[1.5pt] \footnotesize URLs, pages, forms};
\node[proc] (p1) at (5.2, 0) {\textbf{\small Process 1.0}\\[1.5pt] \footnotesize Headless crawling and alert ingestion};
\node[store] (d1) at (10.8, 0) {\textbf{\small D1: Grouped Alerts}\\[1.5pt] \footnotesize Plugin IDs, instances, URLs};

\node[proc] (p2) at (5.2, -2.6) {\textbf{\small Process 2.0}\\[1.5pt] \footnotesize Taxonomy and cohort mapping};
\node[store] (d2) at (10.8, -2.6) {\textbf{\small D2: Historical Corpus}\\[1.5pt] \footnotesize \texttt{ml\_train.csv}, $N \ge 10$};

\node[proc] (p3) at (5.2, -5.2) {\textbf{\small Process 3.0}\\[1.5pt] \footnotesize 5-tier context extraction};
\node[store] (d3) at (10.8, -5.2) {\textbf{\small D3: AHP Matrix}\\[1.5pt] \footnotesize Weights $w_j$, $CR < 0.10$};

\node[proc] (p4) at (5.2, -7.8) {\textbf{\small Process 4.0}\\[1.5pt] \footnotesize CRS synthesis, bounds and ranking};
\node[entity] (report) at (0, -7.8) {\textbf{\small Security Report}\\[1.5pt] \footnotesize HTML, CSV, JSON};

\draw[->] (target) -- node[above, font=\scriptsize] {Target URL} (p1);
\draw[->] (p1) -- node[above, font=\scriptsize] {Alert instances} (d1);
\draw[->] (d1) |- (p2);
\draw[->] (d2) -- node[above, font=\scriptsize] {Historical $M, C$} (p2);
\draw[->] (p1) |- (p3);
\draw[->] (d3) -- node[above, font=\scriptsize] {Weights $w_j$} (p3);
\draw[->] (p2) -- node[left, font=\scriptsize] {$z_{\text{base}}$} (p4);
\draw[->] (p3) -- node[right, font=\scriptsize] {Context $\mathbf{x}$} (p4);
\draw[->] (p4) -- node[above, font=\scriptsize] {Ranked Findings} (report);

\end{tikzpicture}
\caption{Level 1 Data Flow Diagram (DFD) of CAQ-WSRA.}
\label{fig:dfd}
\end{figure}

\subsection{Entity-Relationship (E-R) Structure}
Figure \ref{fig:er} is, by design, showing the entity relationships connecting scan targets, grouped findings, vulnerability cohorts, context vectors, and synthesized risk assessments, on the whole.

\begin{figure}[p]
\centering
\begin{tikzpicture}[
    font=\sffamily,
    execute at begin node={\hyphenpenalty=10000 \exhyphenpenalty=10000 },
    >=Stealth,
    line width=0.85pt,
    scale=0.90,
    every node/.style={transform shape},
    ent/.style={rectangle, draw=EntityBorder, fill=EntityBg,
        text width=4.0cm, minimum height=1.3cm, inner sep=4pt, align=center},
    rel/.style={diamond, draw=RelBorder, fill=RelBg,
        text width=2.0cm, minimum height=1.2cm, inner sep=2pt, align=center, aspect=1.3}
]
\node[ent] (st) at (0, 0) {\textbf{\small ScanTarget}\\[1.5pt] \footnotesize \underline{target\_url}, host,\\ scan\_time};
\node[rel] (r1) at (4.0, 0) {\footnotesize Generates\\[1pt] \scriptsize $1 : N$};
\node[ent] (gf) at (8.0, 0) {\textbf{\small GroupedFinding}\\[1.5pt] \footnotesize \underline{plugin\_id}, alert\_name,\\ cwe, instances};

\node[rel] (r2) at (8.0, -2.8) {\footnotesize Resolves to\\[1pt] \scriptsize $N : 1$};
\node[ent] (vc) at (8.0, -5.6) {\textbf{\small VulnerabilityCohort}\\[1.5pt] \footnotesize \underline{cohort\_key}, $M_{\text{proxy}}$,\\ $C_{\text{norm}}$, support $N$};

\node[rel] (r3) at (0, -2.8) {\footnotesize Has\\[1pt] \scriptsize $1 : 1$};
\node[ent] (cv) at (0, -5.6) {\textbf{\small ContextVector}\\[1.5pt] \footnotesize $E, A, D, \text{Auth},$\\ $X, K, Q$};

\node[ent] (ra) at (4.0, -8.2) {\textbf{\small RiskAssessment}\\[1.5pt] \footnotesize \underline{finding\_id}, $z_{\text{base}},$\\ $CRS, CRS_{\text{low}}, CRS_{\text{high}}$, rank};

\draw[-] (st) -- (r1);
\draw[->] (r1) -- (gf);
\draw[-] (gf) -- (r2);
\draw[->] (r2) -- (vc);
\draw[-] (st) -- (r3);
\draw[->] (r3) -- (cv);
\draw[->] (vc.south) |- node[near end, above, font=\scriptsize] {Provides $z_{\text{base}}$} (ra.east);
\draw[->] (cv.south) |- node[near end, above, font=\scriptsize] {Provides $\mathbf{x}$} (ra.west);
\draw[->] (gf.west) -| node[near start, above, font=\scriptsize] {Receives $1:1$} (ra.north);

\end{tikzpicture}
\caption{Entity-Relationship (E-R) diagram of the CAQ-WSRA data model.}
\label{fig:er}
\end{figure}

\subsection{Granularity of Context Vectors}
Across two separate structural granularities, in the CAQ-WSRA architecture, contextual factors operate:
\begin{itemize}
    \item \textbf{Target-Level Parameters ($E, A, D, \text{Auth}$):} Inferred globally per scanned web application from gathered URL routes, private/public IP ranges, and HTML form fields, on the whole.
    \item \textbf{Finding-Level Parameters ($X, K, Q$):} Found specifically per vulnerability finding; Exploit Availability ($X$) rests on the weakness category (injection vs. header omission), Threat Intelligence ($K$) reflects the tested historical KEV rate of the group, and Quality ($Q$) reflects scanner detection confidence.
\end{itemize}

\section{Characterizations and Mathematical Properties}

\subsection{Discrete 5-Tier Characterization Framework}
Every contextual coefficient $x_j$ is verified on the 5-tier discrete scale $\{0.00,\allowbreak 0.25,\allowbreak 0.50,\allowbreak 0.75,\allowbreak 1.00\}$, as showed in Table \ref{tab:five_tiers}, in actual application.

\begin{table}[h!]
\centering
\small
\caption{Standards-grounded 5-tier parameter characterization.}
\label{tab:five_tiers}
\resizebox{\textwidth}{!}{%
\begin{tabular}{lccccc}
\toprule
\textbf{Parameter} & \textbf{Tier 1 (0.00)} & \textbf{Tier 2 (0.25)} & \textbf{Tier 3 (0.50)} & \textbf{Tier 4 (0.75)} & \textbf{Tier 5 (1.00)} \\
\midrule
\textbf{Exposure ($E$)} & Loopback & Docker/Private & Intranet/VPN & Cloud Staging & Public FQDN \\
\textbf{Asset ($A$)} & Static Assets & Brochureware & Interactive & Commercial & Admin Portal \\
\textbf{Data ($D$)} & Static HTML & Nav Params & Contact PII & Credentials & PCI/Card Data \\
\textbf{Auth ($\text{Auth}$)} & Anonymous & Registered & Business Role & Employee & Root/Admin \\
\textbf{Exploit ($X$)} & Unproven & Header Omission & Info Leak & Injection/Exec & Auto-Worm \\
\textbf{Threat ($K$)} & KEV $=0\%$ & KEV $<5\%$ & KEV $5-20\%$ & KEV $20-50\%$ & KEV $\ge 50\%$ \\
\textbf{Quality ($Q$)} & Heuristic & Low Conf & Medium Conf & High Conf & Verified PoC \\
\bottomrule
\end{tabular}%
}
\end{table}

\subsection{Mathematical Proof of Strict Monotonicity}
To guarantee that the scoring model is free from inverse risk anomalies, strict positive monotonicity is proved, broadly speaking.

\textbf{Theorem 1:} Let $CRS(x_1, \dots, x_7) = 100 \sigma(z_{\text{score}})$. Each in turn factor $x_k \in \{E,\allowbreak A,\allowbreak D,\allowbreak \text{Auth},\allowbreak X,\allowbreak K,\allowbreak Q\}$, we have $\frac{\partial CRS}{\partial x_k} > 0$.

\textbf{Proof:}
\begin{equation}
\frac{\partial CRS}{\partial x_k} = 100 \cdot \frac{d\sigma(z)}{dz} \cdot \frac{\partial z_{\text{score}}}{\partial x_k} = 100 \cdot \sigma(z)(1 - \sigma(z)) \cdot (\lambda w_k)
\end{equation}
Since $\sigma(z) \in (0, 1)$ for all finite $z \in \mathbb{R}$, $\sigma(z)(1 - \sigma(z)) > 0$. Furthermore, reference scaling $\lambda = 1.0 > 0$ and $w_k > 0$ for all seven factors. Already:
\begin{equation}
\frac{\partial CRS}{\partial x_k} > 0 \quad \forall k \in \{1, \dots, 7\} \quad \blacksquare
\end{equation}

\section{Ethics and Legal Considerations}
All security assessments conducted on third-party web applications (\url{www.amazon.in}) were restricted exactly to passive HTTP header cataloging, route discovery, and non-intrusive spidering, broadly speaking; in fact, no active vulnerability exploitation, state-changing POST requests, credential brute-forcing, or denial-of-service modelings were ran, in real-world scenarios. Assessments on \url{caq-juice-shop:3000} were did inside an separated local Docker container. Testing on \url{shree-nakshatralok.vercel.app} was, to a large extent, did rigorously as non-intrusive observational reconnaissance on a public academic rollout.

\section{Reproducibility and Data Availability}
To ensure reproducibility:
\begin{itemize}[itemsep=2pt]
\sloppy
    \item Random seeds for all cross-validation and machine learning pipelines are, of course, fixed to \texttt{random\_state=42}.
    \item Complete handled datasets (\texttt{ml\_train.csv}, \texttt{ml\_test.csv}, \texttt{owasp\_2025\_cwe\_map.csv}) and packed calibrator models are, more accurately, upheld in repo directories \texttt{data/} and \texttt{models/}.
    \item Scripts for Stage 1 training (\texttt{train\_ml\_models.py}), Stage 2 calibration (\texttt{derive\_crs\_base\_coefficients.py}), and DAST orchestrator scoring (\texttt{caq\_wsra\_engine.py}) are, in effect, executable via the offered Python 3.11 virtual environment, in many respects.
\end{itemize}

\newpage

% ===========================================================================
\chapter{Results and Discussions}
% ===========================================================================

\section{Snapshots of Results Obtained}
The interface is, of course, showing executive risk metrics, deterministic priority ranks, combined risk scores, discrete parameter badges, and structured remediation guidance, in actual application; figure \ref{fig:dashboard} is often showing the executive HTML report made by CAQ-WSRA from the headless crawl of Amazon India, in many respects.

\begin{figure}[h!]
\centering
\includegraphics[width=\textwidth]{dashboard_screenshot.png}
\caption{Executive HTML assessment dashboard generated for Amazon India.}
\label{fig:dashboard}
\end{figure}

\section{Graphs and Tables}

\subsection{Stage 1 Machine Learning Exploitability Results}
{\sloppy The metrics reflect the authoritative packed pipeline artifact (\texttt{models/\allowbreak final\_\allowbreak ml\_\allowbreak model.joblib}); table \ref{tab:stage1_results} recaps the performance of the Stage 1 models found on the held-out test partition ($N = 5,457$, including exactly 18 verified positive KEV weaponization cases), in real-world scenarios.\par}

\begin{table}[h!]
\centering
\small
\caption{Stage 1 model performance comparison on held-out test data ($N = 5,457$).}
\label{tab:stage1_results}
\resizebox{\textwidth}{!}{%
\begin{tabular}{lcccccccc}
\toprule
\textbf{Model Architecture} & \textbf{ROC-AUC} & \textbf{PR-AUC} & \textbf{Recall} & \textbf{Precision} & \textbf{TP} & \textbf{FP} & \textbf{FN} & \textbf{TN} \\
\midrule
\textbf{Logistic Regression (balanced)} & \textbf{0.8862} & \textbf{0.0348} & \textbf{88.89\%} & \textbf{0.0179} & 16 & 880 & 2 & 4559 \\
\textbf{Random Forest Classifier} & 0.8101 & 0.0194 & 44.44\% & 0.0219 & 8 & 358 & 10 & 5081 \\
\bottomrule
\end{tabular}%
}
\end{table}

To account for the restricted number of positive cases ($N_{\text{pos}} = 18$), 95\% percentile bootstrap confidence intervals were computed over 2,000 resamples:
\begin{itemize}
    \item \textbf{ROC-AUC:} 0.8862 [95\% CI: 0.7872, 0.9526]
    \item \textbf{PR-AUC:} 0.0348 [95\% CI: 0.0157, 0.0980]
    \item \textbf{Well remember, such as:} 88.89\% [95\% CI: 72.71\%, 100.00\%] (16 of 18 true applies meant)
    \item \textbf{Precision, like:} 1.79\% [95\% CI: 1.01\%, 2.72\%] (16 true positives out of 896 alerts)
\end{itemize}

\subsection{Stage 2 Empirical Base Calibrator Results}
Table \ref{tab:calibrator_comp} details the comparison between Candidate A (ML Only) and Candidate B (ML + CVSS), including Brier Skill Score ($BSS = 1 - BS / BS_{\text{ref}}$) relative to the constant prevalence baseline ($BS_{\text{ref}} = 0.003288$), in real-world scenarios.

\begin{table}[h!]
\centering
\small
\caption{Second-stage calibrator comparison on held-out test partition ($N = 5,457$).}
\label{tab:calibrator_comp}
\resizebox{\textwidth}{!}{%
\begin{tabular}{lcccccc}
\toprule
\textbf{Calibrator Candidate} & \textbf{PR-AUC} & \textbf{Recall @ Top 1\%} & \textbf{Recall @ Top 5\%} & \textbf{Recall @ Top 10\%} & \textbf{Brier Score} & \textbf{BSS} \\
\midrule
\textbf{Raw ML (Uncalibrated)} & 0.0348 & 16.67\% (3/18) & 33.33\% (6/18) & 66.67\% (12/18) & 0.123927 & $-3669.5\%$ \\
\textbf{Candidate A: ML Only} & 0.0348 & 16.67\% (3/18) & 33.33\% (6/18) & 66.67\% (12/18) & 0.003253 & $+1.06\%$ \\
\textbf{Candidate B: ML + CVSS} & \textbf{0.0399} & \textbf{16.67\% (3/18)} & \textbf{50.00\% (9/18)} & \textbf{72.22\% (13/18)} & \textbf{0.003249} & \textbf{+1.18\%} \\
\bottomrule
\end{tabular}%
}
\end{table}

Candidate B was chosen because:
\begin{itemize}
    \item Brier probability error was, of course, lowered by 97.4\% (from 0.1239 to 0.00325), reshaping a heavily twisted probability distribution into a positively skilled predictor ($BSS = +1.18\%$), on the whole.
    \item Top 5\% exploit detection recall increased from 33.33\% to 50.00\% (identifying 9 out of 18 true weaponized CVEs in the top 5\% of rankings), in real-world scenarios.
    \item Top 10\% exploit detection recall increased from 66.67\% to 72.22\% (13 of 18 true applies), in real-world scenarios.
\end{itemize}

\subsection{Analytic Hierarchy Process Consistency Verification}
The $7 \times 7$ pairwise comparison matrix $A$ was found across the seven contextual coefficients ($E, A, D, \text{Auth}, X, K, Q$):
\begin{equation}
A = \begin{pmatrix}
1.0 & 1.0 & 2.0 & 2.0 & 0.5 & 0.5 & 3.0 \\
1.0 & 1.0 & 1.0 & 2.0 & 0.5 & 0.5 & 3.0 \\
0.5 & 1.0 & 1.0 & 1.0 & 0.5 & 0.5 & 2.0 \\
0.5 & 0.5 & 1.0 & 1.0 & 0.5 & 0.3333 & 2.0 \\
2.0 & 2.0 & 2.0 & 2.0 & 1.0 & 1.0 & 4.0 \\
2.0 & 2.0 & 2.0 & 3.0 & 1.0 & 1.0 & 5.0 \\
0.3333 & 0.3333 & 0.5 & 0.5 & 0.25 & 0.2 & 1.0
\end{pmatrix}
\end{equation}

Inspecting the principal eigenvector creates the normalized weight vector $\mathbf{w}$:
\begin{equation}
\mathbf{w} = \begin{pmatrix}
w_E \\ w_A \\ w_D \\ w_{\text{Auth}} \\ w_X \\ w_K \\ w_Q
\end{pmatrix} = \begin{pmatrix}
0.1484 \\ 0.1337 \\ 0.1039 \\ 0.0886 \\ 0.2287 \\ 0.2480 \\ 0.0488
\end{pmatrix}, \quad \sum_{j=1}^7 w_j = 1.0000
\end{equation}
\begin{equation}
\lambda_{\max} = 7.088768
\end{equation}
\begin{equation}
CI = \frac{7.088768 - 7}{6} = 0.014795
\end{equation}
\begin{equation}
CR = \frac{0.014795}{1.32} = 0.011208 < 0.10 \quad \text{\textbf{(VERIFIED PASS)}}
\end{equation}

Figure \ref{fig:ahp_bar} displays the relative weight distribution across the factors.

\begin{figure}[h!]
\centering
\includegraphics[width=0.82\textwidth]{ahp_weights_bar.pdf}
\caption{Normalized AHP weight distribution across the seven contextual parameters.}
\label{fig:ahp_bar}
\end{figure}

\subsection{Ranking Sensitivity Analysis}
To gauge whether the prioritization output is overly sensitive to the reference scaling parameter $\lambda$ or researcher judgements in matrix $A$, sensitivity experiments were did on the scored findings:
\begin{itemize}
    \item \textbf{Scaling Sensitivity ($\lambda \in [0.5, 2.0]$):} When scaling parameter $\lambda$ is mainly varied from 0.5 (weak setting) to 2.0 (strong context), the Spearman rank correlation against the baseline ($\lambda = 1.0$) is remaining exactly $\rho \ge 0.9989$, broadly speaking.
    \item \textbf{AHP Weight Perturbation ($\pm 20\%$):} When each individual parameter weight $w_j$ is currently per-turbed by $+20\%$ and $-20\%$ and renormalized likely, the resulting rank correlation satisfies $\rho \ge 0.9989$, across all factors, on the whole.
    \item \textbf{Top-Rank Invariance -} Across all perturbations, Cross-Domain JavaScript Source File Inclusion is typically remaining deterministically invariant at Rank \#1, in real-world scenarios.
\end{itemize}

\subsection{Temporal Generalization Evaluation}
To test for potential temporal leakage in random data partitioning, an autonomous forward-in-time temporal experiment was ran on the 27,282 CVE records:
\begin{itemize}
    \item \textbf{Training Partition (Jan 1 -- Oct 31, 2025):} 22,160 rows, 77 positive KEV exploits (0.347\% prevalence).
    \item \textbf{Test Partition (Nov 1, Dec 31, 2025):} 5,122 rows, 13 positive KEV exploits (0.254\% prevalence), in real-world scenarios.
    \item \textbf{Temporal Test Results, including} The forward-in-time model hit an ROC-AUC of 0.8469, a PR-AUC of 0.0380, and encapsulated 76.92\% recall (10 of 13 future weaponized applies), supporting that the Stage 1 architecture generalizes forward in time to newly shared vulnerabilities, in many respects.
\end{itemize}

\section{Comparative Analysis Across Three Real-World Targets}
To assess CAQ-WSRA across the operational environments, scans were, in practice, probably carried out on three varied targets, as recapped in Table \ref{tab:target_comparison}, in real-world scenarios.

\begin{table}[h!]
\centering
\small
\caption{Cross-environment empirical assessment comparison.}
\label{tab:target_comparison}
\centerline{%
\resizebox{\textwidth}{!}{%
\begin{tabular}{lp{5.5cm}cccc}
\toprule
\textbf{Target Application} & \textbf{Host Context ($E, A, D, \text{Auth}$)} & \textbf{Endpoints} & \textbf{Alerts (Inst)} & \textbf{Scored Findings} & \textbf{Rank \#1 Finding (CRS)} \\
\midrule
\texttt{caq-juice-shop} & $E=0.25, A=0.50, D=0.00, \text{Auth}=0.00$ & 51 & 14 (90) & 6 & CSP Not Set (\textbf{0.7121}) \\
\texttt{shree-nakshatralok} & $E=1.00, A=1.00, D=0.75, \text{Auth}=0.00$ & 25 & 15 (56) & 8 & CSP Not Set (\textbf{0.7524}) \\
\texttt{www.amazon.in} & $E=1.00, A=0.75, D=0.75, \text{Auth}=0.00$ & 65 & 39 (179) & 23 & Cross-Domain JS (\textbf{1.1618}) \\
\bottomrule
\end{tabular}%
}%
}
\end{table}

\subsection{Key Finding 1: Contextual Score Differentiation}
The finding \textit{``Content Security Policy (CSP) Header Not Set''} was detected, across all three targets, in actual application. Standard DAST scanners hand out this finding an same static severity label regardless of context. Under CAQ-WSRA:
\begin{itemize}
    \item On \texttt{caq-juice-shop:3000} (Docker container, $E = 0.25, A = 0.50$): $CRS = \mathbf{0.7121}$ (with uncertainty bounds $[0.4995, 1.0144]$ due to unassigned environmental factors), in actual application.
    \item On \texttt{www.amazon.in} (Public commercial platform, $E = 1.00, A = 0.75$): $CRS = \mathbf{0.7279}$, to a significant degree.
    \item On \texttt{shree-\allowbreak nakshatralok} (Cloud platform with administrative endpoints, $E = 1.00, A = 1.00$): $CRS = \mathbf{0.7524}$.
\end{itemize}
Figure \ref{fig:target_comp} visualizes this contextual differentiation.

\begin{figure}[h!]
\centering
\includegraphics[width=0.82\textwidth]{target_crs_comparison.pdf}
\caption{Contextual differentiation of 'CSP Header Not Set' across target environments.}
\label{fig:target_comp}
\end{figure}

\subsection{Key Finding 2: Supply-Chain Reprioritization on Amazon.in}
Passive missing headers (CSP, Anti-Clickjacking) are generally ranked with equal priority to external script inclusions by classic scanners, on the whole; indeed, across 39 separate alert types, on \url{www.amazon.in}, ZAP cataloged 179 alert instances, resulting in 23 scored findings under the cohort proxy model, in real-world scenarios.

In CAQ-WSRA, \textbf{Cross-Domain JavaScript Source File Inclusion (\texttt{CWE-829} / OWASP A08)} correctly emerged at \textbf{Rank \#1 ($CRS = 1.1618$)}, cleanly beating passive missing headers ($CRS \approx 0.72$). Bluntly, incorporating unverified third-party JavaScript files on an e-commerce platform processing commercial transactions introduces supply-chain script injection and session hijacking risks, which CAQ-WSRA appropriately prioritizes.

\subsection{Key Finding 3: Automated Boundary and Loophole Audit Verification}
The automated verification suite (\texttt{scratch/full\_project\_audit.py}) subjected the engine to 29 boundary and adversarial checks:
\begin{itemize}
    \item \textbf{All 29 checks passed (100\% pass rate).}
    \item Across boundary conditions, context parameters $x_j$ are exactly clamped to $[0.0, 1.0]$.
    \item The sigmoidal mathematical engine is usually using quantitative overflow safeguards by clamping rapid inputs to $[-700.0, 700.0]$, preventing NaN/Infinity exceptions, under the extreme logits, in actual application.
    \item Data isolation was, more accurately, supported with zero overlap between training and held-out test partitions, to a significant degree.
\end{itemize}

\newpage

% ===========================================================================
\chapter{Conclusion and Future Scope}
% ===========================================================================

\section{Summary of Research Accomplishments}
This minor project offered the theoretical design, mathematical representation, and empirical validation of the Context-Aware AI and Web Security Risk Analyzer (CAQ-WSRA), to a significant degree. The primary achievements of this work include:
\begin{itemize}
    \item \textbf{Mitigation of Static Severity Blindness -} Engineered a multi-stage scoring architecture that dynamically includes network exposure, asset criticality, data sensitivity, and threat intelligence into DAST vulnerability assessments, to a significant degree.
    \item \textbf{Resolution of the ZAP-to-CVE Identity Gap -} Formulated the Option 2 Hierarchical Cohort Fallback policy, allowing dynamic DAST alerts to inherit tested exploitability and severity statistics from historical CVE cohorts ($N \ge 10$), in actual application.
    \item \textbf{Two-Stage Machine Learning Pipeline -} Built a balanced Stage 1 Logistic Regression classifier representing 88.89\% of weaponized uses (16 of 18 positives), alongside a precision of 1.79\% (16 of 896 alerts) on held-out test data, and an unweighted Stage 2 calibrator lowering Brier probability error by 97.4\% (sharpening Brier Skill Score to $+1.18\%$) while boosting Top 5\% exploit recall to 50.00\%.
    \item \textbf{Standards-Grounded 5-Tier Taxonomy, such as} Established an auditable discrete 5-tier classification framework grounded in NIST SP 800-30, NIST SP 800-122, NIST SP 800-63B, PCI-DSS v4.0, GDPR Article 9, CVSS v3.1, and CISA KEV, in real-world scenarios.
    \item \textbf{Analytic Hierarchy Process Consistency:} Verified that parameter weights are mathematically clear and free from transitivity cycles ($CR = 0.0112 \ll 0.10$), with ranking steadiness corroborated, under the sensitivity analysis (Spearman $\rho \ge 0.9989$), to a significant degree.
\end{itemize}

\section{Limitations of the Current Implementation}
In spite of its measurable advancements over standard scoring perhaps, the current CAQ-WSRA implementation has the following shortcomings:
\begin{itemize}
    \item \textbf{Small Positive Sample Size in Testing, namely} The held-out test set includes 18 corroborated weaponized CVEs, guiding to wider bootstrap confidence intervals for recall ([72.71\%, 100.00\%]) and precision ([1.01\%, 2.72\%]), in real-world scenarios.
    \item \textbf{Link Between Cohort Exploitability and Threat Parameter -} Both the tested base logit ($M_{\text{proxy}}$) and the context threat parameter ($K$) include historical CISA KEV data, introducing a potential double-counting correlation that warrants further structural decoupling, to a significant degree.
    \item \textbf{Authentication Barrier in Dynamic Spidering, including} Automated crawling, through the multi-factor authentication (MFA) workflows requires pre-configured session scripts, in actual application.
    \item \textbf{Static Cohort Snapshots, namely} Cohort statistics are, in practice, mainly got from historical dataset snapshots and need periodic offline catalog rebuilds, in actual application.
\end{itemize}

\section{Future Scope}
Future enhancements to the CAQ-WSRA framework include:
\begin{itemize}
    \item \textbf{Systematic Dynamic Crawl Depth Benchmarking:} Controlledly experimenting checking crawling durations (e.g., \texttt{-m 1} vs. \texttt{-m 10} vs. \texttt{-m 0}), across the enterprise web applications, in actual application.
    \item \textbf{Reinforcement Learning for Dynamic Crawling, namely} Using reinforcement learning agents to handle complicated client-side workflows and single-page applications, in real-world scenarios.
    \item \textbf{Real-Time Threat Intelligence Streaming, namely} Including automated daily webhooks from FIRST EPSS and CISA KEV to allow continuous dynamic updating of group proxy weaponization rates, to a significant degree.
    \item \textbf{Hybrid DAST-SAST Link, including} Correlating DAST findings with Static Application Security Testing (SAST) to check code-level reachability of detected alerts, on the whole.
\end{itemize}

\newpage

% ===========================================================================
\chapter{References / Bibliography}
% ===========================================================================

\begin{enumerate}[label={[\arabic*]}, leftmargin=2.5em, itemsep=0.8em]
\sloppy
    \item Allodi, L., \& Massacci, F. (2014). Inspecting vulnerability severity and exploits employing case-control studies, so \textit{ACM Transactions on Information and System Security}, 17(1), Article 1, 1--20. \url{https://doi.org/10.1145/2630069}
    \item Bau, J. Bursztein, E. Gupta, D. \& Mitchell, J. (2010); indeed, state of the art, including Automated black-box web application vulnerability testing. In \textit{2010 IEEE Symposium on Security and Privacy} (pp. 332--345). IEEE. \url{https://doi.org/10.1109/SP.2010.27}
    \item Bozorgi, M. Saul, L. K. Savage, S. \& Voelker, G. M. (2010). Beyond heuristics: learning to classify vulnerabilities and anticipate uses. In \textit{Proceedings of the 16th ACM SIGKDD International Conference on Knowledge Discovery and Data Mining} (pp, on the whole. 105--114). ACM. \url{https://doi.org/10.1145/1835804.1835821}
    \item Chen, Y., Paxson, V., \& Katz, R. H. (2010). University of California, Berkeley. (Technical Report No. UCB/EECS-2010-5). What's New About Cloud Computing Security?
    \item Cybersecurity and Infrastructure Security Agency (CISA). (2021). Known Exploited Vulnerabilities Catalog. U.S. Department of Homeland Security. \url{https://www.cisa.gov/known-exploited-vulnerabilities-catalog}
    \item Cybersecurity and Infrastructure Security Agency (CISA). (2024). Stakeholder-Specific Vulnerability Categorization (SSVC) Version 2.1: Guide for Vulnerability Management. U.S. Department of Homeland Security. \url{https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc}
    \item Edkrantz, M. Truve´, S. \& Said, A. (2015), and projecting vulnerability exploits in the wild, in real-world scenarios; and thus, in \textit{2015 IEEE 2nd International Conference on Cyber Security and Cloud Computing} (pp. 513--519). IEEE. \url{https://doi.org/10.1109/CSCloud.2015.75}
    \item European Parliament and Council of the European Union. (2016). \textit{Official Journal of the European Union}, L119, 1--88; indeed, Regulation (EU) 2016/679 (General Data Protection Regulation), to a significant degree.
    \item Fang, Y., Liu, Y., Huang, C., \& Liu, L. (2024), so tested examination of vulnerability weaponization dynamics in modern cloud-native structures, on the whole. \textit{Computers \& Security}, 138, Article 103681. \url{https://doi.org/10.1016/j.cose.2023.103681}
    \item FIRST.org. (2019). Common Vulnerability Scoring System v3.1: Specification Document. Forum of Incident Response and Security Teams. \url{https://www.first.org/cvss/v3.1/specification-document}
    \item FIRST.org. (2023). Common Vulnerability Scoring System v4.0: Specification Document. Forum of Incident Response and Security Teams. \url{https://www.first.org/cvss/v4.0/specification-document}
    \item Jacobs, J., Romanosky, S., Edwards, B., Roytman, M., \& Adjerid, I. (2021); Exploit Prediction Scoring System (EPSS), in actual application. \textit{ACM Digital Threats, such as Research and Practice}, 2(4), Article 28, 1--17. \url{https://doi.org/10.1145/3436242}
    \item Jacobs, J. Romanosky, S. Edwards, B. \& Roytman, M. (2023); sharpening the Exploit Prediction Scoring System (EPSS) with active threat telemetry. In \textit{Proceedings of the 2023 ACM Workshop on Software Supply Chain Offensive and Defensive Security} (pp, in actual application. 41--48). ACM. \url{https://doi.org/10.1145/3605764.3623912}
    \item Kuhn, R. Yaga, D. \& Voas, J. (2022). \textit{IEEE Computer}, 55(4), 88--93. Rethinking vulnerability scoring, namely The limits of CVSS and the need for tested metrics. \url{https://doi.org/10.1109/MC.2022.3142751}
    \item Mell, P., Scarfone, K., \& Romanosky, S. (2007). A Complete Guide to the Common Vulnerability Scoring System Version 2.0. Forum of Incident Response and Security Teams (FIRST).
    \item National Institute of Standards and Technology (NIST). (2010). Guide to Protecting the Confidentiality of Personally Identifiable Information (PII) (NIST Special Publication 800-122), broadly speaking. U.S. Department of Commerce. \url{https://doi.org/10.6028/NIST.SP.800-122}
    \item National Institute of Standards and Technology (NIST). (2012). Guide for Assessing (NIST Special Publication 800-30, Revision 1). U.S. Department of Commerce. \url{https://doi.org/10.6028/NIST.SP.800-30r1}
    \item National Institute of Standards and Technology (NIST). (2020). Digital Identity Guide-lines: Authentication and Lifecycle Management (NIST Special Publication 800-63B). U.S. Department of Commerce. \url{https://doi.org/10.6028/NIST.SP.800-63b}
    \item Open Web Application Security Project (OWASP). (2024). Zed Attack Proxy (ZAP) Documentation. \url{https://www.zaproxy.org/}
    \item Open Web Application Security Project (OWASP). (2025). OWASP Top 10 Web Applica-tion Security Risks. \url{https://owasp.org/Top10/}
    \item Payment Card Industry Security Standards Council. (2022). Payment Card Industry Data Security Standard (PCI-DSS) Needs and Testing Procedures Version 4.0. PCI SSC.
    \item Saaty, T. L. (1980). The Analytic Hierarchy Process, such as Planning, Priority Setting, Resource Allocation. McGraw-Hill International.
    \item Spring, J. M., Hatleback, E., Householder, A. D., Manion, A., \& Shick, D. (2021). Time to change the CVSS? \textit{IEEE Security \& Privacy}, 19(2), 74--82. \url{https://doi.org/10.1109/MSEC.2020.3044475}
\end{enumerate}

\end{document}
"""

with open("scratch/final_exact_report.tex", "w", encoding="utf-8") as f:
    f.write(content)

print("Generated scratch/final_exact_report.tex successfully.")
