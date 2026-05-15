# 🔐 LLM-Mastery-AI-Security Project Objectives

## Project Overview

This repository contains 30 advanced AI Security, Local LLM, RAG, Prompt Injection Protection, Vector Attack Detection, and Cybersecurity Projects using Python.

---

## File-by-File Objectives

### 🔍 **PROJECT 01 - Log Cleaner**

#### **File:** `project_01_log_cleaner.py`

**Objective:** Log Sanitization & Pattern Normalization Engine

Cleans and normalizes security logs by:

- Removing sensitive IP addresses and replacing them with standardized tokens (`<ip>`)
- Detecting and categorizing security threats (injection attacks, auth attacks, prompt abuse, reconnaissance)
- Scoring threat severity based on pattern matches and keyword presence
- Maintaining threat history and statistics counter for analytics
- Normalizing log entries for consistent analysis across different sources

---

### 🎯 **PROJECT 02 - Threat Detector**

#### **File:** `project_02_threat_detector.py`

**Objective:** Core Threat Detection System

Detects various threat patterns in security logs:

- Identifies prompt injection attacks, SQL injection, brute force attempts, and data exfiltration
- Assigns severity weights to different threat categories
- Maintains threat graphs to track relationships between entities (users, IPs, attack types)
- Scores threats based on keyword frequency and severity weights
- Builds frequency analytics to understand threat patterns over time

---

### 🛡️ **PROJECT 03 - Prompt Injection Guard**

#### **File:** `project_03_prompt_injection_guard.py`

**Objective:** Prompt Injection Attack Detection & Prevention

Protects LLM systems from prompt injection attacks by:

- Detecting injection patterns (ignore previous instructions, jailbreak attempts, bypass restrictions)
- Identifying sensitive data access attempts and privilege escalation attacks
- Implementing hash-based detection for attack signatures
- Scoring injection risks with multi-factor analysis
- Maintaining attack history and temporal patterns (cooldown tracking)
- Blocking high-risk prompts before they reach the LLM

---

### 🚨 **PROJECT 04 - SQL Injection Firewall**

#### **File:** `project_04_sql_injection_firewall.py`

**Objective:** SQL Injection Prevention Firewall

Protects databases from SQL injection attacks by:

- Detecting authentication bypass patterns (`' OR 1=1 --`, `admin' --`)
- Identifying data extraction attempts (UNION SELECT, password queries)
- Blocking destructive queries (DROP TABLE, DELETE FROM, TRUNCATE)
- Recognizing SQL comment patterns used to hide malicious code
- Scoring query risk based on pattern severity and type
- Preventing execution of dangerous SQL statements

---

### 🔐 **PROJECT 05 - Brute Force Detector**

#### **File:** `project_05_bruteforce_detector.py`

**Objective:** Brute Force Attack Detection & Blocking

Detects and blocks brute force authentication attacks by:

- Monitoring failed login attempts from any IP address
- Extracting attacker IPs using regex pattern matching
- Maintaining a time-windowed activity queue for each source
- Auto-blocking IPs that exceed the failure threshold
- Generating security alerts when brute force patterns detected
- Implementing configurable thresholds and time intervals

---

### 🌐 **PROJECT 06 - IP Anomaly Engine**

#### **File:** `project_06_ip_anomaly_engine.py`

**Objective:** IP Anomaly Detection Using Isolation Forest

Detects anomalous IP behavior patterns using machine learning:

- Builds Merkle tree structures for cryptographic verification of logs
- Maintains distributed nodes (A, B, C) with traffic queues
- Uses Isolation Forest unsupervised ML to detect statistical anomalies
- Calculates anomaly scores for network traffic patterns
- Implements trust scoring for IP reputation
- Provides cryptographic proof of anomaly detection

---

### ⛓️ **PROJECT 07 - Log Hashing System**

#### **File:** `project_07_log_hashing_system.py`

**Objective:** Secure Log Chain Integrity Verification

Ensures log integrity using HMAC-based hash chaining:

- Creates secure log entries with cryptographic signatures
- Implements hash chaining where each entry references the previous hash
- Detects tampered log entries by verifying hash chains
- Identifies broken links in the security log chain
- Validates log data authenticity using secret keys
- Maintains immutable audit trails for compliance

---

### 📊 **PROJECT 08 - Security Scoring Engine**

#### **File:** `project_08_security_scoring_engine.py`

**Objective:** Real-Time Security Risk Scoring

Calculates dynamic security risk scores using:

- Event-based risk accumulation (failed logins, unauthorized access, attacks)
- Keyword-weighted scoring (breach, exploit, malware, etc.)
- Time-decay logic (recent events = higher risk)
- Trust score calculation (inverse of risk)
- Multi-factor severity assessment
- Time-windowed scoring for trending analysis

---

### 💾 **PROJECT 09 - Attack Memory DB**

#### **File:** `project_09_attack_memory_db.py`

**Objective:** Attack Intelligence Database & Pattern Memory

Maintains historical attack patterns and attacker intelligence:

- Logs attacks with attacker ID, attack type, and severity
- Calculates per-attacker risk scores based on historical activity
- Implements time-decay for attack relevance (recent = more dangerous)
- Detects repeat offenders and escalating attack patterns
- Tracks severity escalation over time
- Generates attacker risk profiles for proactive blocking

---

### ⏱️ **PROJECT 10 - Rate Limiter**

#### **File:** `project_10_rate_limiter.py`

**Objective:** Request Rate Limiting & Temporal Blocking

Prevents abuse through request rate limiting:

- Tracks requests per user in time windows
- Enforces maximum request thresholds
- Implements temporary blocking when limits exceeded
- Uses deque-based sliding window for efficiency
- Provides request status and remaining quota information
- Configurable window size and block duration

---

### 🧸 **PROJECT 11 - Ollama Chatbot**

#### **File:** `project_11_ollama_chatbot.py`

**Objective:** Secure Ollama LLM Interface with Safety Checks

Creates a secure chatbot using local Ollama LLM with:

- API key authentication and rate limiting
- Keyword blocking for malicious terms (hack, exploit, sql, rm -rf, malware)
- Injection pattern detection (ignore instructions, act as, reveal data)
- User risk tracking and cumulative threat assessment
- Maintains chat history with security metadata
- Blocks unsafe inputs before LLM processing

---

### 🏗️ **PROJECT 12 - Local LLM Interface**

#### **File:** `project_12_local_llm_interface.py`

**Objective:** Hardened Local LLM Interface with Security Layers

Provides a secure wrapper around local LLM systems:

- API authentication with security tokens
- Comprehensive keyword and pattern-based filtering
- Injection pattern recognition (jailbreak, system prompt, bypass)
- User risk scoring and cumulative threat tracking
- Rate limiting with request queuing
- Maintains sanitized chat history

---

### 🚀 **PROJECT 13 - LLM Security Filter**

#### **File:** `project_13_llm_security_filter.py`

**Objective:** LLM Input Security Filter

Validates and filters prompts before LLM processing:

- Blocks dangerous keywords (hack, exploit, sql, malware, ddos, attack)
- Detects injection patterns (ignore instructions, jailbreak, reveal data)
- Calculates prompt risk scores (0-100)
- Tracks user-specific risk profiles
- Maintains security event logs
- Provides detailed threat reason reporting

---

### 📍 **PROJECT 14 - RAG Security Filter**

#### **File:** `project_14_rag_security_filter.py`

**Objective:** RAG (Retrieval-Augmented Generation) Security Filter

Secures RAG systems with embedded knowledge base:

- Filters prompts against malicious keywords and patterns
- Maintains a secure knowledge base for safe information retrieval
- Sanitizes retrieved content before returning to user
- Prevents injection attacks on RAG queries
- Checks both input prompts and retrieved documents
- Implements semantic-aware security filtering

---

### 💱 **PROJECT 15 - Vector Attack Detector**

#### **File:** `project_15_vector_attack_detector.py`

**Objective:** Vector-Based Attack Detection Using Cosine Similarity

Detects behavioral anomalies using vector mathematics:

- Builds feature vectors from request data (failed logins, injections, requests, keywords)
- Calculates cosine similarity between user vectors and attack patterns
- Learns user behavior profiles over time through vector averaging
- Detects deviations from baseline behavior patterns
- Scores attacks based on vector distance to known attack patterns
- Maintains user behavioral profiles for anomaly detection

---

### 🔥 **PROJECT 16 - AI Firewall Core**

#### **File:** `project_16_ai_firewall_core.py`

**Objective:** Enterprise-Grade AI Firewall with Real-Time Packet Inspection

Production-style firewall monitoring core featuring:

- Real-time packet inspection and analysis
- Threat intelligence scoring systems
- Behavioral anomaly detection
- IP reputation analysis
- Adaptive blocking engine
- Secure cryptographic logging
- Enterprise-scale architecture with threading

---

### 📋 **PROJECT 17 - Real-Time Log Stream**

#### **File:** `project_17_realtime_log_stream.py`

**Objective:** Real-Time Log Streaming Engine for SOC

Provides streaming log infrastructure for SOC operations:

- Server-Sent Events (SSE) for real-time log streaming
- Thread-safe event system with lock protection
- Filterable REST API for log querying (`/logs?level=ERROR`)
- Health endpoint for system monitoring
- Deque-based circular buffer for efficient memory usage
- SOC-friendly architecture for SIEM integration

---

### 🗑️ **PROJECT 18 - SIEM Simulator**

#### **File:** `project_18_siem_simulator.py`

**Objective:** SIEM (Security Information & Event Management) Simulator

Simulates enterprise SIEM system functionality:

- Ingests logs from multiple sources
- Normalizes security events into standard format
- Applies correlation rules to detect patterns
- Detects anomalies using scoring engine
- Generates SOC-style alerts
- Provides REST API for event querying
- Maintains in-memory event lake for analytics

---

### 🔔 **PROJECT 19 - Alert System**

#### **File:** `project_19_alert_system.py`

**Objective:** Intelligent Enterprise Alert System

Generates and manages security alerts intelligently:

- Consumes events from multiple sources
- Applies rule-based and heuristic alerting logic
- Classifies alerts by severity level
- Deduplicates repeated alerts to prevent alert fatigue
- Implements rate limiting for alert storms
- Supports multi-channel notifications (console, email, webhook simulation)
- Maintains alert history for incident tracking

---

### 📈 **PROJECT 20 - Security Dashboard Data**

#### **File:** `project_20_security_dashboard_data.py`

**Objective:** SOC Security Dashboard Data Engine

Provides backend data aggregation for SOC dashboards:

- Aggregates security metrics from logs, SIEM, and alerts
- Calculates real-time KPIs (Threat Score, Active Attacks, Blocked IPs)
- Maintains time-series security data
- Provides REST API for dashboard consumption
- Simulates enterprise SOC metrics layer
- Enables visualization in Grafana or custom dashboard UIs

---

### **project_21_multi_agent_security.py**

**Objective:** Multi-Agent AI SOC System

Simulates autonomous multi-agent SOC team:

- **Threat Detection Agent:** Identifies security events
- **Log Analysis Agent:** Processes and correlates logs
- **Firewall Decision Agent:** Makes blocking decisions
- **Incident Response Agent:** Initiates response actions
- **Alert Coordination Agent:** Manages alert escalation
- Event bus architecture for inter-agent communication
- Autonomous SOC behavior simulation

---

### **project_22_threat_classifier_llm.py**

**Objective:** LLM-Style Threat Classification Engine

Classifies security events using LLM-like behavior:

- Natural language threat classification (deterministic + heuristic)
- Risk scoring (0-100 scale)
- MITRE ATT&CK technique mapping (simulated)
- Incident summarization and reporting
- Real-time classification REST API
- Mimics SOC LLM classifier behavior

---

### **project_23_attack_explainer_llm.py**

**Objective:** Security Attack Explanation Engine

Explains security attacks in human-readable format:

- Takes raw attack descriptions/security events
- Explains attack mechanisms and impact
- Maps attacks to MITRE ATT&CK techniques
- Provides impact analysis and business implications
- Generates remediation/response steps
- Creates SOC-friendly incident reports
- REST API for integration with SOC tools

---

### **project_24_prompt_sanitizer.py**

**Objective:** LLM Prompt Sanitization & Security Guard

Sanitizes and guards LLM prompts against attacks:

- Detects prompt injection attack patterns
- Removes malicious instructions from prompts
- Classifies unsafe prompts with risk scoring (0-100)
- Normalizes user input for LLM safety
- Acts as a security guardrail before LLM/agent systems
- Simulates production-style LLM Firewall

---

### **project_25_input_validation_engine.py**

**Objective:** Multi-Threat Input Validation Engine

Validates inputs against multiple attack vectors:

- SQL injection pattern detection and prevention
- Prompt injection pattern recognition
- Cross-Site Scripting (XSS) attack detection
- Input sanitization and normalization
- HTML entity encoding
- Returns validation results with sanitized inputs
- Threat categorization and reporting

---

### **project_26_api_security_gateway.py**

**Objective:** API Security Gateway with Multi-Layer Protection

Protects API endpoints with comprehensive security:

- API key authentication and authorization
- IP whitelist/blacklist management
- Rate limiting with sliding window
- Token-based request verification
- Request payload validation
- Integrates with Input Validation Engine
- Role-based access control (admin/user)

---

### **project_27_fastapi_llm_firewall.py**

**Objective:** FastAPI-Based LLM Firewall Gateway

Production FastAPI application for LLM security:

- Pattern-based threat detection (prompt injection, SQL, XSS)
- API key and token validation
- Rate limiting for API endpoints
- Request/response filtering
- Security headers implementation
- Multi-endpoint architecture for comprehensive protection
- RESTful API for threat analysis

---

### **project_28_docker_security_runner.py**

**Objective:** Secure Code Execution Engine with Docker

Sandboxes code execution with security controls:

- Pattern-based dangerous code detection (rm -rf, fork bomb, mkfs)
- Timeout-based execution control
- Sandbox isolation using Docker containers
- Output capture and error handling
- Execution result tracking with timing
- Security layer preventing malicious code execution
- Safe container-based code execution

---

### **project_29_log_anomaly_ml.py**

**Objective:** Machine Learning-Based Log Anomaly Detection

Uses ML for unsupervised anomaly detection in logs:

- TF-IDF vectorization of log messages
- Isolation Forest for anomaly scoring
- Unsupervised learning on log datasets
- Anomaly score calculation and anomaly reporting
- Identifies unusual log patterns and events
- Detects insider threats and unusual access patterns
- ML-based behavioral baseline learning

---

### **project_30_final_cyber_defense_system.py**

**Objective:** Unified Enterprise Cyber Defense System

Comprehensive, production-grade AI security platform with:

- **7-Layer Defense Architecture:** Multiple security layers
- **ML-Based Anomaly Detection:** TF-IDF + Isolation Forest
- **Async Processing:** Non-blocking security operations
- **Multi-Agent SOC Capabilities:** Autonomous agent coordination
- **Real-Time Threat Intelligence:** Live threat data processing
- **Pluggable ML Models:** Modular ML integration
- **Fail-Closed Security Design:** Default-deny architecture
- Enterprise-ready components and patterns

---

## Project Architecture Overview

### Security Layers (Bottom-Up):

1. **Input Validation** (Projects 25)
2. **Pattern Detection** (Projects 3, 4, 24)
3. **Rate Limiting** (Project 10)
4. **Authentication** (Projects 11, 12, 26)
5. **Threat Detection** (Projects 2, 5, 6, 15, 22)
6. **Anomaly Detection** (Projects 8, 29)
7. **Incident Response** (Projects 19, 21, 23)

### LLM Security Stack:

- **Input Protection:** Projects 13, 14, 24, 25
- **LLM Interfaces:** Projects 11, 12, 27
- **Attack Analysis:** Projects 22, 23
- **Firewall Layer:** Projects 3, 16, 27

### Data & Logging:

- **Log Cleaning:** Project 1
- **Log Hashing:** Project 7
- **Log Streaming:** Project 17
- **Log Anomaly Detection:** Project 29
- **Secure Chain:** Project 7

### Intelligence & Scoring:

- **Risk Scoring:** Project 8
- **Attack Memory:** Project 9
- **Threat Classification:** Project 22
- **Dashboard Data:** Project 20

### Operations:

- **SIEM Simulation:** Project 18
- **Alert System:** Project 19
- **Multi-Agent SOC:** Project 21
- **Defense System:** Project 30

---

## Key Technologies Used

- **Python 3.7+**
- **scikit-learn** (ML: IsolationForest, RandomForest, TfidfVectorizer)
- **NumPy** (Numerical computing)
- **FastAPI** (Web framework)
- **Requests** (HTTP client)
- **Colorama** (Terminal colors)
- **Scapy** (Packet inspection)
- **Threading** (Concurrent operations)
- **HMAC/SHA256** (Cryptography)
- **Regex** (Pattern matching)

---

## Security Concepts Covered

1. **Injection Attacks:** SQL, Prompt Injection, XSS
2. **Authentication Attacks:** Brute Force, Credential Stuffing
3. **Anomaly Detection:** ML-based, behavioral, statistical
4. **Cryptography:** HMAC hashing, hash chaining, integrity verification
5. **Rate Limiting:** Sliding window, blocking, throttling
6. **Log Security:** Hashing, chaining, integrity, streaming
7. **SOC Operations:** SIEM simulation, alerting, multi-agent coordination
8. **LLM Security:** Prompt injection, jailbreak detection, sanitization
9. **Vector Analysis:** Cosine similarity, behavioral profiling
10. **Enterprise Architecture:** Multi-layer defense, fail-closed design

---

## Usage Notes

- **No code or formatting changes** - all original implementation preserved
- **All file names remain unchanged**
- **All original code logic intact**
- **Objectives documented for clarity and reference**

This document provides a comprehensive reference for understanding the purpose and functionality of each project file in the AI Security Mastery course.
