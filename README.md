# 🔐 Automated Cloud Account Security Audit Tool (AWS)

## 📌 Overview
The **Automated Cloud Account Security Audit Tool** is a web-based application designed to analyze AWS cloud environments for **security vulnerabilities, misconfigurations, and best-practice violations**.

It enables users to securely connect their AWS account, run automated audits, and view results through an intuitive dashboard with actionable recommendations.

---

## 🎯 Objectives
- Automate AWS security auditing
- Detect vulnerabilities and misconfigurations
- Improve cloud security posture
- Provide clear, user-friendly insights
- Reduce manual effort in cloud audits

---

## 🚀 Features
- 🔑 Secure user authentication
- 🔐 TOTP-based Multi-Factor Authentication (MFA)
- ☁️ AWS account integration using Access Keys
- ⚙️ Automated security audit engine
- 📊 Interactive dashboard for results visualization
- 📄 Detailed security reports with recommendations
- 🧠 Severity-based risk classification (High / Medium / Low)

---

## 🏗️ System Architecture

---

## 🔄 Workflow
1. User logs in to the system
2. Completes TOTP verification
3. Enters AWS credentials (Access Key, Secret Key, Region)
4. System establishes connection using AWS SDK (Boto3)
5. Audit engine scans AWS resources
6. Results are processed and categorized
7. Dashboard displays findings
8. Report provides recommendations

---

## 🧩 Modules

### 1. Authentication Module
- Handles login, registration, and session management
- Ensures secure access to the system

### 2. TOTP Security Module
- Implements multi-factor authentication
- Generates time-based OTP for login verification

### 3. AWS Credential Module
- Collects AWS credentials securely
- Initiates audit process

### 4. AWS Connection Module
- Uses Boto3 to connect to AWS services
- Validates credentials and handles errors

### 5. Audit Engine Module
- Core logic of the system
- Performs checks on:
  - IAM (permissions, MFA, keys)
  - S3 (public access, encryption)
  - EC2 (security groups, open ports)
  - CloudTrail (logging status)

### 6. Data Processing Module
- Analyzes collected data
- Identifies vulnerabilities
- Assigns severity levels

### 7. Dashboard Module
- Displays audit results visually
- Shows statistics and risk levels

### 8. Reporting Module
- Generates detailed reports
- Provides remediation suggestions

---

## 🛠️ Technologies Used

### Frontend
- HTML
- CSS
- JavaScript
- Bootstrap

### Backend
- Python
- Flask

### AWS Integration
- Boto3 (AWS SDK)

### Database (Optional)
- SQLite / MySQL

### Security
- TOTP Authentication
- Session Management

---

## 🔍 Sample Security Checks

### IAM
- MFA enabled
- Root account usage
- Unused access keys

### S3
- Public bucket access
- Encryption enabled
- Versioning status

### EC2
- Open ports (22, 3389)
- Security group rules

### CloudTrail
- Logging enabled
- Multi-region support

---

## 📊 Output
- Total vulnerabilities detected
- Passed vs failed checks
- Severity classification
- Service-wise breakdown
- Suggested fixes

---

## ✅ Advantages
- Saves time and effort
- Improves cloud security awareness
- Easy to use interface
- Automated and scalable
- Useful for students and organizations

---

## ⚠️ Limitations
- Supports AWS only
- Requires valid IAM permissions
- Limited advanced compliance checks

---

## 🔮 Future Enhancements
- Support for Azure & GCP
- PDF report export
- Email alerts
- Auto-remediation
- AI-based risk analysis
- Real-time monitoring

---
