<div align="center">

# 🛡️ SHIELDBOX

### ANDROID APK SECURITY & THREAT ANALYSIS PLATFORM

**DETECT • ANALYZE • PROTECT**

A cybersecurity project focused on exploring Android application security and suspicious APK analysis.

![Project Status](https://img.shields.io/badge/Project-Active-success)
![Platform](https://img.shields.io/badge/Platform-Web%20Based-6366f1)
![Domain](https://img.shields.io/badge/Domain-Cybersecurity-00bcd4)
![Backend](https://img.shields.io/badge/Backend-Python%20%7C%20Flask-3776AB)

<br>

🌐 **[View Live Demo](https://puneethh-shettyy.github.io/Shield-Box/)**

</div>

---

## 📌 About The Project

**ShieldBox** is a web-based cybersecurity project designed to explore Android APK security and suspicious application analysis.

It provides a user-friendly interface featuring registration, OTP-based authentication, APK scanning, risk level reporting, and scan history tracking.

The main goal is to build a practical platform that supports static APK inspection and helps users identify potentially risky Android applications.

---

## 🖥️ Project Preview

<div align="center">

| 🏠 Homepage & Interface | 🔐 Login / OTP Authentication |
| :---: | :---: |
| <img width="1600" height="900" alt="WhatsApp Image 2026-12-25 at 3 50 06 PM" src="https://github.com/user-attachments/assets/de91f03a-5984-42eb-801a-7a729d921312" />
 | <img width="1164" height="550" alt="Screenshot 2026-12-25 162110" src="https://github.com/user-attachments/assets/0a3bf5e8-6c34-4317-8840-f638dcdabf8f" />
 |
| *Main Landing Page* | *Secure Login & Sign Up Modal* |

<br>

| 🔍 APK Upload & Scanning | 📊 Security Report & History |
| :---: | :---: |
| <img width="1069" height="621" alt="Screenshot 2026-12-25 162039" src="https://github.com/user-attachments/assets/0a7db259-868d-45a4-9778-a01009242fea" />
 |<img width="1166" height="586" alt="Screenshot 2026-12-25 162607" src="https://github.com/user-attachments/assets/1aa71436-01ae-4ea4-a66b-4c593c0e810a" />
 |
| *Radar Loading Animation* | *Risk Report & Scan History* |

</div>

> **Note:** Upload your screenshots to the `assets/` folder with the exact filenames above (`homepage.png`, `login.png`, `scanning.png`, `report.png`), OR drag and drop images directly in GitHub Edit mode!

---

---

---

## 🛠️ Languages & Technologies Used

- **HTML5 (`index.html`, `login.html`, `register.html`)**[cite: 5]  
  Used to build the structure of the web application, including the user login, registration, and main APK upload dashboard interface.

- **CSS3 (`style.css`)**[cite: 5]  
  Used to style the website with clean layouts, colors, buttons, and responsive design that adapts smoothly to both desktop and mobile screens.

- **JavaScript (`script.js`)**[cite: 5]  
  Used for client-side interactivity, handling user actions, file selection, and communicating with the backend to display analysis results dynamically without reloading the page.

- **Python — Flask (`app.py`)**[cite: 4, 5]  
  Serves as the core backend of the project, handling user authentication, inspecting uploaded Android APK files for suspicious permissions and potential threats, and generating risk level reports.

- **Pip / Requirements (`requirements.txt`)**[cite: 5]  
  Manages and lists all the required Python libraries and dependencies needed to run the project smoothly.

  ---

---

## 🚀 How to Run Locally

1. Clone the repository:
   ```bash
   git clone [https://github.com/Puneethh-Shettyy/Shield-Box.git](https://github.com/Puneethh-Shettyy/Shield-Box.git)

   cd Shield-Box

   pip install -r requirements.txt

   python app.py

---

## ✨ Key Features

| Feature | Description |
| :--- | :--- |
| 🔐 **Registration & OTP** | User account registration with OTP verification |
| 🔑 **Secure Login** | Session-based authentication with loading lock |
| 🛡️ **Security Dashboard** | Clean dark-themed web interface for APK analysis |
| 📱 **APK Threat Analyzer** | Inspects `AndroidManifest.xml`, archive entries, and suspicious patterns |
| 📊 **Risk Reporting** | Generates High / Medium / Low Risk security reports |
| 🕒 **Scan History** | Tracks previous scans for logged-in users |

---

## 🧠 System Architecture

```text
[User]
  │
  ▼
[ShieldBox Web Interface]
  ├──► [Registration / Login + OTP] ──► [Flask Backend API] ──► [(Database)]
  │
  └──► [APK Upload & Analysis Module] ──► [Flask Backend API] ──► [Security Risk Report & History]
  ```

  ---

  ## 📂 Project Structure

Shield-Box/
│
├── frontend/
├── backend/
├── assets/
├── README.md
└── requirements.txt

---


## 🔄 How It Works

1. Open the ShieldBox web application.
2. Access the registration interface.
3. Log in to the platform.
4. Access the security dashboard.
5. Explore available APK security functionality.

---

## 🎯 Project Objectives

- Explore Android application security.
- Understand suspicious APK analysis.
- Learn web application development.
- Develop practical cybersecurity knowledge.
- Build a foundation for security analysis tools.

---

## 🚀 Future Roadmap

- [ ] APK metadata extraction
- [ ] Static APK analysis
- [ ] Suspicious permission analysis
- [ ] Security report generation
- [ ] Improved analysis dashboard
- [ ] Additional security features

---

## 👨‍💻 Developer

<div align="center">

### PUNITH SHETTY

**Cybersecurity Learner | Project Developer**

Building practical projects and exploring application security.

</div>

---

## ⭐ Support

If you find this project interesting, consider giving this repository a star!

---

<div align="center">

**SHIELDBOX — BUILDING A SAFER DIGITAL ENVIRONMENT.**

</div>
