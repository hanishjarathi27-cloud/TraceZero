# TraceZero — Digital Footprint & Security Analysis

**Analyze. Assess. Understand your digital exposure.**

TraceZero is a Python-based web application that performs automated domain security analysis. It examines publicly accessible DNS records, SSL certificates and HTTP security headers, then generates a risk assessment and downloadable PDF report.

## 🚀 Live Demo

**Try TraceZero:** https://tracezero-4n2y.onrender.com

**GitHub Repository:** https://github.com/hanishjarathi27-cloud/TraceZero

*Note: The free hosting service may sleep after inactivity, so the first visit can take a little longer to load.*

## ✨ Features

- **DNS Analysis:** Retrieves and analyzes domain DNS records.
- **TXT Record Classification:** Identifies and classifies TXT records.
- **SSL Certificate Analysis:** Checks certificate validity, issuer and expiry information.
- **HTTP Security Headers:** Examines important HTTP security headers.
- **Risk Assessment:** Calculates a heuristic security risk score.
- **PDF Report Generation:** Generates downloadable domain security reports.

## 🛠️ Tech Stack

| Technology | Purpose |
|---|---|
| Python | Backend development |
| Flask | Web framework |
| HTML & CSS | Frontend structure and styling |
| JavaScript | Frontend interactions |
| dnspython | DNS analysis |
| Requests | HTTP requests |
| ReportLab | PDF report generation |
| Gunicorn | Production application server |
| Render | Cloud deployment |
| Git & GitHub | Version control |

## 📁 Project Structure

```text
TraceZero/
│
├── analyzer/
│   ├── dns_analyzer.py
│   ├── footprint_analyzer.py
│   ├── header_analyzer.py
│   ├── report_generator.py
│   ├── risk_analyzer.py
│   ├── ssl_analyzer.py
│   └── txt_classifier.py
│
├── static/
│   ├── script.js
│   └── style.css
│
├── templates/
│   └── index.html
│
├── reports/
├── app.py
├── requirements.txt
├── .gitignore
└── README.md
```

## ⚙️ Installation & Setup

### 1. Clone the repository

```bash
git clone https://github.com/hanishjarathi27-cloud/TraceZero.git
cd TraceZero
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

### 3. Activate the virtual environment

**Windows PowerShell:**

```powershell
.\venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Run the application

```bash
python app.py
```

### 6. Open in your browser

```text
http://127.0.0.1:5000
```

## ☁️ Deployment

TraceZero is deployed using Render and connected to its GitHub repository.

The application uses Gunicorn as its production server.

## ⚠️ Disclaimer

TraceZero provides automated security observations based on publicly accessible domain information. Its risk score is based on heuristic analysis and does not represent a complete penetration test, professional security audit or guarantee of security.

Use this tool only for domains you own or have permission to assess.

## 👨‍💻 Author

**Hanish Jarathi**

- GitHub: https://github.com/hanishjarathi27-cloud
- Project: https://github.com/hanishjarathi27-cloud/TraceZero