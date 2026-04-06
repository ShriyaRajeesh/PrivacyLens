#  PrivacyLens — Browser Privacy Analyzer

A full-stack privacy analysis tool that detects trackers, analyzes cookies, identifies browser fingerprinting, and evaluates cross-site tracking risks for any website.

---

## Overview

**PrivacyLens** allows users to enter any website URL and analyze what happens behind the scenes:

-  Detects third-party trackers (ads, analytics, social, fingerprinting)
-  Analyzes cookies (first-party vs third-party, secure vs insecure)
-  Identifies browser fingerprinting techniques
-  Tracks cross-site surveillance using a persistent database
-  Generates a privacy risk score with recommendations

---

## Key Features

###  Tracker Detection
- Uses a custom tracker database + EasyList rules
- Identifies known and unknown trackers
- Categorizes into analytics, ads, social, fingerprinting

###  Cookie Analysis
- Detects cookies set by the website
- Classifies:
  - First-party vs Third-party
  - Secure vs Insecure
  - Persistent vs Session

###  Fingerprinting Detection
- Detects usage of APIs like:
  - Canvas
  - AudioContext
  - WebRTC
  - Navigator properties

###  Cross-Site Tracking 
- Stores tracker usage across multiple scans
- Builds a **cross-site tracker database**
- Identifies trackers appearing across multiple websites

### Risk Scoring System
- Calculates score out of 100 based on:
  - Trackers
  - Cookies
  - Fingerprinting
  - Cross-site presence

---

## Tech Stack

### Frontend
- HTML, CSS, JavaScript

### Backend
- Node.js
- Express.js
- Puppeteer

### Database
- SQLite (`better-sqlite3`)

---

##  Installation

### Clone the repository


`git clone https://github.com/your-username/PrivacyLens.git`


`cd PrivacyLens`

### Install dependencies


`npm install`

### Run the server


`Run the server`

### Open frontend

Open `index.html` in your browser.
