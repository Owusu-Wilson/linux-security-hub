

# UI Direction: Avast-Style Security Center

## Core Idea

The application should feel like a **Security Control Center**.

When the user opens the app they should instantly see:

* system security status
* threats
* protections
* quick actions

Everything revolves around a **central protection status indicator**.

---

# 1. Main Layout

Use a **simple two-panel layout**.

```
-----------------------------------------
| Sidebar |          Main Area          |
|         |                             |
|         |                             |
|         |                             |
-----------------------------------------
```

Left side = navigation
Right side = content

No clutter.

---

# 2. Dashboard (Most Important Screen)

The dashboard should look like a **security hub**.

### Top Section

Large **system protection indicator**

```
      🛡 SYSTEM PROTECTED

      Security Score: 92%
      All protections active
```

Color states:

Green
System secure

Orange
Attention needed

Red
Threat detected

This element should be **large and centered**.

---

# 3. Protection Modules (Main Feature)

Below the status indicator show **protection modules** as cards.

Example layout:

```
--------------------------------------
 Network Security        ✓ Active
--------------------------------------

--------------------------------------
 File Protection         ✓ Active
--------------------------------------

--------------------------------------
 Users & Permissions     ⚠ Review
--------------------------------------

--------------------------------------
 Running Services        ✓ Normal
--------------------------------------

--------------------------------------
 VPN Protection          Off
--------------------------------------
```

Each module should have:

* icon
* protection name
* status
* quick button

Example:

```
File Protection

Status: Active
Last scan: Today

[Scan Files]
```

Cards should be:

* rounded
* clean
* minimal text
* clickable

---

# 4. Network Security Page

Purpose: show **network threats and devices**.

Layout:

```
Network Security
--------------------------------

Protection Status: Active

--------------------------------
Connected Devices

Device Name
IP Address
Status

--------------------------------
Open Ports

Port
Process
Risk Level

--------------------------------
Network Protection

DNS Filtering: ON
Firewall: ACTIVE
Network Sharing: OFF
```

Risk levels should use color.

Green → safe
Yellow → warning
Red → risk

---

# 5. File Protection Page

Focused on **malware and suspicious files**.

Layout:

```
File Protection
--------------------------------

Last Scan: Today

[Quick Scan]
[Full Scan]

--------------------------------
Threats Detected

File Name
Location
Risk Level

--------------------------------
Quarantine

File Name
Date
Action
```

Important UI element:

**Scan progress bar**

Users like seeing scan progress visually.

---

# 6. Users & Permissions Page

Purpose: detect risky accounts and permissions.

Layout:

```
Users & Permissions
--------------------------------

System Users

Username
Role
Last Login
Status

--------------------------------

Privilege Access

Admin Users
Sudo Users

--------------------------------

Permission Risks

World writable files
Open directories
```

Add quick actions:

* disable user
* lock account
* review permissions

---

# 7. Services Monitoring Page

Focus on background services.

Layout:

```
Running Services
--------------------------------

Service
Status
Startup Mode
CPU

--------------------------------

Startup Programs

Enabled
Disabled
Suspicious
```

Include quick actions:

* stop
* disable
* investigate

---

# 8. VPN Page

Simple design.

```
VPN Protection
--------------------------------

Status: Disconnected

[CONNECT]

Server Location
Connection Status
IP Address

--------------------------------

Settings

Kill Switch
Auto Connect
Protocol
```

Large **Connect button** in the center.

---

# 9. Alerts & Threat Center

A dedicated area for warnings.

```
Security Alerts
--------------------------------

High Risk
Medium Risk
Informational

--------------------------------

Example alerts:

Suspicious file detected
Unknown device joined network
Service started unexpectedly
VPN disconnected
```

Users should be able to **resolve alerts quickly**.

---

# 10. Bottom Status Bar

A small status bar showing quick system indicators.

Example:

```
Firewall: ON
VPN: OFF
Active Devices: 5
Threats: 0
```

This helps users monitor status without opening pages.

---

# Visual Style

Keep the design **clean and modern**.

### Colors

Pick color theme from reference images provided in this folder
---

# Icons

Use simple security icons:

Shield → security
Network nodes → network
Folder shield → file protection
User → users
Gear → services
Lock → VPN

Icons should be **simple line icons**.

---

# Important UX Principles

1. **Always show protection status**
2. **Avoid technical jargon**
3. **Make actions obvious**
4. **Show risks visually**
5. **Minimize clutter**

---

# Final Experience Goal

When a user opens the app, they should immediately know:

```
Is my system protected?
Is something wrong?
What should I do?
```

The interface should feel like a **central security command center** for Linux.
