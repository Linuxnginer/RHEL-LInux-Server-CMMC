# RHEL Linux CMMC Baseline

This project provides a practical security baseline for **RHEL Linux systems operating in Defense Industrial Base (DIB) and CMMC Level 2 environments**.

A standard RHEL installation requires additional hardening for security controls such as authentication, access control, auditing, logging, and system configuration. This project uses **Bash scripts based on DISA STIG requirements** to help identify and implement these security controls without requiring Ansible, Puppet, or other configuration-management platforms.

The `**Compliance/**` folder maps each Bash script to the applicable **DISA STIG requirements and CMMC Level 2 controls**, showing how the technical configuration supports the required security controls.

The goal is to provide a **simple, auditable, and customizable Linux hardening baseline** that can be adapted to different server roles and operational environments.

> **Important:** Review audit results and test all hardening changes before applying them to production systems. Different Linux servers may require different configurations based on their role, applications, and network requirements.

---

## Audit First

The recommended workflow is:

**Audit → Review → Determine Required Changes → Apply Changes → Re-Audit**

First, run the audit script to identify the current security configuration and areas that may require remediation.

Use the results to determine which security controls need to be implemented or adjusted for your environment.

The scripts can then be modified or used as a starting point for implementing the required security configuration.

---

# 1. Create or Copy the Script

Place the audit script in `/root`:

```bash
cp Auditscript.sh /root/
```

You can also create the script directly on the server using `nano` or `vim`.

### Using nano

```bash
nano /root/Auditscript.sh
```

Copy and paste the script into the file, then save:

- `CTRL+O` — Save
    
- `ENTER` — Confirm filename
    
- `CTRL+X` — Exit
    

### Using vim

```bash
vim /root/Auditscript.sh
```

Press `i` to enter insert mode, then paste the script.

When finished:

- Press `ESC`
    
- Type `:wq`
    
- Press `ENTER`
    

---

# 2. Prepare the Script

Make the script executable:

```bash
chmod 750 /root/Auditscript.sh
```

Verify the permissions:

```bash
ls -l /root/Auditscript.sh
```

Verify that the script starts with the Bash interpreter:

```bash
head -n 1 /root/Auditscript.sh
```

Expected output:

```text
#!/bin/bash
```

---

# 3. Run the Audit

Run the audit with root privileges:

```bash
sudo /root/Auditscript.sh
```

If you are already logged in as `root`:

```bash
/root/Auditscript.sh
```

The script performs the audit and generates a timestamped security report.

---

# 4. Find the Audit Report

Audit reports are saved as timestamped `.txt` files in `/root`.

List the available reports:

```bash
ls -lt /root/*-security-audit-*.txt
```

Example:

```text
/root/SERVER01-security-audit-2026-12-02_19-30-45.txt
```

The report filename contains the hostname and the date/time the audit was performed.

---

# 5. View the Audit Report

To view the reports:

```bash
less /root/*-security-audit-*.txt
```

To identify the newest report:

```bash
ls -t /root/*-security-audit-*.txt | head -1
```

Then open the report with `less`:

```bash
less /root/SERVER01-security-audit-2026-12-02_19-30-45.txt
```

Use the audit results to identify security controls that require review or remediation.

---

# Quick Execution

If the script has already been copied to `/root`, run:

```bash
chmod 750 /root/Auditscript.sh
sudo /root/Auditscript.sh
ls -lt /root/*-security-audit-*.txt
```

---

## Recommended Workflow

```text
Deploy RHEL Server
        │
        ▼
Run Auditscript.sh
        │
        ▼
Review Security Audit
        │
        ▼
Identify Required Controls
        │
        ▼
Implement / Adjust Hardening
        │
        ▼
Run Audit Again
        │
        ▼
Verify Configuration
        │
        ▼
Document Results
```

## Scope and Disclaimer

This project is intended to provide a **security auditing and hardening baseline** for RHEL Linux systems operating in security-sensitive environments.

The scripts are not intended to represent a complete CMMC assessment or guarantee compliance. CMMC applicability depends on the organization's system boundary, CUI environment, policies, procedures, technical implementation, and assessment requirements.

Always test configuration changes before applying them to production systems. Some security controls may affect applications, networking, authentication, logging, performance, or system functionality.
