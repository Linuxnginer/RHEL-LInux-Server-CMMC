# RHEL Linux CMMC Baseline

Security baseline and hardening framework for Rocky Linux / RHEL-based systems aligned to technical requirements found in **CMMC Level 2 / NIST SP 800-171**.

This project starts with Bash as the reference implementation. I also provide Ansible Yaml files for configuration management and Terraform for repeatable infrastructure deployment.

> **Important:** This project provides technical security checks and hardening capabilities. Running these scripts does **not** by itself make an organization or system CMMC compliant. CMMC compliance also requires appropriate policies, procedures, evidence, personnel, system scope, and organizational processes.

---

## Project Structure

```text
cmmc-linux-baseline/
├── auditscript.sh
├── README.md
│
├── bash/
│   ├── cmmc-remediate.sh
│   └── cmmc-verify.sh
│
├── ansible/
│
└── terraform/
