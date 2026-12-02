# RHEL Linux CMMC Baseline



Deploying Linux compute nodes in Defense Industrial Base (DIB) environments or forward tactical edge networks requires bridging the gap between a default OS installation and strict federal security mandates. Standard Linux builds lack the cryptographic, auditing, and access controls required for defense workloads, while heavy configuration management tools (such as Ansible or Puppet) are not always viable on constrained, air-gapped field hardware.

Rather than configuring all 110 controls manually from scratch,
This repository closes that compliance gap by codifying **DISA Security Technical Implementation Guide (STIG)** standards into modular, deterministic Bash scripts
