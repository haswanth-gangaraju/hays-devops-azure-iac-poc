# Hays DevOps — Azure IaC Platform POC

Demonstrates a production-grade Azure DevOps infrastructure-as-code platform covering Terraform module validation, Ansible playbook simulation, and CI/CD pipeline deployment gate enforcement.

## What This POC Demonstrates

### Terraform Module Validator (`TerraformModuleValidator`)
- Resource graph validation: duplicate name detection, compute resource checks
- NSG rule validation: priority range enforcement, duplicate priority detection, open traffic warnings
- Subnet CIDR overlap detection using Python `ipaddress`

### Ansible Playbook Simulator (`AnsiblePlaybookSimulator`)
- Host OS classification (Windows / Linux / Unknown)
- Role dependency resolution via topological sort (raises `ValueError` on circular deps)
- Playbook execution simulation: CHANGED vs OK task classification
- Idempotency check: `idempotent=True` when no CHANGED tasks on repeat run

### IaC Deployment Gate Engine (`IaCDeploymentGateEngine`)
- Terraform plan diff analysis (add/change/destroy counts)
- PROD promotion blocks on any resource destruction
- Non-PROD destroy triggers WARN not FAIL
- Empty plan → WARN (stale state detection)
- DEV → TEST → PROD environment promotion chain

## Running Tests

```bash
pip install -r requirements.txt
pytest tests/ -v
```

42 tests — all passing.

## Tech Stack

- Python 3.11 · pytest · Azure Pipelines
- Terraform · Ansible · Azure IaaS/PaaS · SC Cleared
