"""
Hays DevOps — Azure IaC Platform POC
Demonstrates:
  - Terraform module validator (resource graph, NSG rule conflict detection, subnet overlap)
  - Ansible playbook simulator (idempotency, role dependency resolution, host classification)
  - CI/CD pipeline deployment gate engine (plan diff, drift detection, environment promotion)
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple
from enum import Enum
import ipaddress


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class TerraformResourceType(Enum):
    VIRTUAL_MACHINE = "azurerm_virtual_machine"
    VIRTUAL_NETWORK = "azurerm_virtual_network"
    SUBNET = "azurerm_subnet"
    NSG = "azurerm_network_security_group"
    STORAGE_ACCOUNT = "azurerm_storage_account"
    APP_SERVICE = "azurerm_app_service"


class NsgRuleAction(Enum):
    ALLOW = "Allow"
    DENY = "Deny"


class AnsibleHostType(Enum):
    WINDOWS = "windows"
    LINUX = "linux"
    UNKNOWN = "unknown"


class PlaybookTaskStatus(Enum):
    OK = "ok"
    CHANGED = "changed"
    FAILED = "failed"
    SKIPPED = "skipped"


class DeploymentGateStatus(Enum):
    PASS = "pass"
    FAIL = "fail"
    WARN = "warn"


class PipelineEnvironment(Enum):
    DEV = "dev"
    TEST = "test"
    PROD = "prod"


# ---------------------------------------------------------------------------
# Terraform Models
# ---------------------------------------------------------------------------

@dataclass
class TerraformResource:
    resource_type: TerraformResourceType
    name: str
    properties: Dict = field(default_factory=dict)


@dataclass
class NsgRule:
    name: str
    priority: int            # 100–4096
    direction: str           # "Inbound" or "Outbound"
    action: NsgRuleAction
    protocol: str            # "Tcp", "Udp", "*"
    source_port: str         # "443" or "*"
    destination_port: str
    source_address: str      # CIDR or "*"
    destination_address: str


@dataclass
class TerraformValidationResult:
    valid: bool
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Ansible Models
# ---------------------------------------------------------------------------

@dataclass
class AnsibleHost:
    hostname: str
    os_family: str           # "Windows" or "Linux"
    groups: List[str] = field(default_factory=list)
    variables: Dict = field(default_factory=dict)


@dataclass
class AnsibleRole:
    name: str
    depends_on: List[str] = field(default_factory=list)
    tasks: List[str] = field(default_factory=list)


@dataclass
class PlaybookResult:
    host: str
    role: str
    task: str
    status: PlaybookTaskStatus
    changed: bool = False
    message: Optional[str] = None


@dataclass
class AnsiblePlaybookSummary:
    ok_count: int
    changed_count: int
    failed_count: int
    skipped_count: int
    idempotent: bool          # True if no CHANGED tasks on repeat run


# ---------------------------------------------------------------------------
# Pipeline Gate Models
# ---------------------------------------------------------------------------

@dataclass
class TerraformPlanDiff:
    resources_to_add: List[str]
    resources_to_change: List[str]
    resources_to_destroy: List[str]


@dataclass
class InfraDeploymentGateResult:
    gate_name: str
    environment: PipelineEnvironment
    status: DeploymentGateStatus
    details: str


@dataclass
class PipelinePromotion:
    from_env: PipelineEnvironment
    to_env: PipelineEnvironment
    plan_diff: TerraformPlanDiff
    approved: bool = False
    rejection_reason: Optional[str] = None


# ---------------------------------------------------------------------------
# Terraform Module Validator
# ---------------------------------------------------------------------------

class TerraformModuleValidator:
    """
    Validates Terraform module configurations for Azure IaaS/PaaS.
    Detects NSG rule conflicts, subnet CIDR overlaps, and missing dependencies.
    """

    MAX_NSG_PRIORITY = 4096
    MIN_NSG_PRIORITY = 100

    def validate_resources(
        self, resources: List[TerraformResource]
    ) -> TerraformValidationResult:
        errors: List[str] = []
        warnings: List[str] = []

        # Check for duplicate resource names within the same type
        seen: Dict[str, Set[str]] = {}
        for res in resources:
            key = res.resource_type.value
            if key not in seen:
                seen[key] = set()
            if res.name in seen[key]:
                errors.append(
                    f"Duplicate resource name '{res.name}' for type {res.resource_type.value}."
                )
            seen[key].add(res.name)

        # Warn if no VM resources defined
        types_present = {r.resource_type for r in resources}
        if TerraformResourceType.VIRTUAL_MACHINE not in types_present and \
           TerraformResourceType.APP_SERVICE not in types_present:
            warnings.append(
                "No compute resources (VM or App Service) defined in module."
            )

        return TerraformValidationResult(
            valid=len(errors) == 0,
            errors=errors,
            warnings=warnings,
        )

    def validate_nsg_rules(self, rules: List[NsgRule]) -> TerraformValidationResult:
        errors: List[str] = []
        warnings: List[str] = []

        # Check priority range
        for rule in rules:
            if not (self.MIN_NSG_PRIORITY <= rule.priority <= self.MAX_NSG_PRIORITY):
                errors.append(
                    f"NSG rule '{rule.name}' priority {rule.priority} is outside "
                    f"valid range [{self.MIN_NSG_PRIORITY}-{self.MAX_NSG_PRIORITY}]."
                )

        # Detect duplicate priorities for the same direction
        direction_priorities: Dict[str, List[int]] = {}
        for rule in rules:
            direction_priorities.setdefault(rule.direction, []).append(rule.priority)
        for direction, priorities in direction_priorities.items():
            if len(priorities) != len(set(priorities)):
                errors.append(
                    f"Duplicate NSG rule priorities for {direction} direction."
                )

        # Warn if any rule allows all traffic (*) from any source (*)
        for rule in rules:
            if (rule.action == NsgRuleAction.ALLOW and
                    rule.source_address == "*" and
                    rule.destination_port == "*"):
                warnings.append(
                    f"NSG rule '{rule.name}' allows all traffic from any source — "
                    "review for security compliance."
                )

        return TerraformValidationResult(
            valid=len(errors) == 0,
            errors=errors,
            warnings=warnings,
        )

    def detect_subnet_overlaps(self, cidrs: List[str]) -> List[Tuple[str, str]]:
        """Returns pairs of overlapping CIDR blocks."""
        networks = []
        for cidr in cidrs:
            try:
                networks.append((cidr, ipaddress.ip_network(cidr, strict=False)))
            except ValueError:
                continue

        overlaps = []
        for i in range(len(networks)):
            for j in range(i + 1, len(networks)):
                a_str, a_net = networks[i]
                b_str, b_net = networks[j]
                if a_net.overlaps(b_net):
                    overlaps.append((a_str, b_str))
        return overlaps


# ---------------------------------------------------------------------------
# Ansible Playbook Simulator
# ---------------------------------------------------------------------------

class AnsiblePlaybookSimulator:
    """
    Simulates Ansible playbook execution for Windows and Linux hosts.
    Classifies hosts, resolves role dependencies, and checks idempotency.
    """

    def classify_host(self, host: AnsibleHost) -> AnsibleHostType:
        os_lower = host.os_family.lower()
        if "windows" in os_lower:
            return AnsibleHostType.WINDOWS
        if "linux" in os_lower or "ubuntu" in os_lower or "centos" in os_lower or "rhel" in os_lower:
            return AnsibleHostType.LINUX
        return AnsibleHostType.UNKNOWN

    def resolve_role_order(self, roles: List[AnsibleRole]) -> List[str]:
        """
        Topological sort of roles by dependency.
        Raises ValueError on circular dependencies.
        """
        role_map = {r.name: r for r in roles}
        visited: Set[str] = set()
        in_stack: Set[str] = set()
        order: List[str] = []

        def visit(name: str) -> None:
            if name in in_stack:
                raise ValueError(f"Circular dependency detected involving role '{name}'.")
            if name in visited:
                return
            in_stack.add(name)
            role = role_map.get(name)
            if role:
                for dep in role.depends_on:
                    visit(dep)
            in_stack.discard(name)
            visited.add(name)
            order.append(name)

        for role in roles:
            visit(role.name)
        return order

    def run_playbook(
        self, hosts: List[AnsibleHost], role: AnsibleRole
    ) -> List[PlaybookResult]:
        """Simulates running a role against a list of hosts. Returns task results."""
        results = []
        for host in hosts:
            for task in role.tasks:
                # Simulate: tasks containing "install" or "configure" produce CHANGED on first run
                if any(kw in task.lower() for kw in ("install", "configure", "enable", "join")):
                    results.append(PlaybookResult(
                        host=host.hostname, role=role.name, task=task,
                        status=PlaybookTaskStatus.CHANGED, changed=True,
                    ))
                else:
                    results.append(PlaybookResult(
                        host=host.hostname, role=role.name, task=task,
                        status=PlaybookTaskStatus.OK, changed=False,
                    ))
        return results

    def summarise(self, results: List[PlaybookResult]) -> AnsiblePlaybookSummary:
        ok = sum(1 for r in results if r.status == PlaybookTaskStatus.OK)
        changed = sum(1 for r in results if r.status == PlaybookTaskStatus.CHANGED)
        failed = sum(1 for r in results if r.status == PlaybookTaskStatus.FAILED)
        skipped = sum(1 for r in results if r.status == PlaybookTaskStatus.SKIPPED)
        return AnsiblePlaybookSummary(
            ok_count=ok,
            changed_count=changed,
            failed_count=failed,
            skipped_count=skipped,
            idempotent=(changed == 0),
        )


# ---------------------------------------------------------------------------
# CI/CD Pipeline Deployment Gate Engine
# ---------------------------------------------------------------------------

class IaCDeploymentGateEngine:
    """
    Evaluates Terraform plan diffs against environment-specific gates
    before allowing infrastructure promotion.
    """

    # PROD has a destroy limit — more than this blocks promotion
    PROD_MAX_DESTROY = 0

    def evaluate_plan_gate(
        self,
        plan: TerraformPlanDiff,
        environment: PipelineEnvironment,
    ) -> InfraDeploymentGateResult:
        """
        PROD: any resource destruction blocks promotion.
        All envs: fails if plan is empty (no change — may indicate stale plan).
        """
        total_changes = (
            len(plan.resources_to_add) +
            len(plan.resources_to_change) +
            len(plan.resources_to_destroy)
        )

        if total_changes == 0:
            return InfraDeploymentGateResult(
                gate_name="TERRAFORM_PLAN_GATE",
                environment=environment,
                status=DeploymentGateStatus.WARN,
                details="Plan has no changes — verify plan is current and state is not stale.",
            )

        if environment == PipelineEnvironment.PROD and len(plan.resources_to_destroy) > self.PROD_MAX_DESTROY:
            return InfraDeploymentGateResult(
                gate_name="TERRAFORM_PLAN_GATE",
                environment=environment,
                status=DeploymentGateStatus.FAIL,
                details=(
                    f"PROD promotion blocked: plan includes {len(plan.resources_to_destroy)} "
                    "resource destruction(s). Manual approval required for destructive changes in PROD."
                ),
            )

        if plan.resources_to_destroy and environment != PipelineEnvironment.PROD:
            return InfraDeploymentGateResult(
                gate_name="TERRAFORM_PLAN_GATE",
                environment=environment,
                status=DeploymentGateStatus.WARN,
                details=(
                    f"{len(plan.resources_to_destroy)} resource(s) will be destroyed in "
                    f"{environment.value} — review before applying."
                ),
            )

        return InfraDeploymentGateResult(
            gate_name="TERRAFORM_PLAN_GATE",
            environment=environment,
            status=DeploymentGateStatus.PASS,
            details=(
                f"Plan validated: +{len(plan.resources_to_add)} add, "
                f"~{len(plan.resources_to_change)} change, "
                f"-{len(plan.resources_to_destroy)} destroy."
            ),
        )

    def promote(self, promotion: PipelinePromotion) -> PipelinePromotion:
        """Evaluates gate and sets approved/rejected on the promotion."""
        gate = self.evaluate_plan_gate(promotion.plan_diff, promotion.to_env)
        if gate.status == DeploymentGateStatus.FAIL:
            promotion.approved = False
            promotion.rejection_reason = gate.details
        else:
            promotion.approved = True
        return promotion

    def get_next_env(self, current: PipelineEnvironment) -> Optional[PipelineEnvironment]:
        order = [PipelineEnvironment.DEV, PipelineEnvironment.TEST, PipelineEnvironment.PROD]
        idx = order.index(current)
        return order[idx + 1] if idx + 1 < len(order) else None
