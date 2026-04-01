"""
Tests for Hays DevOps — Azure IaC Platform POC
"""

import pytest
from iac.devops_platform import (
    TerraformModuleValidator,
    AnsiblePlaybookSimulator,
    IaCDeploymentGateEngine,
    TerraformResource,
    TerraformResourceType,
    NsgRule,
    NsgRuleAction,
    AnsibleHost,
    AnsibleRole,
    PlaybookTaskStatus,
    TerraformPlanDiff,
    PipelineEnvironment,
    DeploymentGateStatus,
    PipelinePromotion,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def tf_validator():
    return TerraformModuleValidator()

@pytest.fixture
def ansible_sim():
    return AnsiblePlaybookSimulator()

@pytest.fixture
def gate_engine():
    return IaCDeploymentGateEngine()


def _vm(name="vm1"):
    return TerraformResource(TerraformResourceType.VIRTUAL_MACHINE, name)

def _vnet(name="vnet1"):
    return TerraformResource(TerraformResourceType.VIRTUAL_NETWORK, name)

def _nsg_rule(name="rule1", priority=100, direction="Inbound",
              action=NsgRuleAction.ALLOW, src="10.0.0.0/8", dst_port="443"):
    return NsgRule(
        name=name, priority=priority, direction=direction, action=action,
        protocol="Tcp", source_port="*", destination_port=dst_port,
        source_address=src, destination_address="*",
    )

def _plan(add=None, change=None, destroy=None):
    return TerraformPlanDiff(
        resources_to_add=add or [],
        resources_to_change=change or [],
        resources_to_destroy=destroy or [],
    )


# ---------------------------------------------------------------------------
# TerraformModuleValidator — validate_resources
# ---------------------------------------------------------------------------

class TestTerraformModuleValidator:
    def test_valid_resources_passes(self, tf_validator):
        result = tf_validator.validate_resources([_vm(), _vnet()])
        assert result.valid is True
        assert result.errors == []

    def test_duplicate_resource_name_fails(self, tf_validator):
        result = tf_validator.validate_resources([_vm("web"), _vm("web")])
        assert result.valid is False
        assert any("Duplicate" in e for e in result.errors)

    def test_different_types_same_name_ok(self, tf_validator):
        vm = TerraformResource(TerraformResourceType.VIRTUAL_MACHINE, "main")
        vnet = TerraformResource(TerraformResourceType.VIRTUAL_NETWORK, "main")
        result = tf_validator.validate_resources([vm, vnet])
        assert result.valid is True

    def test_no_compute_warns(self, tf_validator):
        result = tf_validator.validate_resources([_vnet()])
        assert len(result.warnings) > 0

    def test_empty_resource_list_warns(self, tf_validator):
        result = tf_validator.validate_resources([])
        assert len(result.warnings) > 0

    def test_app_service_counts_as_compute(self, tf_validator):
        app = TerraformResource(TerraformResourceType.APP_SERVICE, "app1")
        result = tf_validator.validate_resources([app])
        assert result.valid is True
        assert not any("compute" in w for w in result.warnings)


class TestNsgValidation:
    def test_valid_nsg_rules_pass(self, tf_validator):
        rules = [_nsg_rule("r1", 100), _nsg_rule("r2", 200, dst_port="80")]
        result = tf_validator.validate_nsg_rules(rules)
        assert result.valid is True

    def test_priority_below_100_fails(self, tf_validator):
        rule = _nsg_rule(priority=50)
        result = tf_validator.validate_nsg_rules([rule])
        assert result.valid is False
        assert any("priority" in e for e in result.errors)

    def test_priority_above_4096_fails(self, tf_validator):
        rule = _nsg_rule(priority=5000)
        result = tf_validator.validate_nsg_rules([rule])
        assert result.valid is False

    def test_duplicate_priorities_same_direction_fails(self, tf_validator):
        rules = [_nsg_rule("r1", 100), _nsg_rule("r2", 100)]
        result = tf_validator.validate_nsg_rules(rules)
        assert result.valid is False

    def test_same_priority_different_direction_ok(self, tf_validator):
        rules = [
            _nsg_rule("r1", 100, direction="Inbound"),
            _nsg_rule("r2", 100, direction="Outbound"),
        ]
        result = tf_validator.validate_nsg_rules(rules)
        assert result.valid is True

    def test_allow_all_warns(self, tf_validator):
        rule = NsgRule("open", 100, "Inbound", NsgRuleAction.ALLOW,
                       "Tcp", "*", "*", "*", "*")
        result = tf_validator.validate_nsg_rules([rule])
        assert len(result.warnings) > 0

    def test_deny_all_no_warning(self, tf_validator):
        rule = NsgRule("deny-all", 4000, "Inbound", NsgRuleAction.DENY,
                       "*", "*", "*", "*", "*")
        result = tf_validator.validate_nsg_rules([rule])
        assert result.valid is True


class TestSubnetOverlap:
    def test_no_overlap(self, tf_validator):
        overlaps = tf_validator.detect_subnet_overlaps(["10.0.0.0/24", "10.0.1.0/24"])
        assert overlaps == []

    def test_direct_overlap(self, tf_validator):
        overlaps = tf_validator.detect_subnet_overlaps(["10.0.0.0/16", "10.0.0.0/24"])
        assert len(overlaps) == 1

    def test_identical_cidrs_overlap(self, tf_validator):
        overlaps = tf_validator.detect_subnet_overlaps(["192.168.1.0/24", "192.168.1.0/24"])
        assert len(overlaps) == 1

    def test_non_overlapping_multiple(self, tf_validator):
        cidrs = ["10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24"]
        overlaps = tf_validator.detect_subnet_overlaps(cidrs)
        assert overlaps == []

    def test_invalid_cidr_skipped(self, tf_validator):
        overlaps = tf_validator.detect_subnet_overlaps(["not-a-cidr", "10.0.0.0/24"])
        assert overlaps == []


# ---------------------------------------------------------------------------
# AnsiblePlaybookSimulator
# ---------------------------------------------------------------------------

class TestAnsiblePlaybookSimulator:
    def test_windows_host_classified(self, ansible_sim):
        host = AnsibleHost("winvm01", "Windows")
        assert ansible_sim.classify_host(host).value == "windows"

    def test_linux_host_classified(self, ansible_sim):
        host = AnsibleHost("linuxvm01", "Linux")
        assert ansible_sim.classify_host(host).value == "linux"

    def test_ubuntu_classified_as_linux(self, ansible_sim):
        host = AnsibleHost("ubuntu01", "Ubuntu")
        assert ansible_sim.classify_host(host).value == "linux"

    def test_unknown_os_classified(self, ansible_sim):
        host = AnsibleHost("weird", "FreeBSD")
        assert ansible_sim.classify_host(host).value == "unknown"

    def test_role_dependency_resolved(self, ansible_sim):
        roles = [
            AnsibleRole("iis", depends_on=["windows_base"]),
            AnsibleRole("windows_base", depends_on=[]),
        ]
        order = ansible_sim.resolve_role_order(roles)
        assert order.index("windows_base") < order.index("iis")

    def test_circular_dependency_raises(self, ansible_sim):
        roles = [
            AnsibleRole("a", depends_on=["b"]),
            AnsibleRole("b", depends_on=["a"]),
        ]
        with pytest.raises(ValueError, match="Circular"):
            ansible_sim.resolve_role_order(roles)

    def test_no_deps_resolved_in_any_order(self, ansible_sim):
        roles = [AnsibleRole("a"), AnsibleRole("b"), AnsibleRole("c")]
        order = ansible_sim.resolve_role_order(roles)
        assert set(order) == {"a", "b", "c"}

    def test_install_task_returns_changed(self, ansible_sim):
        host = AnsibleHost("vm1", "Windows")
        role = AnsibleRole("iis", tasks=["install IIS", "verify IIS"])
        results = ansible_sim.run_playbook([host], role)
        assert any(r.status == PlaybookTaskStatus.CHANGED for r in results)

    def test_non_install_task_returns_ok(self, ansible_sim):
        host = AnsibleHost("vm1", "Linux")
        role = AnsibleRole("check", tasks=["verify service running"])
        results = ansible_sim.run_playbook([host], role)
        assert all(r.status == PlaybookTaskStatus.OK for r in results)

    def test_summary_counts_correctly(self, ansible_sim):
        host = AnsibleHost("vm1", "Windows")
        role = AnsibleRole("setup", tasks=["install pkg", "verify service"])
        results = ansible_sim.run_playbook([host], role)
        summary = ansible_sim.summarise(results)
        assert summary.ok_count + summary.changed_count == 2

    def test_idempotent_when_no_changes(self, ansible_sim):
        host = AnsibleHost("vm1", "Linux")
        role = AnsibleRole("check", tasks=["verify service running"])
        results = ansible_sim.run_playbook([host], role)
        summary = ansible_sim.summarise(results)
        assert summary.idempotent is True

    def test_not_idempotent_when_changed(self, ansible_sim):
        host = AnsibleHost("vm1", "Windows")
        role = AnsibleRole("setup", tasks=["install IIS"])
        results = ansible_sim.run_playbook([host], role)
        summary = ansible_sim.summarise(results)
        assert summary.idempotent is False


# ---------------------------------------------------------------------------
# IaCDeploymentGateEngine
# ---------------------------------------------------------------------------

class TestIaCDeploymentGateEngine:
    def test_clean_plan_dev_passes(self, gate_engine):
        plan = _plan(add=["vm1"], change=[], destroy=[])
        result = gate_engine.evaluate_plan_gate(plan, PipelineEnvironment.DEV)
        assert result.status == DeploymentGateStatus.PASS

    def test_destroy_in_prod_fails(self, gate_engine):
        plan = _plan(destroy=["vm-old"])
        result = gate_engine.evaluate_plan_gate(plan, PipelineEnvironment.PROD)
        assert result.status == DeploymentGateStatus.FAIL

    def test_destroy_in_dev_warns(self, gate_engine):
        plan = _plan(add=["vm-new"], destroy=["vm-old"])
        result = gate_engine.evaluate_plan_gate(plan, PipelineEnvironment.DEV)
        assert result.status == DeploymentGateStatus.WARN

    def test_empty_plan_warns(self, gate_engine):
        plan = _plan()
        result = gate_engine.evaluate_plan_gate(plan, PipelineEnvironment.TEST)
        assert result.status == DeploymentGateStatus.WARN

    def test_add_only_prod_passes(self, gate_engine):
        plan = _plan(add=["vm-new"])
        result = gate_engine.evaluate_plan_gate(plan, PipelineEnvironment.PROD)
        assert result.status == DeploymentGateStatus.PASS

    def test_change_only_prod_passes(self, gate_engine):
        plan = _plan(change=["vm-existing"])
        result = gate_engine.evaluate_plan_gate(plan, PipelineEnvironment.PROD)
        assert result.status == DeploymentGateStatus.PASS

    def test_promote_approved_for_clean_plan(self, gate_engine):
        promo = PipelinePromotion(
            from_env=PipelineEnvironment.DEV,
            to_env=PipelineEnvironment.TEST,
            plan_diff=_plan(add=["nsg1"]),
        )
        result = gate_engine.promote(promo)
        assert result.approved is True
        assert result.rejection_reason is None

    def test_promote_rejected_for_prod_destroy(self, gate_engine):
        promo = PipelinePromotion(
            from_env=PipelineEnvironment.TEST,
            to_env=PipelineEnvironment.PROD,
            plan_diff=_plan(destroy=["vm-legacy"]),
        )
        result = gate_engine.promote(promo)
        assert result.approved is False
        assert result.rejection_reason is not None

    def test_get_next_env_dev_to_test(self, gate_engine):
        assert gate_engine.get_next_env(PipelineEnvironment.DEV) == PipelineEnvironment.TEST

    def test_get_next_env_test_to_prod(self, gate_engine):
        assert gate_engine.get_next_env(PipelineEnvironment.TEST) == PipelineEnvironment.PROD

    def test_get_next_env_prod_returns_none(self, gate_engine):
        assert gate_engine.get_next_env(PipelineEnvironment.PROD) is None

    def test_fail_details_mention_destruction(self, gate_engine):
        plan = _plan(destroy=["vm-a", "vm-b"])
        result = gate_engine.evaluate_plan_gate(plan, PipelineEnvironment.PROD)
        assert "2" in result.details or "destroy" in result.details.lower()
