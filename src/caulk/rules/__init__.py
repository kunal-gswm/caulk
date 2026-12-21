"""Built-in deterministic security rules for Caulk."""

from __future__ import annotations

from caulk.rules.base import Rule, ScanContext
from caulk.rules.configuration import (
    DebugModeRule,
    DockerfileSecretExposureRule,
    DockerRootUserRule,
    PermissiveCORSRule,
)
from caulk.rules.dependencies import (
    MissingLockfileRule,
    UnpinnedDependencyRule,
)
from caulk.rules.npm import (
    NpmLifecycleScriptRule,
    NpmLockfileIntegrityRule,
    NpmNonRegistryDependencyRule,
)
from caulk.rules.python_sast import (
    CodeInjectionRule,
    ShellCommandInjectionRule,
    SQLInjectionRule,
    UnsafeDeserializationRule,
)
from caulk.rules.registry import RuleRegistry, registry
from caulk.rules.secrets import (
    AWSAccessKeyRule,
    BrowserExposedSecretRule,
    DatabaseConnectionStringRule,
    GitHubTokenRule,
    GoogleAPIKeyRule,
    HardcodedCredentialAssignmentRule,
    PrivateKeyRule,
    ProviderTokenRule,
    SensitiveEnvFileRule,
    SlackWebhookRule,
)

# Standard default rules list
DEFAULT_RULES: list[Rule] = [
    # Secret rules
    PrivateKeyRule(),
    AWSAccessKeyRule(),
    GitHubTokenRule(),
    GoogleAPIKeyRule(),
    SlackWebhookRule(),
    DatabaseConnectionStringRule(),
    HardcodedCredentialAssignmentRule(),
    SensitiveEnvFileRule(),
    ProviderTokenRule(),
    BrowserExposedSecretRule(),
    # Configuration rules
    DebugModeRule(),
    PermissiveCORSRule(),
    DockerRootUserRule(),
    DockerfileSecretExposureRule(),
    # Dependency rules
    UnpinnedDependencyRule(),
    MissingLockfileRule(),
    NpmLifecycleScriptRule(),
    NpmNonRegistryDependencyRule(),
    NpmLockfileIntegrityRule(),
    # SAST rules
    SQLInjectionRule(),
    ShellCommandInjectionRule(),
    CodeInjectionRule(),
    UnsafeDeserializationRule(),
]


def register_default_rules(reg: RuleRegistry | None = None) -> None:
    """Register all built-in rules into the given or global registry."""
    target_registry = reg or registry
    for rule in DEFAULT_RULES:
        if target_registry.get(rule.rule_id) is None:
            target_registry.register(rule)


# Auto-register defaults into global singleton on import
register_default_rules()

__all__ = [
    "CodeInjectionRule",
    "DEFAULT_RULES",
    "ProviderTokenRule",
    "Rule",
    "RuleRegistry",
    "ScanContext",
    "ShellCommandInjectionRule",
    "SQLInjectionRule",
    "UnsafeDeserializationRule",
    "register_default_rules",
    "registry",
]
