import pytest
from snagline.security_policy import SecurityPolicySchema, compile_policy, PolicyValidationError

def test_compile_policy_rejects_invalid_agent_rule_type():
    # Regression test for issue #1279
    schema = SecurityPolicySchema(agent_rules={"a": "bad"}) # type: ignore
    with pytest.raises(PolicyValidationError, match="Agent 'a' must have an AgentRuleSpec"):
        compile_policy(schema)

def test_compile_policy_accepts_valid_agent_rule():
    from snagline.security_policy import AgentRuleSpec
    schema = SecurityPolicySchema(agent_rules={"a": AgentRuleSpec(allowed_tools=["read"])})
    # Should not raise
    compile_policy(schema)
