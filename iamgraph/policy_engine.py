
import fnmatch


def policy_validation(statement, requested_action) -> bool:
    return fnmatch.fnmatchcase(
        requested_action.lower(),
        statement["Action"].lower()
    )


def resource_matches(statement, requested_resource) -> bool:
    return fnmatch.fnmatchcase(
        requested_resource.lower(),
        statement["Resource"].lower()
    )


def evaluate_policy(statements, requested_action, requested_resource):
    explicit_deny = False
    allowed = False

    for statement in statements:

        action_match = policy_validation(statement, requested_action)
        resource_match = resource_matches(statement, requested_resource)

        # A statement applies only if BOTH action and resource match.
        if action_match and resource_match:

            if statement["Effect"] == "Deny":
                explicit_deny = True

            elif statement["Effect"] == "Allow":
                allowed = True

    # Explicit Deny always takes priority.
    if explicit_deny:
        return "Deny"

    if allowed:
        return "Allow"

    return "Implicit Deny"
