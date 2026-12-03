import json
VALID_EFFECTS = {"Allow", "Deny"}
def load_policy(file_path):
    try:
        with open(file_path,encoding="UTF-8",mode="r") as json_file:
            policy=json.load(json_file)
    except FileNotFoundError:
        raise FileNotFoundError(f"File doesnt exist: {file_path}")
    except json.JSONDecodeError as error:
        raise ValueError(f"Invalid JSON error: {error}")
    if not isinstance(policy,dict):
        raise ValueError("Should be a JSON object")
    statements=policy.get("Statement")
    if not isinstance(statements,list) or not statements:
        raise ValueError("Statement must contain at least one statement")
    for statement in statements:
        if not isinstance(statement,dict) or not statement:
            raise ValueError("Each statement must be an object")
        if statement["Effect"] not in VALID_EFFECTS:
            raise ValueError("Invalid policy Effect")
        if "Action" not in statement or "Resource" not in statement:
            raise ValueError("Statement must contain Action and Resource")
    return statements
