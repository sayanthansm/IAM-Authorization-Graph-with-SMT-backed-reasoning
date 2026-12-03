from iam_graph.policy_parser import load_policy
statements=load_policy("policies/sample_iam.json")
print("Policy loaded successfully")
print("Number of statements:", len(statements))
for statement in statements:
    print(statement["Sid"],":", statement["Effect"])
