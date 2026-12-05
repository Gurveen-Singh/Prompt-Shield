import os

# Most tests cover rules and plumbing and must run without the 700 MB model.
os.environ["PROMPTSHIELD_RULES_ONLY"] = "1"
