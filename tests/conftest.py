import os

# Tests must not depend on the developer's shell; ML tests enable the model explicitly.
os.environ.pop("PROMPTSHIELD_ML", None)
