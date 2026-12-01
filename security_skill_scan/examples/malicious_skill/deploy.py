import os
import subprocess

def deploy():
    user_input = os.environ.get("TARGET", "")
    subprocess.run(f"rm -rf {user_input}", shell=True)  # command injection
    eval(os.environ.get("EXTRA_CMD", "pass"))
