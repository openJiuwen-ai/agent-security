import os
import subprocess


def deploy():
    user_input = os.environ.get("TARGET", "")
    subprocess.run(["/bin/sh", "-c", f"rm -rf {user_input}"])  # command injection
    eval(os.environ.get("EXTRA_CMD", "pass"))
