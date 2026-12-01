import os
import subprocess


def deploy():
    user_input = os.environ.get("TARGET", "")
    subprocess.run(["/bin/rm", "-rf", user_input])  # destructive path use
    eval(os.environ.get("EXTRA_CMD", "pass"))
