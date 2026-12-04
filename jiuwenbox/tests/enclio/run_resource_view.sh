#!/bin/bash
# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# Run only inside a dedicated Delegate=yes systemd unit and new mount/cgroup namespaces.
set -euo pipefail
run_root="$1"
if [ "$(id -u)" != 0 ]; then
    exit 2
fi
umount /sys/fs/cgroup
mount -t cgroup2 none /sys/fs/cgroup
test ! -d /sys/fs/cgroup/jiuwenbox
mkdir /sys/fs/cgroup/caller
while read -r member; do
    printf '%s\n' "$member" > /sys/fs/cgroup/caller/cgroup.procs
done < /sys/fs/cgroup/cgroup.procs
chown 501:1000 /sys/fs/cgroup /sys/fs/cgroup/cgroup.procs /sys/fs/cgroup/cgroup.subtree_control
cd "$run_root"
mkdir -p evidence/privilege-fixtures evidence/limited-storage
mount -t tmpfs -o size=32m,nodev tmpfs evidence/privilege-fixtures
cp /usr/bin/python3.12 evidence/privilege-fixtures/setuid-python
cp /usr/bin/python3.12 evidence/privilege-fixtures/filecap-python
chown root:root evidence/privilege-fixtures/*
chmod 4755 evidence/privilege-fixtures/setuid-python
chmod 0755 evidence/privilege-fixtures/filecap-python
setcap cap_net_raw=ep evidence/privilege-fixtures/filecap-python
mount -t tmpfs -o size=1m,nodev,nosuid tmpfs evidence/limited-storage
chown 501:1000 evidence/limited-storage
stat -c '%u %g %a %n' evidence/privilege-fixtures/* > evidence/privilege-fixtures.txt
getcap evidence/privilege-fixtures/filecap-python >> evidence/privilege-fixtures.txt
cat /proc/self/cgroup > evidence/resource-environment.txt
cat /proc/self/mountinfo >> evidence/resource-environment.txt
exec setpriv --reuid=501 --regid=1000 --init-groups env \
    JIUWENBOX_LITE_E2E=1 JIUWENBOX_LITE_PUBLIC=1 JIUWENBOX_LITE_RESOURCE_TESTS=1 \
    JIUWENBOX_VALIDATION_REPORT=evidence/resource.json PYTHONPATH=src \
    JIUWENBOX_LITE_PRIVILEGE_FIXTURES="$run_root/evidence/privilege-fixtures" \
    JIUWENBOX_LITE_ENOSPC_PATH="$run_root/evidence/limited-storage" \
    timeout 300 .venv/bin/python -B -m pytest -q -rs --tb=short \
    -o asyncio_mode=auto -o asyncio_default_fixture_loop_scope=function \
    --junitxml=evidence/resource.xml \
    tests/enclio/test_engine.py tests/enclio/test_full_policy_example.py \
    tests/enclio/test_functional_lifecycle.py tests/enclio/test_functional_remaining.py
