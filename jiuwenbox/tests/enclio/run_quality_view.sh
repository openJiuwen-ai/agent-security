#!/bin/bash
# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# Dedicated systemd Delegate=yes unit, private mount/cgroup namespaces only.
set -euo pipefail
run_root="$1"
test "$(id -u)" = 0
umount /sys/fs/cgroup
mount -t cgroup2 none /sys/fs/cgroup
test ! -d /sys/fs/cgroup/jiuwenbox
mkdir /sys/fs/cgroup/caller
while read -r member; do
    printf '%s\n' "$member" > /sys/fs/cgroup/caller/cgroup.procs
done < /sys/fs/cgroup/cgroup.procs
cd "$run_root"
mkdir -p evidence/observations
cat /proc/self/cgroup > evidence/quality-environment.txt
cat /proc/self/mountinfo >> evidence/quality-environment.txt
exec env JIUWENBOX_LITE_E2E=1 JIUWENBOX_LITE_PUBLIC=1 JIUWENBOX_LITE_RESOURCE_TESTS=1 \
    JIUWENBOX_QUALITY_EVIDENCE="$run_root/evidence/observations" \
    JIUWENBOX_VALIDATION_REPORT=evidence/quality.json PYTHONPATH=src \
    timeout 300 .venv/bin/python -B -m pytest -q -rs --tb=short -p no:cacheprovider \
    -o asyncio_mode=auto -o asyncio_default_fixture_loop_scope=function \
    --basetemp="$run_root/root-quality-temp" --junitxml=evidence/quality.xml \
    tests/enclio/test_functional_lifecycle.py \
    tests/enclio/test_quality_regressions.py \
    tests/enclio/test_engine_cancellation.py \
    tests/enclio/test_functional_faults.py::test_untrusted_bwrap_is_rejected_before_command \
    tests/enclio/test_functional_remaining.py -k 'not explicit_environment_requirements and not privileged_executable and not capacity_limited and not outer_root_without'
