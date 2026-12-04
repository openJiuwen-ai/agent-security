# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Windows Runner DNS decisions for one sandbox Job."""

from __future__ import annotations

import asyncio
import ctypes
import logging
import ntpath
import secrets
import struct
from ctypes import wintypes

from jiuwenbox.models.policy import NetworkRulePolicy
from jiuwenbox.supervisor.win_dns_limits import DnsQueryLimits, canonical_name, matching_domain_rule

logger = logging.getLogger(__name__)
_REQUEST = struct.Struct("<IIIII")
_REPLY = struct.Struct("<III")
_REQUEST_MAGIC = 0x44475231
_REPLY_MAGIC = 0x44475031
_READY_ACTION = 93
_DNS_ACTIONS = {35, 36}
_MAX_NAME_BYTES = 1020
_MAX_CONNECTIONS = 32
_PIPE_CLIENT_ACCESS = 0x0012019B  # Does not include FILE_CREATE_PIPE_INSTANCE.
_PIPE_REJECT_REMOTE_CLIENTS = 8


class DnsGuardPolicy:
    def __init__(self, egress: NetworkRulePolicy, scope: str, *, disable_all: bool = False):
        self.default = egress.default
        self.allowed = tuple(egress.allowed_domains)
        self.blocked = tuple(egress.blocked_domains)
        self.disable_all = disable_all
        self.limits = DnsQueryLimits(scope)

    def allows(self, name: str) -> bool:
        if self.disable_all:
            return False
        hostname = canonical_name(name.removesuffix("."))
        if hostname is None or matching_domain_rule(self.blocked, hostname) is not None:
            return False
        rule = matching_domain_rule(self.allowed, hostname)
        return (rule is not None or self.default == "allow") and self.limits.rejection(hostname, rule) is None


class DnsGuard:
    def __init__(self, job_handle: int, sandbox_sid: str, restricted_sid: str, policy: DnsGuardPolicy):
        import _winapi
        from asyncio.windows_utils import PipeHandle

        import pywintypes
        import win32pipe
        import win32security

        from jiuwenbox.supervisor.win_acl import _current_process_user_sid, _sid_dedup_key

        self.job_handle = job_handle
        self.policy = policy
        self.loop = asyncio.get_running_loop()
        self.proactor = getattr(self.loop, "_proactor", None)
        if self.proactor is None:
            raise RuntimeError("Windows DNS Guard requires a Proactor event loop")
        self.name = ntpath.join(r"\\.\pipe", f"jiuwenbox-dns-{secrets.token_hex(16)}")
        owner = _sid_dedup_key(_current_process_user_sid())
        sids = {sandbox_sid, restricted_sid} - {owner}
        descriptor = f"D:P(A;;GA;;;{owner})" + "".join(
            f"(A;;0x{_PIPE_CLIENT_ACCESS:08x};;;{sid})" for sid in sorted(sids)
        )
        self.security = pywintypes.SECURITY_ATTRIBUTES()
        self.security.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            descriptor, 1,
        )
        self._winapi = _winapi
        self._pipe = win32pipe
        self._pipe_handle = PipeHandle
        self._get_pid = ctypes.WinDLL("kernel32", use_last_error=True).GetNamedPipeClientProcessId
        self._get_pid.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
        self._get_pid.restype = wintypes.BOOL
        self.connections = {}
        self.runner_pid = None
        self.ready = False
        self.closed = False
        self.listener = self.pending = None
        try:
            self._listen(first=True)
        except BaseException:
            self.close()
            raise

    def _listen(self, *, first: bool = False):
        flags = self._winapi.PIPE_ACCESS_DUPLEX | self._winapi.FILE_FLAG_OVERLAPPED
        if first:
            flags |= self._winapi.FILE_FLAG_FIRST_PIPE_INSTANCE
        handle = self._pipe.CreateNamedPipe(
            self.name, flags,
            self._winapi.PIPE_TYPE_MESSAGE | self._winapi.PIPE_READMODE_MESSAGE | _PIPE_REJECT_REMOTE_CLIENTS,
            self._winapi.PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, self.security,
        )
        self.listener = self._pipe_handle(handle.Detach())
        self.pending = self.proactor.accept_pipe(self.listener)
        self.pending.add_done_callback(self._connected)

    def _connected(self, future):
        if self.closed:
            if not future.cancelled():
                future.exception()
            return
        listener, self.listener = self.listener, None
        self.pending = None
        try:
            future.result()
            pid = self.client_pid(listener.fileno())
            if pid is not None and len(self.connections) < _MAX_CONNECTIONS and self.is_member(pid):
                task = self.loop.create_task(self._serve(listener, pid))
                self.connections[task] = listener
                task.add_done_callback(self._finished)
                listener = None
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            try:
                self._listen()
            except Exception:
                logger.exception("Windows DNS Guard listener stopped")
                self.close()
            if listener is not None:
                listener.close()

    async def _serve(self, pipe, pid: int) -> None:
        buffer = bytearray()
        limit = _REQUEST.size + _MAX_NAME_BYTES
        try:
            async with asyncio.timeout(5):
                while True:
                    data = await self.proactor.recv(pipe, limit)
                    if not data or len(buffer) + len(data) > limit:
                        return
                    buffer.extend(data)
                    if len(buffer) < _REQUEST.size:
                        continue
                    magic, claimed_pid, sequence, action, length = _REQUEST.unpack_from(buffer)
                    if magic != _REQUEST_MAGIC or claimed_pid != pid or length > _MAX_NAME_BYTES:
                        return
                    packet_size = _REQUEST.size + length
                    if len(buffer) < packet_size:
                        continue
                    if len(buffer) != packet_size:
                        return
                    try:
                        name = buffer[_REQUEST.size:].decode("utf-8")
                        allowed = self.decide(pid, action, name)
                    except (UnicodeError, OSError):
                        allowed = False
                    await self.proactor.send(pipe, _REPLY.pack(_REPLY_MAGIC, sequence, allowed))
                    return
        except OSError:
            return

    def _finished(self, task) -> None:
        self.connections.pop(task).close()
        if not task.cancelled():
            error = task.exception()
            if error is not None:
                logger.error("Windows DNS Guard connection failed", exc_info=error)

    def client_pid(self, handle: int) -> int | None:
        pid = wintypes.ULONG()
        return pid.value if self._get_pid(handle, ctypes.byref(pid)) else None

    def bind_runner(self, pid: int) -> None:
        self.runner_pid = pid

    def is_member(self, pid: int) -> bool:
        import pywintypes
        import win32job

        if self.closed:
            return False
        try:
            return pid in win32job.QueryInformationJobObject(self.job_handle, win32job.JobObjectBasicProcessIdList)
        except pywintypes.error:
            return False

    def decide(self, pid: int, action: int, name: str) -> bool:
        if not self.is_member(pid):
            return False
        if action == _READY_ACTION and not name:
            if pid == self.runner_pid:
                self.ready = True
            return True
        return action in _DNS_ACTIONS and self.policy.allows(name)

    def close(self):
        self.closed = True
        self.ready = False
        if self.pending is not None:
            self.pending.cancel()
            self.pending = None
        if self.listener is not None:
            self.listener.close()
            self.listener = None
        for task, pipe in self.connections.items():
            task.cancel()
            pipe.close()
