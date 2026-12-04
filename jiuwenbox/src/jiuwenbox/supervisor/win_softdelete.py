# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Windows 软删除 DLL 的路径、沙箱 ACL 和挂起进程注入.

DLL 本体在普通 Windows 进程里用 Detours 挂钩删除和创建进程。
Git Bash 不注入；它拉起的 rm 等由调试循环在加载器启动前准备公共 DLL 导入，装钩与普通进程一样用 DetourAttach。
本模块负责:
- 找到 ``agent_security_guard.dll``
- 给 jbx-sandbox 读和执行权限
- 在 CREATE_SUSPENDED 的 runner 上改导入表，让加载器在主线程起来前映射 DLL

子进程由 DLL 里的 CreateProcessInternalW 钩子继续装, 这里不按每次删除注入.
"""

from __future__ import annotations

import atexit
import ctypes
import json
import logging
import os
import sys
import threading
import tempfile
from ctypes import wintypes
from pathlib import Path

ENV_ENABLED = "JIUWENBOX_SOFT_DELETE"
ENV_ARCHIVE = "JIUWENBOX_SOFT_DELETE_ARCHIVE"
ENV_DLL = "JIUWENBOX_SOFT_DELETE_DLL"
ENV_RECYCLE_PORT = "JIUWENBOX_SOFT_DELETE_RECYCLE_PORT"
ENV_RECYCLE_TOKEN = "JIUWENBOX_SOFT_DELETE_RECYCLE_TOKEN"
ENV_TRACE = "JIUWENBOX_SOFT_DELETE_TRACE"
ENV_RESULTS = "JIUWENBOX_SOFT_DELETE_RESULTS"
_LOG_LAYOUT_KEYS = (
    "JIUWENSWARM_LOG_DIR",
    "JIUWENSWARM_LOG_DATE_ROOT",
    "JIUWENSWARM_DATA_DIR",
)
_ERROR_ACCESS_DENIED = 5
logger = logging.getLogger(__name__)
_LOADED = False
_NATIVE = None
_ARCHIVE = None
_RESULT_LOCK = threading.Lock()
_RESULT_OFFSETS: dict[str, int] = {}


class _GuardOpenConfig(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("capabilities", wintypes.DWORD),
                ("delete_mode", wintypes.DWORD), ("session", ctypes.c_void_p),
                ("archive_directory", ctypes.c_wchar_p), ("broker_port", ctypes.c_wchar_p),
                ("broker_token", ctypes.c_wchar_p), ("result_file", ctypes.c_wchar_p)]
_LOAD_LOCK = threading.Lock()


def enabled_from_environ() -> bool:
    """只有显式的 ``1`` 才打开. 字符串 true 或其他值都保持关闭."""
    return os.environ.get(ENV_ENABLED) == "1"


def dll_path(architecture: str = "x64", *, dns_guard: bool = False) -> Path:
    """Resolve the same architecture-specific library as Agent Shield."""
    try:
        from agent_security_dll import validated_library

        if dns_guard:
            return validated_library(architecture, required_protocol=6, standalone_dns_guard=True)
        return validated_library(architecture, required_protocol=6, standalone_recovery=True)
    except (ImportError, OSError, TypeError, ValueError) as exc:
        if dns_guard:
            raise RuntimeError(
                f"JiuwenBox requires the matching {architecture} DNS Guard DLL bundle with standalone_dns_guard. "
                "Install the agent-security-dll package built for this JiuwenBox release."
            ) from exc
        if isinstance(exc, (TypeError, ValueError)):
            raise RuntimeError("JiuwenBox requires agent-security-dll protocol 6") from exc
        raise


def validated_dns_guard_libraries() -> tuple[Path, Path]:
    """Validate both architectures without changing permissions or loading the DLLs."""
    return dll_path(dns_guard=True), dll_path("x86", dns_guard=True)


def merge_host_log_layout_env(env: dict[str, str]) -> None:
    """把 box-server 的聚合日志路径写进沙箱 runner/exec 环境.

    jbx-sandbox 的 USERPROFILE 与宿主不同; 若不注入, softdelete DLL 会把
    诊断写到沙箱 profile 下或静默失败, 宿主 full.log 看不到 bash/rm 链路.
    """
    for key in _LOG_LAYOUT_KEYS:
        value = os.environ.get(key)
        if value:
            env.setdefault(key, value)


def merge_soft_delete_env(env: dict[str, str]) -> None:
    """把 runner 里的软删除变量补进子进程环境.

    CreateProcessAsUserW 使用调用方拼出来的环境块, 不会自动继承 runner
    的环境. 缺了归档目录或回收站转发端口, 子进程里的 DLL 就无法按
    box-server 的身份回收文件.
    """
    merge_soft_delete_spawn_env(env)


def merge_soft_delete_spawn_env(env: dict[str, str]) -> None:
    """Copy runner settings to exec; broker credentials always belong to the runner."""
    _merge_soft_delete_runner_env(env)
    for key in (ENV_RECYCLE_PORT, ENV_RECYCLE_TOKEN, ENV_RESULTS):
        value = os.environ.get(key)
        if value:
            env[key] = value
        else:
            env.pop(key, None)


def _merge_soft_delete_runner_env(env: dict[str, str]) -> None:
    """Copy server settings without importing a different broker's credentials."""
    merge_host_log_layout_env(env)
    for key in (ENV_ENABLED, ENV_ARCHIVE, ENV_DLL, ENV_TRACE, ENV_RESULTS):
        value = os.environ.get(key)
        if value:
            env.setdefault(key, value)


def sandbox_can_load_dll(dll: Path, sid: str) -> bool:
    """判断 jbx-sandbox 是否已经能读取并执行这支 DLL.

    打包安装到 Program Files 后, 安装器的 ACL 加固让宿主用户对 DLL 只剩
    ``Users: RX``, 没有 WRITE_DAC; 此时重写 DACL 会被拒绝. 只要现有 ACE
    已经满足加载条件, 就不该再写一次.

    安装器只授 ``Users`` 组, 沙箱用户靠组成员资格拿到权限, 因此判定要把
    本地登录必然携带的组 SID 一并算进去. Deny 优先; 继承专用 ACE 不作用于
    对象本身, 不参与判定.
    """
    try:
        import win32security  # type: ignore[import-not-found]
    except ImportError:  # pragma: no cover - 仅 Windows 缺 pywin32 时触发
        return False
    from jiuwenbox.supervisor import win_acl, win_constants

    try:
        sid_obj = win32security.ConvertStringSidToSid(sid)
        sd = win32security.GetNamedSecurityInfo(
            str(dll),
            win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION,
        )
    except Exception:  # 读不到 DACL 一律按"不满足"处理, 交给授权流程.
        logger.debug("读取软删除 DLL DACL 失败, 按未授权处理 dll=%s", dll, exc_info=True)
        return False
    dacl = sd.GetSecurityDescriptorDacl()
    if dacl is None:
        return False
    token_keys = {
        win_acl.sid_dedup_key(sid_obj),
        win_constants.SID_BUILTIN_USERS,
        win_constants.SID_AUTHENTICATED_USERS,
        win_constants.SID_EVERYONE,
    }
    inherit_only = getattr(win32security, "INHERIT_ONLY_ACE", 0x8)
    allowed = 0
    denied = 0
    for index in range(dacl.GetAceCount()):
        # GetAce 的返回元组形态随 pywin32 版本变化, 复用 win_acl 的兼容解析.
        ace_type, ace_flags, access_mask, ace_sid = win_acl.parse_getace_tuple(
            dacl.GetAce(index),
        )
        if ace_sid is None or win_acl.sid_dedup_key(ace_sid) not in token_keys:
            continue
        if ace_flags & inherit_only:
            continue
        if ace_type == win_constants.ACCESS_DENIED_ACE_TYPE:
            denied |= int(access_mask)
        elif ace_type == win_constants.ACCESS_ALLOWED_ACE_TYPE:
            allowed |= int(access_mask)
    needed = win_constants.ALLOW_READ_EXECUTE_RIGHTS
    if denied & needed:
        return False
    return (allowed & needed) == needed


def prepare_dll_for_sandbox_user(*, dns_guard: bool = False) -> Path:
    """让 jbx-sandbox 能 LoadLibrary 这支 DLL. 失败直接抛出."""
    if sys.platform != "win32":
        raise RuntimeError("soft-delete DLL injection is Windows-only")
    from jiuwenbox.supervisor import win_setup

    dll, x86 = validated_dns_guard_libraries() if dns_guard else (dll_path(), dll_path("x86"))
    sid = win_setup.get_sandbox_user_sid()
    if not sid:
        raise RuntimeError("jbx-sandbox SID is missing; cannot grant DLL access")
    for library in (dll, x86):
        _grant_sandbox_dll_access(library, sid)
    return dll


def _grant_sandbox_dll_access(dll: Path, sid: str) -> None:
    from jiuwenbox.supervisor import win_acl, win_constants

    if sandbox_can_load_dll(dll, sid):
        logger.debug("软删除 DLL 已对沙箱用户可读, 跳过 DACL 改写 dll=%s", dll)
        # 读权限已经有了, 仍补一次父目录 traverse (best-effort, 内部吞异常):
        # 自定义安装目录下可能只有 DLL 可读而祖先目录不可穿越.
        win_acl.grant_parent_traverse(str(dll), sid)
        return
    try:
        win_acl.grant_parent_traverse(str(dll), sid)
        win_acl.grant_ace(
            str(dll),
            sid,
            rights=win_constants.ALLOW_READ_EXECUTE_RIGHTS,
            mode="ALLOW",
            recursive=False,
        )
    except Exception as exc:  # 只有"已够用却被拒"才降级, 其余照常抛出
        if (
            getattr(exc, "winerror", None) != _ERROR_ACCESS_DENIED
            or not sandbox_can_load_dll(dll, sid)
        ):
            raise
        logger.warning(
            "改软删除 DLL DACL 被拒, 但沙箱用户已具备读执行权限, 继续注入 dll=%s: %s",
            dll, exc,
        )


def inject_suspended(process_handle: int, *, dns_pipe: str | None = None, recovery: bool = True) -> None:
    """往仍处于挂起状态的进程改导入表，让加载器映射软删除 DLL.

    调用方仅在导入表配置成功后恢复主线程。
    """
    if sys.platform != "win32":
        logger.error("软删除注入被跳过: 非 Windows")
        return
    dll = dll_path(dns_guard=True) if dns_pipe else dll_path()
    if not dll.is_file():
        raise FileNotFoundError(f"soft-delete DLL not found: {dll}")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel.GetModuleHandleW.restype = wintypes.HMODULE
    kernel.LoadLibraryW.argtypes = [wintypes.LPCWSTR]
    kernel.LoadLibraryW.restype = wintypes.HMODULE
    kernel.FreeLibrary.argtypes = [wintypes.HMODULE]
    kernel.FreeLibrary.restype = wintypes.BOOL
    kernel.GetProcAddress.argtypes = [wintypes.HMODULE, ctypes.c_char_p]
    kernel.GetProcAddress.restype = ctypes.c_void_p
    kernel.IsWow64Process.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
    kernel.IsWow64Process.restype = wintypes.BOOL
    process = wintypes.HANDLE(process_handle)
    wow = wintypes.BOOL()
    if not kernel.IsWow64Process(process, ctypes.byref(wow)):
        raise ctypes.WinError(ctypes.get_last_error())
    if wow.value:
        raise RuntimeError("JiuwenBox runner requires a Windows x64 process")
    already = kernel.GetModuleHandleW(str(dll))
    loaded_here = None
    if not already:
        loaded_here = kernel.LoadLibraryW(str(dll))
        if not loaded_here:
            err = ctypes.get_last_error()
            logger.error(
                "软删除 DLL 无法在监督进程加载, 终止受保护启动 winerror=%s dll=%s",
                err, dll,
            )
            raise ctypes.WinError(err)
    module = already or loaded_here
    try:
        entry = b"guard_prepare_sandbox_dns" if dns_pipe else b"guard_prepare_process"
        addr = kernel.GetProcAddress(module, entry)
        if not addr:
            raise RuntimeError(f"Guard DLL is missing {entry.decode('ascii')}: {dll}")
        arguments = [wintypes.HANDLE]
        values = [process]
        if dns_pipe:
            arguments.extend([wintypes.LPCWSTR, wintypes.BOOL])
            values.extend([dns_pipe, recovery])
        patch = ctypes.WINFUNCTYPE(ctypes.c_int, *arguments, use_last_error=True)(addr)
        if not patch(*values):
            err = ctypes.get_last_error()
            logger.error(
                "Guard 导入表准备失败, 终止受保护启动 winerror=%s dll=%s",
                err, dll,
            )
            raise RuntimeError(
                f"Guard import preparation failed (winerror={err}, dll={dll})"
            )
    finally:
        if loaded_here:
            kernel.FreeLibrary(loaded_here)


def _load_error_text() -> str:
    temp = os.environ.get("TEMP") or os.environ.get("TMP") or ""
    if not temp:
        return ""
    path = Path(temp) / "jiuwen-softdelete-error.txt"
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def install_win_soft_delete(archive_dir: str) -> None:
    """把软删除 DLL 装进当前进程。非 Windows 直接返回。装载失败抛错。

    ``archive_dir`` 是回收站不可用时的同卷归档目录，必须非空。
    子进程由 DLL 的 CreateProcessInternalW 钩子继续装入。
    """
    global _LOADED, _NATIVE, _ARCHIVE
    if sys.platform != "win32":
        return
    with _LOAD_LOCK:
        raw = (archive_dir or "").strip()
        if not raw:
            raise RuntimeError("soft-delete archive directory is empty")
        archive = os.path.abspath(raw)
        if _LOADED:
            if os.path.normcase(archive) != os.path.normcase(_ARCHIVE):
                raise RuntimeError("Guard recovery archive is already bound")
            return
        dll = dll_path()
        dll_path("x86")  # Descendants use the sibling Guard without returning to Python.
        if not dll.is_file():
            raise FileNotFoundError(f"agent_security_guard.dll not found: {dll}")
        if not os.environ.get(ENV_RESULTS):
            descriptor, result_path = tempfile.mkstemp(prefix="jiuwenbox-softdelete-", suffix=".jsonl")
            os.close(descriptor)
            os.environ[ENV_RESULTS] = result_path
        os.environ[ENV_ENABLED] = "1"
        os.environ[ENV_ARCHIVE] = archive
        os.environ[ENV_DLL] = str(dll)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.LoadLibraryW.argtypes = [ctypes.c_wchar_p]
        kernel.LoadLibraryW.restype = ctypes.c_void_p
        handle = kernel.LoadLibraryW(str(dll))
        if not handle:
            error = ctypes.get_last_error()
            detail = _load_error_text()
            os.environ.pop(ENV_ENABLED, None)
            os.environ.pop(ENV_ARCHIVE, None)
            os.environ.pop(ENV_DLL, None)
            message = f"failed to load soft-delete DLL {dll} (winerror={error})"
            if detail:
                message = f"{message}: {detail}"
            raise RuntimeError(message)
        api = ctypes.CDLL(str(dll), handle=handle)
        api.guard_open.argtypes = [ctypes.POINTER(_GuardOpenConfig)]
        api.guard_open.restype = ctypes.c_void_p
        api.guard_close.argtypes = [ctypes.c_void_p]
        api.guard_close.restype = wintypes.BOOL
        options = _GuardOpenConfig(ctypes.sizeof(_GuardOpenConfig), 2, 0, None, archive,
                                  os.environ.get(ENV_RECYCLE_PORT), os.environ.get(ENV_RECYCLE_TOKEN),
                                  os.environ.get(ENV_RESULTS))
        lease = api.guard_open(ctypes.byref(options))
        if not lease:
            kernel.FreeLibrary.argtypes = [ctypes.c_void_p]
            kernel.FreeLibrary(handle)
            raise RuntimeError("Could not open Guard recovery binding")
        _NATIVE, _ARCHIVE, _LOADED = (api, lease, kernel, handle), archive, True


def collect_win_soft_delete_results() -> list[dict]:
    """Read completed native result records once, including records from children.

    The JSONL file is retained after closing the lease so final close results
    remain readable. A runner supplies its execution log path; local installs
    use a temporary file whose path is available in ENV_RESULTS.
    """
    path = os.environ.get(ENV_RESULTS)
    if not path:
        return []
    with _RESULT_LOCK:
        records = []
        try:
            with open(path, "rb") as stream:
                offset = _RESULT_OFFSETS.get(path, 0)
                stream.seek(offset)
                for line in stream:
                    if not line.endswith(b"\n"):
                        break
                    if line.strip():
                        try:
                            record = json.loads(line)
                            if not isinstance(record, dict):
                                raise ValueError("expected a JSON object")
                        except (ValueError, RecursionError) as exc:
                            logger.warning("Skipping invalid soft-delete result at %s byte %d: %s", path, offset, exc)
                        else:
                            records.append(record)
                    offset += len(line)
        except FileNotFoundError:
            return []
        _RESULT_OFFSETS[path] = offset
        return records


def uninstall_win_soft_delete() -> None:
    """Release this installer's lease; other native owners remain active."""
    global _NATIVE, _ARCHIVE, _LOADED
    with _LOAD_LOCK:
        if _NATIVE is None:
            return
        api, lease, kernel, handle = _NATIVE
        if not api.guard_close(lease):
            raise RuntimeError("Could not close Guard recovery binding")
        kernel.FreeLibrary.argtypes = [ctypes.c_void_p]
        kernel.FreeLibrary.restype = wintypes.BOOL
        kernel.FreeLibrary(handle)
        _NATIVE, _ARCHIVE, _LOADED = None, None, False


atexit.register(uninstall_win_soft_delete)
