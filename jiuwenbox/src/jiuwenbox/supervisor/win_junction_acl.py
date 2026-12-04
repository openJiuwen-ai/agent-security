# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Grant or remove DELETE on the junction leaf using a verified handle."""

import os
import re
import struct
from contextlib import ExitStack
from pathlib import Path

from jiuwenbox.supervisor import win_constants as const
from jiuwenbox.supervisor.win_acl_recovery import _close_handle, _pin_path


def _is_directory_junction(files, handle) -> bool:
    info = files.GetFileInformationByHandleEx(handle, 1)  # FileStandardInfo
    if not info["Directory"] or info["NumberOfLinks"] != 1:
        return False
    data = files.DeviceIoControl(handle, 0x000900A8, None, 16384)  # FSCTL_GET_REPARSE_POINT
    if len(data) < 16 or struct.unpack_from("<I", data)[0] != 0xA0000003:
        return False
    offset, size = struct.unpack_from("<HH", data, 8)
    if offset % 2 or size % 2 or 16 + offset + size > len(data):
        return False
    substitute = data[16 + offset:16 + offset + size].decode("utf-16-le", "surrogatepass")
    # Directory junctions use a DOS path. Volume mount points use Volume{GUID}.
    return re.fullmatch(r"\\\?\?\\[a-zA-Z]:\\.+", substitute) is not None


def _parse_acl_entries(entries):
    from jiuwenbox.supervisor.win_acl import parse_getace_tuple, sid_dedup_key

    for entry in entries:
        if len(entry) == 5 and isinstance(entry[0], tuple):
            # Object ACEs include GUIDs between the access mask and SID.
            entry = (entry[0], entry[1], entry[-1])
        ace_type, flags, mask, sid = parse_getace_tuple(entry)
        yield ace_type, flags, mask, sid_dedup_key(sid)


def sync_junction_delete(path: str, sids: list, *, grant: bool = False) -> None:
    import pywintypes
    import win32file as files
    import win32security as security

    from jiuwenbox.supervisor.win_acl import sid_dedup_key

    target = Path(os.path.abspath(path))
    with ExitStack() as held:
        parent, _ = _pin_path(held, files, Path(target.anchor), target.parent)
        if grant:
            parent_acl = security.GetKernelObjectSecurity(
                parent, security.DACL_SECURITY_INFORMATION,
            ).GetSecurityDescriptorDacl()
            if parent_acl is None:
                return
            parent_entries = (parent_acl.GetAce(i) for i in range(parent_acl.GetAceCount()))
            inherited = [ace for ace in _parse_acl_entries(parent_entries) if ace[1] & const.CONTAINER_INHERIT_ACE]
            if any(ace[0] != const.ACCESS_ALLOWED_ACE_TYPE for ace in inherited):
                return
            delete_sids = {value for _, _, mask, value in inherited if mask & const.FILE_DELETE_ACCESS}
            sids = [sid for sid in sids if sid_dedup_key(sid) in delete_sids]
            if not sids:
                return
        try:
            handle = files.CreateFile(str(target), 0x02000000, 1, None, 3, 0x02200000, None)
        except pywintypes.error as exc:
            if exc.winerror in {2, 3}:
                return
            raise
        held.callback(_close_handle, handle)
        info = files.GetFileInformationByHandle(handle)
        if not info[0] & 0x400 or not _is_directory_junction(files, handle):
            return
        actual = files.GetFinalPathNameByHandle(handle, 0).removeprefix("\\\\?\\")
        if os.path.normcase(actual) != os.path.normcase(str(target)):
            raise ValueError(f"Junction handle does not match the checked path: {path}")
        flags = security.DACL_SECURITY_INFORMATION
        sd = security.GetKernelObjectSecurity(handle, flags)
        acl = sd.GetSecurityDescriptorDacl()
        if acl is None:
            return
        original = [acl.GetAce(i) for i in range(acl.GetAceCount())]
        entries = list(_parse_acl_entries(original))
        marker = (const.ACCESS_ALLOWED_ACE_TYPE, const.INHERITED_ACE, const.FILE_DELETE_ACCESS)
        if grant:
            if sd.GetSecurityDescriptorControl()[0] & const.SE_DACL_PROTECTED:
                return
            if any(ace_type != const.ACCESS_ALLOWED_ACE_TYPE for ace_type, _, _, _ in entries):
                return
            existing_delete_sids = set()
            for _, ace_flags, mask, sid_key in entries:
                if mask & const.FILE_DELETE_ACCESS and not ace_flags & const.INHERIT_ONLY_ACE:
                    existing_delete_sids.add(sid_key)
            for sid in sids:
                if sid_dedup_key(sid) not in existing_delete_sids:
                    acl.AddAccessAllowedAceEx(
                        acl.GetAclRevision(), const.INHERITED_ACE, const.FILE_DELETE_ACCESS, sid,
                    )
        else:
            target_sids = {sid_dedup_key(sid) for sid in sids}
            for index, entry in reversed(list(enumerate(entries))):
                if entry[:3] == marker and entry[3] in target_sids:
                    acl.DeleteAce(index)
        expected = [acl.GetAce(i) for i in range(acl.GetAceCount())]
        if expected != original:
            sd.SetSecurityDescriptorDacl(1, acl, 0)
            security.SetKernelObjectSecurity(handle, flags, sd)
            readback = security.GetKernelObjectSecurity(handle, flags).GetSecurityDescriptorDacl()
            if readback is None or [readback.GetAce(i) for i in range(readback.GetAceCount())] != expected:
                raise RuntimeError(f"Junction DELETE permission readback failed: {path}")
