"""E1.9-B -- OS caller identity and executor_id authorisation (B.3).

Security model (E1.9-B2 §5.3 / B2.2):
  * the caller identity is obtained by the OPERATING SYSTEM from the Named Pipe
    client token (ImpersonateNamedPipeClient + GetTokenInformation(TokenUser)),
    NEVER from a request field.  A request-supplied ``executor_id`` is only a
    *claim* and is checked against the fixed OS-identity mapping below.
  * ``IdentityAuthorizer.authorize()`` is the single choke point: an OS identity
    with no mapping, or a claimed executor_id outside that identity's allowed
    set, or an executor_id with no fixed public key -> fail closed.
  * ``StaticIdentityProvider`` exists ONLY for unit tests.  It is explicitly
    tagged ``is_os_backed = False`` so a production server can refuse to run on
    it (``require_os_backed=True``).  A simulated identity test can never be
    presented as a real Windows ACL acceptance test.
"""

from __future__ import annotations

import ctypes
import re
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Mapping, Protocol, runtime_checkable

from .journal_service_config import ServiceConfig, ServiceConfigError


# Use use_last_error=True so ctypes.get_last_error() reflects Win32 GetLastError.
# (ctypes.windll.* does NOT capture GetLastError reliably.)
_KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
_ADVAPI32 = ctypes.WinDLL("advapi32", use_last_error=True)

_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TOKEN_QUERY = 0x0008


class CallerIdentityError(PermissionError):
    """Reject a call because its authenticated identity is absent/invalid."""


@dataclass(frozen=True)
class CallerIdentity:
    """An identity asserted by the transport (not by the request body)."""

    sid: str
    account: str
    via: str
    is_os_backed: bool

    def describe(self) -> str:
        return f"{self.account}[{self.sid}] via {self.via}"


# ---------------------------------------------------------------------------
# Win32 token helpers (ctypes, stdlib only -- no pywin32 dependency)
# ---------------------------------------------------------------------------
class _SID_IDENTIFIER_AUTHORITY(ctypes.Structure):
    _fields_ = [("Value", ctypes.c_ubyte * 6)]


class _SID(ctypes.Structure):
    _fields_ = [
        ("Revision", ctypes.c_ubyte),
        ("SubAuthorityCount", ctypes.c_ubyte),
        ("IdentifierAuthority", _SID_IDENTIFIER_AUTHORITY),
        ("SubAuthority", wintypes.DWORD * 1),
    ]


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.POINTER(_SID)), ("Attributes", wintypes.DWORD)]


class _TOKEN_USER(ctypes.Structure):
    _fields_ = [("User", _SID_AND_ATTRIBUTES)]


_TOKEN_USER_CLASS = 1
_ERROR_INSUFFICIENT_BUFFER = 122


def _last_error() -> int:
    return ctypes.get_last_error()


def _sid_to_string(sid_ptr: ctypes.POINTER(_SID)) -> str:
    advapi32 = _ADVAPI32
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.POINTER(_SID), ctypes.POINTER(wintypes.LPWSTR)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    kernel32 = _KERNEL32
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL
    out = wintypes.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(out)):
        raise CallerIdentityError(f"ConvertSidToStringSidW failed: {_last_error()}")
    try:
        return ctypes.wstring_at(out)
    finally:
        kernel32.LocalFree(out)


def _sid_to_account(sid_ptr: ctypes.POINTER(_SID)) -> str:
    advapi32 = _ADVAPI32
    advapi32.LookupAccountSidW.argtypes = [
        wintypes.LPCWSTR, ctypes.POINTER(_SID),
        wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
        wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.LookupAccountSidW.restype = wintypes.BOOL
    name_size = wintypes.DWORD(0)
    domain_size = wintypes.DWORD(0)
    use = wintypes.DWORD(0)
    ok = advapi32.LookupAccountSidW(
        None, sid_ptr, None, ctypes.byref(name_size),
        None, ctypes.byref(domain_size), ctypes.byref(use),
    )
    if ok or _last_error() != _ERROR_INSUFFICIENT_BUFFER:
        # Some SIDs have no account name (e.g. service SIDs); fall back to SID.
        return _sid_to_string(sid_ptr)
    name_buf = ctypes.create_unicode_buffer(name_size.value)
    domain_buf = ctypes.create_unicode_buffer(domain_size.value)
    if not advapi32.LookupAccountSidW(
        None, sid_ptr, name_buf, ctypes.byref(name_size),
        domain_buf, ctypes.byref(domain_size), ctypes.byref(use),
    ):
        return _sid_to_string(sid_ptr)
    if domain_buf.value:
        return f"{domain_buf.value}\\{name_buf.value}"
    return name_buf.value


def current_process_identity() -> CallerIdentity:
    """Return the SID/account of the CURRENT process (used for ACL config/test)."""
    kernel32 = _KERNEL32
    advapi32 = _ADVAPI32
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    htok = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(htok)):
        raise CallerIdentityError(f"OpenProcessToken failed: {_last_error()}")
    try:
        return _identity_from_token(htok, via="WIN32_PROCESS_TOKEN")
    finally:
        kernel32.CloseHandle(htok)


def _identity_from_token(htok: wintypes.HANDLE, *, via: str) -> CallerIdentity:
    advapi32 = ctypes.windll.advapi32
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID,
        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    needed = wintypes.DWORD(0)
    advapi32.GetTokenInformation(htok, _TOKEN_USER_CLASS, None, 0, ctypes.byref(needed))
    buf = ctypes.create_string_buffer(needed.value)
    if not advapi32.GetTokenInformation(htok, _TOKEN_USER_CLASS, buf, needed.value, ctypes.byref(needed)):
        raise CallerIdentityError(f"GetTokenInformation(TokenUser) failed: {_last_error()}")
    token_user = ctypes.cast(buf, ctypes.POINTER(_TOKEN_USER)).contents
    sid_ptr = token_user.User.Sid
    return CallerIdentity(
        sid=_sid_to_string(sid_ptr),
        account=_sid_to_account(sid_ptr),
        via=via,
        is_os_backed=True,
    )


def identity_from_pipe_client_pid(pipe_handle: wintypes.HANDLE) -> CallerIdentity:
    """Resolve the Connected pipe client's OS identity via its process token.

    The server asks the OS for the connected client's PROCESS ID
    (GetNamedPipeClientProcessId), opens that process and reads its token user
    SID.  This is an OS-supplied identity (never from the request body) and,
    unlike impersonation, also works when client and server share a process
    (our in-process acceptance test).  In production the client is a separate
    Executor process and this yields that process's account SID.
    """
    kernel32 = _KERNEL32
    advapi32 = _ADVAPI32
    kernel32.GetNamedPipeClientProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetNamedPipeClientProcessId.restype = wintypes.BOOL
    pid = wintypes.DWORD(0)
    ctypes.set_last_error(0)
    if not kernel32.GetNamedPipeClientProcessId(pipe_handle, ctypes.byref(pid)):
        raise CallerIdentityError(f"GetNamedPipeClientProcessId failed: last_error={ctypes.get_last_error()}")
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    ctypes.set_last_error(0)
    hproc = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
    if not hproc:
        raise CallerIdentityError(f"OpenProcess({pid.value}) failed: last_error={ctypes.get_last_error()}")
    try:
        advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        htok = wintypes.HANDLE()
        ctypes.set_last_error(0)
        if not advapi32.OpenProcessToken(hproc, _TOKEN_QUERY, ctypes.byref(htok)):
            raise CallerIdentityError(f"OpenProcessToken failed: last_error={ctypes.get_last_error()}")
        try:
            ident = _identity_from_token(htok, via="WIN32_PIPE_CLIENT_PID")
            return CallerIdentity(sid=ident.sid, account=ident.account, via=ident.via, is_os_backed=True)
        finally:
            kernel32.CloseHandle(htok)
    finally:
        kernel32.CloseHandle(hproc)


def identity_from_impersonated_pipe(pipe_handle: wintypes.HANDLE) -> CallerIdentity:
    """Impersonate a connected Named Pipe client and read its token identity.

    Called by the server immediately after ``ConnectNamedPipe``.  Reverts the
    thread impersonation before returning.  This is the REAL OS identity path.
    """
    kernel32 = _KERNEL32
    advapi32 = _ADVAPI32
    advapi32.ImpersonateNamedPipeClient.argtypes = [wintypes.HANDLE]
    advapi32.ImpersonateNamedPipeClient.restype = wintypes.BOOL
    ctypes.set_last_error(0)
    impersonated = advapi32.ImpersonateNamedPipeClient(pipe_handle)
    impersonation_err = ctypes.get_last_error()
    if not impersonated:
        raise CallerIdentityError(f"ImpersonateNamedPipeClient failed: last_error={impersonation_err}")
    htok = wintypes.HANDLE()
    try:
        advapi32.OpenThreadToken.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, ctypes.POINTER(wintypes.HANDLE)
        ]
        advapi32.OpenThreadToken.restype = wintypes.BOOL
        if not advapi32.OpenThreadToken(
            kernel32.GetCurrentThread(), _TOKEN_QUERY, True, ctypes.byref(htok)
        ):
            raise CallerIdentityError(f"OpenThreadToken failed: {_last_error()}")
        return _identity_from_token(htok, via="WIN32_NAMED_PIPE_IMPERSONATION")
    finally:
        if htok:
            kernel32.CloseHandle(htok)
        advapi32.RevertToSelf.argtypes = []
        advapi32.RevertToSelf.restype = wintypes.BOOL
        if not advapi32.RevertToSelf():
            raise CallerIdentityError(f"RevertToSelf failed: {_last_error()}")


# ---------------------------------------------------------------------------
# Identity provider abstraction
# ---------------------------------------------------------------------------
@runtime_checkable
class IdentityProvider(Protocol):
    is_os_backed: bool
    def authenticate(self) -> CallerIdentity: ...


class StaticIdentityProvider:
    """TEST-ONLY provider; returns a fixed identity supplied by the test.

    ``is_os_backed`` is False.  A production server constructed with
    ``require_os_backed=True`` refuses this provider.
    """

    is_os_backed = False

    def __init__(self, identity: CallerIdentity) -> None:
        self._identity = identity

    def authenticate(self) -> CallerIdentity:
        return self._identity


class HandleIdentityProvider:
    """OS-backed provider that reads identity from an impersonated pipe handle."""

    is_os_backed = True

    def __init__(self, pipe_handle: wintypes.HANDLE) -> None:
        self._handle = pipe_handle

    def authenticate(self) -> CallerIdentity:
        return identity_from_impersonated_pipe(self._handle)


class PipeClientPidIdentityProvider:
    """OS-backed provider using the pipe client's process token (primary path)."""

    is_os_backed = True

    def __init__(self, pipe_handle: wintypes.HANDLE) -> None:
        self._handle = pipe_handle

    def authenticate(self) -> CallerIdentity:
        return identity_from_pipe_client_pid(self._handle)


class IdentityAuthorizer:
    """Fixed OS-identity -> executor_id -> public-key authorisation (B.3)."""

    def __init__(self, config: ServiceConfig, *, require_os_backed: bool = True) -> None:
        self._config = config
        self._require_os_backed = require_os_backed

    def authorize(self, caller: CallerIdentity, claimed_executor_id: str) -> str:
        """R-A2: resolve identity from OS SID only; the claim is checked, never trusted."""
        if self._require_os_backed and not caller.is_os_backed:
            raise CallerIdentityError("caller identity is not OS-backed (simulated identities are not accepted by the production server)")
        if not isinstance(claimed_executor_id, str) or not claimed_executor_id:
            raise CallerIdentityError("claimed executor_id must be a non-empty string")
        # SID is the sole primary key (D2 §1.3/§2.3).  No account-name fallback.
        try:
            executor_id = self._config.executor_id_for_sid(caller.sid)
        except ServiceConfigError as exc:
            raise CallerIdentityError(f"OS identity {caller.describe()}: {exc}") from exc
        if claimed_executor_id != executor_id:
            raise CallerIdentityError(
                f"executor_id claim {claimed_executor_id!r} != SID-bound executor_id {executor_id!r}"
            )
        return executor_id

    def authorize_read(self, caller: CallerIdentity) -> str:
        """R-A2: read calls also resolve the SID-bound executor_id (never 'known SID' only)."""
        if self._require_os_backed and not caller.is_os_backed:
            raise CallerIdentityError("caller identity is not OS-backed")
        try:
            return self._config.executor_id_for_sid(caller.sid)
        except ServiceConfigError as exc:
            raise CallerIdentityError(f"OS identity {caller.describe()}: {exc}") from exc


# ---------------------------------------------------------------------------
# R-A2 / D2 §2.5: Executor-side local OS identity binding.
# ---------------------------------------------------------------------------
class ExecutorIdentityBindingError(PermissionError):
    """R-A2: the local process OS identity could not be bound to an executor_id."""


class ProcessIdentityProvider:
    """Production provider: the CURRENT executor process OS token SID."""

    is_os_backed = True

    def authenticate(self) -> CallerIdentity:
        return current_process_identity()


# R1.1: the ONLY identity source a production-bound binding may use.  An
# ``is_os_backed`` boolean is NOT proof: a test provider can set it True.  A
# production binding therefore checks the provider's *exact type* and the
# identity's *source tag* (``via``), both produced only by real Win32 token code.
_PRODUCTION_PROVIDER_TYPE = ProcessIdentityProvider
_PRODUCTION_IDENTITY_VIA = "WIN32_PROCESS_TOKEN"
_SID_PREFIX = "S-1-"


# R2.2: complete Windows SID string grammar.  A bare ``startswith("S-1-")``
# is NOT validation: it accepts ``S-1-evil``, non-numeric/out-of-range fields
# and extra separator segments.  This validator is pure Python (stdlib only),
# so the same rule applies on Windows AND in non-Windows unit tests; no Win32
# dependency is introduced.  It mirrors the S-R-I-S... string form produced by
# ConvertSidToStringSidW and accepted by ConvertStringSidToSidW:
#   * revision must be exactly 1 (Windows SID_REVISION);
#   * identifier authority is decimal in [0, 2^48-1] OR 0x-hex in the same
#     range (ConvertSidToStringSidW emits 0x... for authorities > 2^32-1);
#   * 1..15 sub-authorities, each decimal in [0, 2^32-1];
#   * no empty segments, signs, whitespace, or extra separators.
# Canonical form is the ORIGINAL string: mapping semantics keep the exact
# deployment-supplied SID text (no case/leading-zero rewriting).
_SID_REVISION = "1"
_SID_MAX_IDENTIFIER_AUTHORITY = (1 << 48) - 1
_SID_MAX_SUB_AUTHORITY = (1 << 32) - 1
_SID_MAX_SUB_AUTHORITIES = 15
_SID_NUMERIC_RE = re.compile(r"^[0-9]+$")
_SID_HEX_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")

# R3.2: bound every numeric field BEFORE int() conversion.  Python 3.11+
# raises ValueError for integer strings above ``sys.get_int_max_str_digits()``
# (default 4300) and is unbounded on older builds; a hostile SID with a
# multi-megabyte digit run must be rejected deterministically, never leak an
# exception into an identity check.  The longest legitimate component is the
# 2^48-1 identifier authority: 15 decimal digits or 12 hex digits (excluding
# the ``0x`` prefix).  A sub-authority is at most 2^32-1 = 10 decimal digits.
# The whole-string cap is generous (S-1- + 0x + 12 hex + 15*11 decimal + 17
# separators) but firmly finite.
_SID_MAX_TOTAL_CHARS = 256
_SID_MAX_AUTHORITY_DEC_DIGITS = 15
_SID_MAX_AUTHORITY_HEX_DIGITS = 12
_SID_MAX_SUB_DIGITS = 10


def is_valid_sid(value: object) -> bool:
    """R2.2 / R3.2: strict, platform-independent Windows SID validation.

    Returns True only for ``S-1-<authority>-<sub>...`` with 1..15 numeric
    sub-authorities in range.  Rejects non-str, empty, whitespace-padded,
    ``S-1-evil``, missing/extra segments, non-decimal and out-of-range fields.
    R3.2: all field lengths are bounded before conversion, so arbitrarily long
    numeric input returns False instead of raising (no unbounded ``int()``).
    """
    if not isinstance(value, str) or not value:
        return False
    if len(value) > _SID_MAX_TOTAL_CHARS:
        return False
    if value != value.strip():
        return False
    parts = value.split("-")
    if len(parts) < 3 or parts[0] != "S":
        return False
    if parts[1] != _SID_REVISION:
        return False
    authority = parts[2]
    if _SID_HEX_RE.match(authority):
        digits = authority[2:]
        if len(digits) > _SID_MAX_AUTHORITY_HEX_DIGITS:
            return False
        try:
            authority_value = int(digits, 16)
        except (ValueError, OverflowError):
            return False
    elif _SID_NUMERIC_RE.match(authority):
        if len(authority) > _SID_MAX_AUTHORITY_DEC_DIGITS:
            return False
        try:
            authority_value = int(authority, 10)
        except (ValueError, OverflowError):
            return False
    else:
        return False
    if authority_value > _SID_MAX_IDENTIFIER_AUTHORITY:
        return False
    subs = parts[3:]
    if not (1 <= len(subs) <= _SID_MAX_SUB_AUTHORITIES):
        return False
    for sub in subs:
        if not _SID_NUMERIC_RE.match(sub):
            return False
        if len(sub) > _SID_MAX_SUB_DIGITS:
            return False
        try:
            if int(sub, 10) > _SID_MAX_SUB_AUTHORITY:
                return False
        except (ValueError, OverflowError):
            return False
    return True


class ExecutorIdentityBinding:
    """Bind the local executor process OS SID to exactly one executor_id.

    Construction boundary (R1.1)::

        ExecutorIdentityBinding.for_production(mapping, ...)  # real OS token only
        ExecutorIdentityBinding.for_testing(mapping, provider=...)  # explicit test seam

    The generic ``__init__`` is the TEST/internal seam: it accepts an injected
    provider and is marked ``production_boundary=False``.  Only
    :meth:`for_production` creates a production-bound binding; it pins the
    provider to :class:`ProcessIdentityProvider` and refuses any injection.
    ``resolve()`` enforces provider exact type + identity source tag on a
    production boundary, so a custom provider returning ``is_os_backed=True``
    can NEVER obtain production identity status.

    The mapping is deployment-supplied, fixed at construction and immutable.
    Requests, Receipt fields and INTENT self-reported executor_id can NEVER
    supply or override the local identity.  Any resolution failure fails closed.
    """

    def __init__(
        self,
        sid_to_executor_id: Mapping[str, str],
        *,
        identity_provider: IdentityProvider | None = None,
        require_os_backed: bool = True,
        _production_boundary: bool = False,
    ) -> None:
        if not isinstance(sid_to_executor_id, Mapping) or not sid_to_executor_id:
            raise ExecutorIdentityBindingError("local SID-to-executor_id mapping must be a non-empty mapping")
        resolved: dict[str, str] = {}
        for sid, executor_id in sid_to_executor_id.items():
            if not isinstance(sid, str) or not sid:
                raise ExecutorIdentityBindingError("local mapping keys must be non-empty SID strings")
            # R2.2: full grammar on the production boundary; the explicit test
            # seam (for_testing) keeps the historic prefix rule so injected
            # synthetic SIDs (e.g. S-1-5-99-TEST) remain usable in unit tests.
            if _production_boundary:
                if not is_valid_sid(sid):
                    raise ExecutorIdentityBindingError(
                        f"local mapping key {sid!r} is not a complete Windows SID"
                    )
            elif not sid.startswith(_SID_PREFIX):
                raise ExecutorIdentityBindingError(
                    f"local mapping key {sid!r} is not an OS SID (must start with {_SID_PREFIX!r})"
                )
            if not isinstance(executor_id, str) or not executor_id:
                raise ExecutorIdentityBindingError(f"local mapping for SID {sid!r} has no executor_id")
            if sid in resolved:
                raise ExecutorIdentityBindingError(f"duplicate local SID binding for {sid!r}")
            resolved[sid] = executor_id
        self._map = MappingProxyType(resolved)
        self._production_boundary = bool(_production_boundary)
        if _production_boundary and identity_provider is not None:
            # A production boundary may never be assembled with an injected
            # provider; that would let a test seam masquerade as production.
            raise ExecutorIdentityBindingError(
                "PRODUCTION_BOUNDARY_REJECTS_INJECTED_PROVIDER"
            )
        self._provider: IdentityProvider = (
            identity_provider if identity_provider is not None else ProcessIdentityProvider()
        )
        self._require_os_backed = require_os_backed

    # -- construction boundary (R1.1) -------------------------------------------
    @classmethod
    def for_production(
        cls, sid_to_executor_id: Mapping[str, str], *, require_os_backed: bool = True
    ) -> "ExecutorIdentityBinding":
        """Trusted production constructor: real OS-token provider, no injection."""
        return cls(
            sid_to_executor_id,
            identity_provider=None,
            require_os_backed=require_os_backed,
            _production_boundary=True,
        )

    @classmethod
    def for_testing(
        cls,
        sid_to_executor_id: Mapping[str, str],
        *,
        identity_provider: IdentityProvider,
        require_os_backed: bool = True,
    ) -> "ExecutorIdentityBinding":
        """Explicit TEST seam: injected provider, never a production boundary."""
        return cls(
            sid_to_executor_id,
            identity_provider=identity_provider,
            require_os_backed=require_os_backed,
            _production_boundary=False,
        )

    # R2.1: deployment-supplied local SID->executor_id config file.
    #
    # TRUST BOUNDARY (R1-R2): ``verify_private_file`` checks only the DACL
    # *shape* (service SID has an allow ACE, no broad principals, forbidden
    # SIDs have no read/write ACE, DENY ACEs are expected/strong, no unparsed
    # ACEs).  It does NOT and cannot prove WHO wrote the file or that its bytes
    # were not altered by a principal with legitimate write access.  File
    # provenance remains a DEPLOYMENT PRECONDITION (ADMIN-provisioned PROTECTED
    # DACL + trusted provisioning path); no new trust root is introduced here.
    #
    # R2.1 hardening: a PRODUCTION-bound config load MUST present a non-empty
    # allowed-SID list and MUST pass a real verify_private_file() DACL check.
    # Missing/empty/malformed/duplicate allow-list or any ACL failure fails
    # closed -- there is no longer a path that returns a production-bound
    # binding with ACL verification silently skipped.
    @classmethod
    def from_config_file(
        cls,
        path: str | Path,
        *,
        service_sid: str | None = None,
        allowed_sids: tuple[str, ...] | None = None,
        forbidden_write_sids: tuple[str, ...] = (),
    ) -> "ExecutorIdentityBinding":
        """R3.1: production-bound load, ACL pinned to a UNIQUE real service SID.

        ``service_sid`` is the Journal Service account SID -- the real identity
        that owns the private file.  Its trustworthy source is the deployment
        config (``ServiceConfig.journal_service_sid`` / ADMIN-provisioned), an
        EXTERNAL precondition: this API never guesses it from the DACL, never
        derives it from ``allowed_client_sids``, and never lets SYSTEM,
        Administrators or a broad principal stand in for it.  A missing, empty,
        malformed or system-principal ``service_sid`` fails closed.

        ``allowed_sids`` (R2) is retained only as the ACL allow-list and must be
        exactly ``(service_sid,)``: the ACL identity check is bound to the same
        Service SID used for the trust decision.  A caller cannot pass an
        arbitrary legal-but-different SID to masquerade as the service.
        """
        from .allocation_snapshot import AllocationSnapshotError, strict_json_loads

        config_path = Path(path)
        try:
            text = config_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ExecutorIdentityBindingError(f"LOCAL_CONFIG_UNREADABLE: {exc}") from exc
        try:
            data = strict_json_loads(text)
        except (AllocationSnapshotError, ValueError) as exc:
            raise ExecutorIdentityBindingError(f"LOCAL_CONFIG_PARSE_ERROR: {exc}") from exc
        if not isinstance(data, Mapping):
            raise ExecutorIdentityBindingError("LOCAL_CONFIG_INVALID: root must be a mapping")
        raw = data.get("sid_to_executor_id")
        if not isinstance(raw, Mapping) or not raw:
            raise ExecutorIdentityBindingError(
                "LOCAL_CONFIG_SID_MAP_INVALID: 'sid_to_executor_id' must be a non-empty mapping"
            )
        # R2.2: config SIDs use the same complete grammar as runtime Token SIDs.
        for sid, executor_id in raw.items():
            if not is_valid_sid(sid):
                raise ExecutorIdentityBindingError(
                    f"LOCAL_CONFIG_SID_INVALID: key {sid!r} is not a complete Windows SID"
                )
            if not isinstance(executor_id, str) or not executor_id:
                raise ExecutorIdentityBindingError(
                    f"LOCAL_CONFIG_EXECUTOR_ID_INVALID for SID {sid!r}"
                )

        # All ACL API symbols are imported once, fail-closed.  A platform where
        # the Win32 ACL module is unavailable cannot perform a production-bound
        # load (deployment precondition).
        try:
            from .journal_fileacl import (
                BROAD_PRINCIPAL_SIDS,
                WELL_KNOWN_ALLOW_SIDS,
                FileACLError,
                verify_private_file,
            )
        except ImportError as exc:  # ACL API unavailable on this platform
            raise ExecutorIdentityBindingError(
                f"LOCAL_CONFIG_ACL_UNAVAILABLE: ACL API not available ({exc}); "
                "production config loading refused (deployment precondition: Win32 ACL)"
            ) from exc

        # (R3.1) The UNIQUE real Journal Service SID must be supplied by the
        # caller from its trusted deployment source.  No inference from the
        # DACL, the config payload or the client allow-list is permitted.
        if not isinstance(service_sid, str) or not service_sid:
            raise ExecutorIdentityBindingError(
                "LOCAL_CONFIG_SERVICE_SID_REQUIRED: production config loading requires a "
                "single service_sid from the trusted deployment source (deployment precondition)"
            )
        if not is_valid_sid(service_sid):
            raise ExecutorIdentityBindingError(
                f"LOCAL_CONFIG_SERVICE_SID_INVALID: {service_sid!r} is not a complete Windows SID"
            )
        if service_sid in WELL_KNOWN_ALLOW_SIDS or service_sid in BROAD_PRINCIPAL_SIDS:
            raise ExecutorIdentityBindingError(
                f"LOCAL_CONFIG_SERVICE_SID_NOT_DEDICATED: {service_sid!r} is a system/broad "
                "principal, not the Journal Service account (deployment precondition)"
            )

        # (R2.1 + R3.1) Validate the ACL allow-list BEFORE use: non-empty, each
        # a complete SID, no duplicates, and BOUND to the unique service SID.
        if not allowed_sids:
            raise ExecutorIdentityBindingError(
                "LOCAL_CONFIG_ACL_REQUIRED: production config loading requires a non-empty "
                "allowed_sids tuple (deployment precondition: configure service SID)"
            )
        if not isinstance(allowed_sids, (tuple, list)):
            raise ExecutorIdentityBindingError("LOCAL_CONFIG_ACL_ALLOWED_SIDS_INVALID")
        seen: set[str] = set()
        for sid in allowed_sids:
            if not is_valid_sid(sid):
                raise ExecutorIdentityBindingError(
                    f"LOCAL_CONFIG_ACL_SID_INVALID: allowed_sids entry {sid!r} is not a complete Windows SID"
                )
            if sid in seen:
                raise ExecutorIdentityBindingError(
                    f"LOCAL_CONFIG_ACL_SID_DUPLICATE: {sid!r}"
                )
            seen.add(sid)
        # The ACL identity check must be about the SAME Service SID the trust
        # decision uses; a legal-but-different SID may not masquerade.
        if tuple(allowed_sids) != (service_sid,):
            raise ExecutorIdentityBindingError(
                "LOCAL_CONFIG_ACL_SERVICE_SID_MISMATCH: allowed_sids must be exactly "
                f"(service_sid,) = ({service_sid!r},); got {tuple(allowed_sids)!r}"
            )
        seen_fw: set[str] = set()
        for sid in forbidden_write_sids:
            if not is_valid_sid(sid):
                raise ExecutorIdentityBindingError(
                    f"LOCAL_CONFIG_ACL_SID_INVALID: forbidden_write_sids entry {sid!r} is not a complete Windows SID"
                )
            if sid in seen_fw:
                raise ExecutorIdentityBindingError(
                    f"LOCAL_CONFIG_ACL_SID_DUPLICATE: {sid!r}"
                )
            seen_fw.add(sid)

        # (R2.1 + R3.1) Mandatory DACL shape check on the config file itself,
        # bound to the unique service SID.  A missing/unreadable ACL or any
        # policy violation raises FileACLError and fails closed; there is no
        # "ACL absent => trusted" branch.
        try:
            verify_private_file(
                config_path,
                allowed_sids=tuple(allowed_sids),
                forbidden_write_sids=tuple(forbidden_write_sids),
            )
        except FileACLError as exc:
            raise ExecutorIdentityBindingError(f"LOCAL_CONFIG_ACL_UNSAFE: {exc}") from exc
        return cls.for_production(dict(raw))

    @property
    def is_production_boundary(self) -> bool:
        return self._production_boundary

    def resolve(self) -> str:
        """Return the executor_id bound to the current process OS SID, or fail closed."""
        try:
            identity = self._provider.authenticate()
        except Exception as exc:  # noqa: BLE001 - OS identity failures must fail closed
            raise ExecutorIdentityBindingError(f"OS_IDENTITY_UNAVAILABLE: {exc}") from exc
        if not isinstance(identity, CallerIdentity):
            raise ExecutorIdentityBindingError("OS_IDENTITY_INVALID")
        if self._require_os_backed and not identity.is_os_backed:
            raise ExecutorIdentityBindingError("OS_IDENTITY_NOT_OS_BACKED")
        if not isinstance(identity.sid, str) or not identity.sid:
            raise ExecutorIdentityBindingError("OS_IDENTITY_MISSING_SID")
        # R2.2: runtime Token SID and config SID share the SAME full grammar.
        # Production boundary is strict; a test seam may use synthetic SIDs.
        if self._production_boundary:
            if not is_valid_sid(identity.sid):
                raise ExecutorIdentityBindingError("OS_IDENTITY_SID_FORMAT_INVALID")
        elif not identity.sid.startswith(_SID_PREFIX):
            raise ExecutorIdentityBindingError("OS_IDENTITY_SID_FORMAT_INVALID")
        if self._production_boundary:
            # R1.1: a boolean is not proof.  Require the exact trusted provider
            # type AND the real Win32-token source tag.  A custom provider that
            # returns is_os_backed=True fails both checks.
            if type(self._provider) is not _PRODUCTION_PROVIDER_TYPE:
                raise ExecutorIdentityBindingError("PRODUCTION_IDENTITY_PROVIDER_INVALID")
            if identity.via != _PRODUCTION_IDENTITY_VIA:
                raise ExecutorIdentityBindingError("PRODUCTION_IDENTITY_SOURCE_INVALID")
        executor_id = self._map.get(identity.sid)
        if executor_id is None:
            raise ExecutorIdentityBindingError(
                f"NO_EXECUTOR_MAPPING for local OS SID {identity.sid!r}"
            )
        return executor_id


__all__ = [
    "CallerIdentity",
    "CallerIdentityError",
    "IdentityProvider",
    "StaticIdentityProvider",
    "HandleIdentityProvider",
    "PipeClientPidIdentityProvider",
    "IdentityAuthorizer",
    "ExecutorIdentityBindingError",
    "ExecutorIdentityBinding",
    "is_valid_sid",
    "ProcessIdentityProvider",
    "current_process_identity",
    "identity_from_pipe_client_pid",
    "identity_from_impersonated_pipe",
]
