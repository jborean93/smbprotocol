# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

from __future__ import annotations

import atexit
import dataclasses
import logging
import ntpath
import threading
import uuid
from typing import Any, Literal, Optional

from smbprotocol._text import to_text
from smbprotocol.connection import Capabilities, Connection
from smbprotocol.dfs import (
    DFSReferralEntryFlags,
    DFSReferralRequest,
    DFSReferralResponse,
    DomainEntry,
    ReferralEntry,
)
from smbprotocol.exceptions import (
    BadNetworkName,
    FSDriverRequired,
    InvalidParameter,
    ObjectPathNotFound,
)
from smbprotocol.ioctl import CtlCode, IOCTLFlags, SMB2IOCTLRequest, SMB2IOCTLResponse
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect

log = logging.getLogger(__name__)

AuthProtocol = Literal["negotiate", "ntlm", "kerberos"]

# The connection pool of the initial default client.
_SMB_CONNECTIONS: dict[str, Connection] = {}

_DEFAULT_CLIENT: Client | None = None
_DEFAULT_CLIENT_LOCK = threading.Lock()

# Clients that have opened a connection in their own pool and have not been closed, used for the cleanup on exit.
_OPEN_CLIENTS: set[Client] = set()

# The kwargs used to select and connect to a server, any other kwargs are specific to the function being called.
_CONNECTION_KWARGS = frozenset(
    [
        "username",
        "password",
        "port",
        "encrypt",
        "connection_timeout",
        "connection_cache",
        "auth_protocol",
        "require_signing",
        "client",
    ]
)


@dataclasses.dataclass(frozen=True)
class _ServerSettings:
    """The connection settings for a server, None means the setting is not set."""

    port: int | None = None
    username: str | None = None
    password: str | None = dataclasses.field(default=None, repr=False)
    encrypt: bool | None = None
    connection_timeout: int | None = None
    auth_protocol: AuthProtocol | None = None
    require_signing: bool | None = None


class Client:
    """An SMB client with its own settings, connections, and DFS caches.

    A client can be used by specifying it with the `client` kwarg on any of the `smbclient` functions. Functions called
    without one use the default client, see :func:`get_default_client` and :func:`set_default_client`.

    The connection settings used for a server are selected in the following order:

    1. The kwargs specified on the function being called
    2. The settings for that server specified with :meth:`add_server`
    3. The defaults for the client

    The settings specified with :meth:`add_server` are only used for that server, including when it is the target of a
    DFS referral. The kwargs specified on a function are used for every server the function connects to.

    The client can be used as a context manager to close its connections. It can still be used after being closed, new
    connections are opened as they are needed.

    :param client_guid: The client GUID used when creating a connection to the server.
    :param username: Default username used when creating a new SMB session.
    :param password: Default password used when creating a new SMB session.
    :param domain_controller: The domain controller hostname. When set a DFS referral request is sent to this hostname
        to populate the domain cache. As this happens straight away, use `client.domain_controller = ...` after
        :meth:`add_server` if the domain controller needs its own settings.
    :param skip_dfs: Whether to skip using any DFS referral checks and treat any path as a normal path.
    :param auth_protocol: The default authentication protocol, can be 'negotiate', 'ntlm', or 'kerberos'.
    :param require_secure_negotiate: Whether to verify the negotiated dialects and capabilities on the connection to a
        share to protect against MitM downgrade attacks.
    """

    def __init__(
        self,
        *,
        client_guid: uuid.UUID | None = None,
        username: str | None = None,
        password: str | None = None,
        domain_controller: str | None = None,
        skip_dfs: bool = False,
        auth_protocol: AuthProtocol = "negotiate",
        require_secure_negotiate: bool = True,
    ) -> None:
        self.client_guid = client_guid or uuid.uuid4()
        self.username = username
        self.password = password
        self.skip_dfs = skip_dfs
        self.auth_protocol = auth_protocol
        self.require_secure_negotiate = require_secure_negotiate

        self._connections: dict[str, Connection] = {}
        self._servers: dict[str, _ServerSettings] = {}
        self._domain_controller: str | None = None
        self._domain_cache: list[DomainEntry] = []
        self._referral_cache: list[ReferralEntry] = []

        # This can connect to the server so must be done once everything else has been set.
        self.domain_controller = domain_controller

    def __enter__(self) -> Client:
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    @property
    def domain_controller(self):
        return self._domain_controller

    @domain_controller.setter
    def domain_controller(self, value):
        """Setting the domain controller will try to get any DFS domain referrals for future lookups."""
        if self._domain_controller == value:
            return

        self._domain_controller = value
        self._domain_cache = []

        if not value or self.skip_dfs:
            return

        ipc_tree = get_smb_tree(rf"\\{value}\IPC$", client=self)[0]
        try:
            domain_referral_response = dfs_request(ipc_tree, "")
        except InvalidParameter:
            log.warning(
                "Specified domain controller %s return STATUS_INVALID_PARAMETER, cannot use as DFS domain "
                "cache source",
                value,
            )
            return

        for domain_referral in domain_referral_response["referral_entries"].get_value():
            if not domain_referral["referral_entry_flags"].has_flag(DFSReferralEntryFlags.NAME_LIST_REFERRAL):
                continue

            self._domain_cache.append(DomainEntry(domain_referral))

    def add_server(
        self,
        server: str,
        *,
        port: int | None = None,
        username: str | None = None,
        password: str | None = None,
        encrypt: bool | None = None,
        connection_timeout: int | None = None,
        auth_protocol: AuthProtocol | None = None,
        require_signing: bool | None = None,
    ) -> None:
        """
        Sets the connection settings to use for a server. This does not connect to the server and replaces any settings
        already set for it. Anything not specified uses the client default. Connections that are already open are not
        changed.

        :param server: The server name as it is used in the UNC path.
        :param port: The port to connect with.
        :param username: The username to connect with.
        :param password: The password for username. The client's default password is not used if only the username is
            specified.
        :param encrypt: Whether to force encryption or not.
        :param connection_timeout: The timeout used for the initial connection.
        :param auth_protocol: The authentication protocol, can be 'negotiate', 'ntlm', or 'kerberos'.
        :param require_signing: Whether signing is required on SMB messages.
        """
        if not server or "\\" in server or "/" in server:
            raise ValueError(f"The server must be a server name and not a path: '{server}'")
        if password is not None and username is None:
            raise ValueError("The username must be specified when specifying the password for a server")

        self._servers[server.lower()] = _ServerSettings(
            port=port,
            username=username,
            password=password,
            encrypt=encrypt,
            connection_timeout=connection_timeout,
            auth_protocol=auth_protocol,
            require_signing=require_signing,
        )

    def connect(self, server: str) -> Session:
        """
        Connects to the server straight away rather than when it is first used, for example to check the credentials.

        :param server: The server name to connect to.
        :return: The new session, or the existing one if already connected.
        """
        return _get_session(server, client=self)

    def disconnect(self, server: str, timeout: int = 60) -> None:
        """
        Closes all the connections, and their sessions, that this client has to the server.

        :param server: The server name to disconnect from.
        :param timeout: The time to wait for each connection to close.
        """
        for key in list(self._connections):
            if key.rpartition(":")[0] == server.lower():
                self._connections.pop(key).disconnect(close=True, timeout=timeout)

        if not self._connections:
            _OPEN_CLIENTS.discard(self)

    def close(self) -> None:
        """
        Closes all the connections opened by this client. A connection that fails to close is logged as a warning. The
        client settings, including the ones for each server, are kept.
        """
        _close_connections(self._connections, fail_on_error=False)
        _OPEN_CLIENTS.discard(self)

    def _get_server(self, server: str) -> _ServerSettings:
        return self._servers.get(server.lower(), _ServerSettings())

    def _cache_referral(self, referral: DFSReferralResponse, path_components: list[str]) -> None:
        referral_entries = referral["referral_entries"].get_value()
        if referral["number_of_referrals"].get_value() == 0 or not referral_entries:
            return

        # The DFS path is set by the server that sent the response, it must be a prefix of the path that was requested
        # otherwise the server could redirect any path, including ones for other servers, to a target of its choosing.
        # Each entry is checked as the path used by the cached entry changes with the target hint.
        for entry in referral_entries:
            dfs_path = entry.dfs_path
            if not dfs_path or not _is_path_prefix([p for p in dfs_path.split("\\") if p], path_components):
                log.warning(
                    "Ignoring DFS referral for '%s' as the server returned the unrelated DFS path '%s'",
                    "\\" + "\\".join(path_components),
                    dfs_path,
                )
                return

        self._referral_cache.append(ReferralEntry(referral))

    def _lookup_domain(self, domain_name: str) -> DomainEntry | None:
        # TODO: Check domain referral expiry and resend request if expired
        for domain in self._domain_cache:
            if domain.domain_name.lower() == ("\\" + domain_name.lower()):
                return domain

    def _lookup_referral(self, path_components: list[str]) -> ReferralEntry | None:
        """Checks if the path exists in the DFS referral cache."""
        # A lookup in ReferralCache involves searching for an entry with DFSPathPrefix that is a complete prefix of the
        # path being looked up.
        self._clear_expired_cache()
        hits = []
        for referral in self._referral_cache:
            if _is_path_prefix([p for p in referral.dfs_path.split("\\") if p], path_components):
                hits.append(referral)

        if hits:
            # In the event of multiple matches, the longest match is used.
            hits.sort(key=lambda h: len(h.dfs_path), reverse=True)
            return hits[0]

    def _clear_expired_cache(self) -> None:
        self._referral_cache = [refferal for refferal in self._referral_cache if not refferal.is_expired]


def get_default_client() -> Client:
    """Gets the client that is used when no client is specified, it is created if it does not exist."""
    global _DEFAULT_CLIENT

    with _DEFAULT_CLIENT_LOCK:
        if _DEFAULT_CLIENT is None:
            _DEFAULT_CLIENT = Client()
            _DEFAULT_CLIENT._connections = _SMB_CONNECTIONS

        return _DEFAULT_CLIENT


def set_default_client(client: Client) -> Client:
    """
    Sets the client that is used when no client is specified. This affects the whole process so should only be used by
    an application, a library should create its own client and use the `client` kwarg instead.

    The previous client is not closed as it may still be in use, for example by an open file.

    :param client: The client to set as the default.
    :return: The previous default client.
    """
    global _DEFAULT_CLIENT

    if not isinstance(client, Client):
        raise TypeError(f"client must be a Client, not {type(client).__name__}")

    get_default_client()  # Ensures there is a previous client to return
    with _DEFAULT_CLIENT_LOCK:
        previous, _DEFAULT_CLIENT = _DEFAULT_CLIENT, client

    return previous


class _DefaultClientAttribute:
    """An attribute that gets and sets the value on the current default client."""

    def __set_name__(self, owner, name):
        self._name = name

    def __get__(self, instance, owner=None):
        return self if instance is None else getattr(get_default_client(), self._name)

    def __set__(self, instance, value):
        setattr(get_default_client(), self._name, value)


class _ConfigSingleton(type):
    __instances = {}

    def __call__(cls, **kwargs):
        if cls not in cls.__instances:
            cls.__instances[cls] = super().__call__()

        config = cls.__instances[cls]
        config.set(**kwargs)
        return config


class ClientConfig(metaclass=_ConfigSingleton):
    """Settings of the default client

    This is kept for backwards compatibility, new code should use :class:`Client` with :func:`set_default_client` or
    the `client` kwarg. It has no state of its own, all the attributes are the ones on the current default client.
    Calling `ClientConfig(key=value)` sets the attributes that are specified, see :class:`Client` for what they are.
    """

    client_guid = _DefaultClientAttribute()
    username = _DefaultClientAttribute()
    password = _DefaultClientAttribute()
    domain_controller = _DefaultClientAttribute()
    skip_dfs = _DefaultClientAttribute()
    auth_protocol = _DefaultClientAttribute()
    require_secure_negotiate = _DefaultClientAttribute()
    _domain_controller = _DefaultClientAttribute()
    _domain_cache = _DefaultClientAttribute()
    _referral_cache = _DefaultClientAttribute()

    def cache_referral(self, referral: DFSReferralResponse, path_components: list[str]) -> None:
        get_default_client()._cache_referral(referral, path_components)

    def lookup_domain(self, domain_name: str) -> DomainEntry | None:
        return get_default_client()._lookup_domain(domain_name)

    def lookup_referral(self, path_components: list[str]) -> ReferralEntry | None:
        return get_default_client()._lookup_referral(path_components)

    def set(self, **config):
        domain_controller = False
        for key, value in config.items():
            if key.startswith("_"):
                raise ValueError(f"Cannot set private attribute {key}")

            elif key == "domain_controller":
                # This must be set last in case we are setting any username/password used for a domain referral lookup.
                domain_controller = True

            elif key == "client_guid":
                self.client_guid = value or uuid.uuid4()

            else:
                setattr(self, key, value)

        # Make sure we set this last in case different credentials were specified in the config
        if domain_controller:
            self.domain_controller = config["domain_controller"]


def _first_set(*values: Any) -> Any:
    """Returns the first value that is not None."""
    return next((v for v in values if v is not None), None)


def _is_path_prefix(prefix_components: list[str], path_components: list[str]) -> bool:
    """Checks if the prefix components are a complete, and non-empty, prefix of the path components."""
    prefix_len = len(prefix_components)
    return 0 < prefix_len <= len(path_components) and prefix_components == path_components[:prefix_len]


def dfs_request(tree: TreeConnect, path: str) -> DFSReferralResponse:
    """Send a DFS Referral request to the IPC tree and return the referrals."""
    dfs_referral = DFSReferralRequest()
    dfs_referral["request_file_name"] = to_text(path)

    ioctl_req = SMB2IOCTLRequest()
    ioctl_req["ctl_code"] = CtlCode.FSCTL_DFS_GET_REFERRALS
    ioctl_req["file_id"] = b"\xff" * 16
    ioctl_req["max_output_response"] = 56 * 1024
    ioctl_req["flags"] = IOCTLFlags.SMB2_0_IOCTL_IS_FSCTL
    ioctl_req["buffer"] = dfs_referral

    request = tree.session.connection.send(ioctl_req, sid=tree.session.session_id, tid=tree.tree_connect_id)
    response = tree.session.connection.receive(request)

    ioctl_resp = SMB2IOCTLResponse()
    ioctl_resp.unpack(response["data"].get_value())

    dfs_response = DFSReferralResponse()
    dfs_response.unpack(ioctl_resp["buffer"].get_value())

    return dfs_response


def delete_session(server, port=445, connection_cache=None, timeout=60):
    """
    Deletes the connection in the connection pool for the server specified. This will also close all sessions
    associated with the connection.

    :param server: The server name to close/delete.
    :param port: The port used for the server.
    :param connection_cache: Connection cache to be used with
    """
    connection_key = f"{server.lower()}:{port}"

    if connection_cache is None:
        connection_cache = get_default_client()._connections
    connection = connection_cache.get(connection_key, None)
    if connection:
        del connection_cache[connection_key]
        connection.disconnect(close=True, timeout=timeout)


def get_smb_tree(
    path,
    username=None,
    password=None,
    port=None,
    encrypt=None,
    connection_timeout=None,
    connection_cache=None,
    auth_protocol=None,
    require_signing=None,
    client=None,
):
    """
    Returns an active Tree connection and file path including the tree based on the UNC path passed in and other
    connection arguments. The opened connection is registered in a pool and re-used if a connection is made to the same
    server with the same credentials.

    :param path: The absolute UNC path we want to open a tree connect to.
    :param username: Optional username to connect with. Required if no session has been registered for the server and
        Kerberos auth is not being used.
    :param password: Optional password to connect with.
    :param port: The port to connect with.
    :param encrypt: Whether to force encryption or not, once this has been set to True the session cannot be changed
        back to False.
    :param connection_timeout: Override the timeout used for the initial connection.
    :param connection_cache: Connection cache to be used with
    :param auth_protocol: The protocol to use for authentication.
    :param require_signing: Whether signing is required on SMB messages.
    :param client: The client to connect with, defaults to the default client.
    :return: The TreeConnect and file path including the tree based on the UNC path passed in.
    """
    client = client or get_default_client()

    # In case we need to nest a call to get_smb_tree, preserve the kwargs here so it's easier to update them in case
    # new kwargs are added. These are the values from the caller and not the ones set on the client as those can be
    # different for each server.
    get_kwargs = {
        "username": username or None,
        "password": password or None,
        "port": port,
        "encrypt": encrypt,
        "connection_timeout": connection_timeout,
        "connection_cache": connection_cache,
        "auth_protocol": auth_protocol or None,
        "require_signing": require_signing,
        "client": client,
    }

    # Normalise and check that the path contains at least 2 components, \\server\share
    path = ntpath.normpath(path)
    path_split = [p for p in path.split("\\") if p]
    if len(path_split) < 2:
        raise ValueError("The SMB path specified must contain the server and share to connect to")

    # Check if we've already got a referral match for the path specified and use that path instead.
    referral = client._lookup_referral(path_split)
    if referral and not referral.is_expired:
        path = path.replace(referral.dfs_path, referral.target_hint.target_path, 1)
        path_split = [p for p in path.split("\\") if p]

    else:
        # If there was no referral match, check if the hostname portion matches any known domain names
        domain_referral = client._lookup_domain(path_split[0])

        if domain_referral and not domain_referral.is_valid:
            # If the path is a valid domain name but our domain referral is not currently valid, issue a DC referral
            # to our known domain controller.
            ipc_tree = get_smb_tree(rf"\\{client.domain_controller}\IPC$", **get_kwargs)[0]
            referral_response = dfs_request(ipc_tree, domain_referral.domain_name)
            domain_referral.process_dc_referral(referral_response)

        if domain_referral:
            # Use the dc hint as the source for the root referral request
            ipc_tree = get_smb_tree(rf"\{domain_referral.dc_hint}\IPC$", **get_kwargs)[0]
            referral_response = dfs_request(ipc_tree, rf"\{path_split[0]}\{path_split[1]}")
            client._cache_referral(referral_response, path_split[:2])
            referral = client._lookup_referral(path_split)
            if not referral:
                raise ObjectPathNotFound()

            path = path.replace(referral.dfs_path, referral.target_hint.target_path, 1)
            path_split = [p for p in path.split("\\") if p]

    server = path_split[0]
    session = _get_session(server, **get_kwargs)

    share_path = rf"\\{server}\{path_split[1]}"
    tree = next((t for t in session.tree_connect_table.values() if t.share_name == share_path), None)
    if not tree:
        tree = TreeConnect(session, share_path)
        try:
            tree.connect(
                require_secure_negotiate=client.require_secure_negotiate,
                use_dfs=not client.skip_dfs,
            )
        except BadNetworkName as err:
            # If the server doesn't mention it supports DFS then don't try to
            # resolve the DFS path.
            if client.skip_dfs or not session.connection.server_capabilities.has_flag(Capabilities.SMB2_GLOBAL_CAP_DFS):
                raise

            ipc_path = rf"\\{server}\IPC$"
            if path == ipc_path:  # In case we already tried connecting to IPC$ but that failed.
                raise

            # The share could be a DFS root, issue a root referral request to the hostname and cache the result.
            ipc_tree = get_smb_tree(ipc_path, **get_kwargs)[0]
            try:
                referral = dfs_request(ipc_tree, rf"\{path_split[0]}\{path_split[1]}")
            except FSDriverRequired:
                # If the DFS Request fails with STATUS_FS_DRIVER_REQUIRED then
                # the server doesn't support DFS requests and the original
                # BadNetworkName error should be raised instead of this one.
                # This provides better context as to why a failure occured, i.e.
                # a bad share path was provided.
                # https://github.com/jborean93/smbprotocol/issues/196
                raise err

            client._cache_referral(referral, path_split[:2])

            # Sometimes a DFS referral may return 0 referrals, this needs to be checked here to avoid repeats.
            if not client._lookup_referral(path_split):
                raise ObjectPathNotFound()

            return get_smb_tree(path, **get_kwargs)

    # When opening a file on a DFS tree the raw path used in the CREATE
    # request is the the original DFS path as the server should normalise
    # it and return STATUS_PATH_NOT_COVERED if it's served by a DFS target
    # server.
    # https://github.com/jborean93/smbprotocol/issues/170
    # https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/448cb979-7321-4598-89df-e5c97135b566
    file_path = ""
    if tree.is_dfs_share:
        file_path = "\\".join(path_split)

    elif len(path_split) > 2:
        file_path = "\\".join(path_split[2:])

    return tree, file_path


def register_session(
    server: str,
    username: Optional[str] = None,
    password: Optional[str] = None,
    port=445,
    encrypt: Optional[bool] = None,
    connection_timeout=60,
    connection_cache=None,
    auth_protocol: Literal["negotiate", "ntlm", "kerberos"] = "negotiate",
    require_signing=True,
):
    """
    Creates an active connection and session to the server specified. This can be manually called to register the
    credentials of a specific server instead of defining it on the first function connecting to the server. The opened
    connection is registered in a pool and re-used if a connection is made to the same server with the same
    credentials.

    This is kept for backwards compatibility, new code should use :meth:`Client.add_server` to set the credentials and
    :meth:`Client.connect` to connect. It uses the default client but only the options specified here, the credentials
    set on the client and any settings from :meth:`Client.add_server` are not used.

    :param server: The server name to register.
    :param username: Optional username to connect with. Required if no session has been registered for the server and
        Kerberos auth is not being used.
    :param password: Optional password to connect with.
    :param port: The port to connect with. Defaults to 445.
    :param encrypt: Whether to force encryption or not, once this has been set to True the session cannot be changed
        back to False.
    :param connection_timeout: Override the timeout used for the initial connection.
    :param connection_cache: Connection cache to be used with
    :param auth_protocol: The protocol to use for authentication. Possible values are 'negotiate', 'ntlm' or
        'kerberos'. Defaults to 'negotiate'.
    :param require_signing: Whether signing is required on SMB messages sent over this session. Defaults to True.
    :return: The Session that was registered or already existed in the pool.
    """
    return _open_session(
        get_default_client(),
        server,
        username=username,
        password=password,
        port=port,
        encrypt=encrypt,
        connection_timeout=connection_timeout,
        connection_cache=connection_cache,
        auth_protocol=auth_protocol,
        require_signing=require_signing,
    )


def _get_session(
    server: str,
    *,
    client: Client,
    username: str | None = None,
    password: str | None = None,
    port: int | None = None,
    encrypt: bool | None = None,
    connection_timeout: int | None = None,
    connection_cache: dict[str, Connection] | None = None,
    auth_protocol: AuthProtocol | None = None,
    require_signing: bool | None = None,
) -> Session:
    """Gets the session for the server using the client settings, see Client for how the settings are selected."""
    settings = client._get_server(server)

    username = _first_set(username, settings.username, client.username)
    if password is None:
        # The credentials for a server are a pair, do not mix the username with the default password of another user.
        if settings.username is not None and settings.username == username:
            password = settings.password
        else:
            password = client.password

    return _open_session(
        client,
        server,
        username=username,
        password=password,
        port=_first_set(port, settings.port, 445),
        encrypt=_first_set(encrypt, settings.encrypt),
        connection_timeout=_first_set(connection_timeout, settings.connection_timeout, 60),
        connection_cache=connection_cache,
        auth_protocol=_first_set(auth_protocol, settings.auth_protocol, client.auth_protocol),
        require_signing=_first_set(require_signing, settings.require_signing, True),
    )


def _open_session(
    client: Client,
    server: str,
    *,
    username: str | None,
    password: str | None,
    port: int,
    encrypt: bool | None,
    connection_timeout: int,
    connection_cache: dict[str, Connection] | None,
    auth_protocol: AuthProtocol,
    require_signing: bool,
) -> Session:
    """Gets the pooled session that matches the options or creates a new one."""
    connection_key = f"{server.lower()}:{port}"

    use_client_pool = connection_cache is None
    if connection_cache is None:
        connection_cache = client._connections
    connection = connection_cache.get(connection_key, None)

    # Make sure we ignore any connections that may have had a closed connection
    if not connection or not connection.transport.connected:
        connection = Connection(client.client_guid, server, port, require_signing=require_signing)
        connection.connect(timeout=connection_timeout)
        connection_cache[connection_key] = connection
        if use_client_pool:
            _OPEN_CLIENTS.add(client)

    # Find the first session in the connection session list that match the username specified, if not username then
    # just use the first session found or fall back to creating a new one with implicit auth/kerberos.
    session = next((s for s in connection.session_table.values() if username is None or s.username == username), None)
    if not session:
        session = Session(
            connection,
            username=username,
            password=password,
            require_encryption=(encrypt is True),
            auth_protocol=auth_protocol,
        )
        session.connect()
    elif encrypt is not None:
        # We cannot go from encryption to no encryption on an existing session but we can do the opposite.
        if session.encrypt_data and not encrypt:
            raise ValueError("Cannot disable encryption on an already negotiated session.")
        elif not session.encrypt_data and encrypt:
            # The keys are derived during the session setup so encryption can be enabled on the existing session as
            # long as the connection supports it and the session has a key, guest and anonymous sessions do not.
            if not connection.supports_encryption or not session.encryption_key:
                raise ValueError("Cannot enable encryption on an already negotiated session that does not support it.")

            session.encrypt_data = True
            session.signing_required = False  # encryption covers signing

    return session


def reset_connection_cache(fail_on_error=True, connection_cache=None):
    """
    Closes all the connections/sessions that have been pooled in the SMB Client. This allows a user to reset their
    client in case of an unknown problem or they just wish to reset all the connections. It is also run on exit of the
    Python interpreter to ensure the SMB connections are closed.
    """
    if connection_cache is None:
        connection_cache = get_default_client()._connections

    _close_connections(connection_cache, fail_on_error=fail_on_error)


def _close_connections(connection_cache: dict[str, Connection], fail_on_error: bool) -> None:
    for name in list(connection_cache.keys()):
        connection = connection_cache.pop(name)
        try:
            connection.disconnect()
        except Exception as e:
            if fail_on_error:
                raise
            else:
                log.warning("Failed to close connection %s", name, exc_info=e)


# Make sure we run the function to close all the sessions when we exit Python
def _close_open_clients() -> None:
    for client in list(_OPEN_CLIENTS):
        client.close()


atexit.register(_close_open_clients)
